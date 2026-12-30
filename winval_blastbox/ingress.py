"""win-validator INGRESS — the untrusted-facing half of the split.

This is the api tier, mirroring blastbox.host's ``serve``: it accepts uploads + serves the UI,
spools each input ONCE to a shared ``job_root`` dir, and writes a ``queued`` Job to a shared
JobStore. It does NOT touch libvirt, iptables, or the worker network — its entire interface is the
JobStore + the job_root volume, so it runs unprivileged (a container) and a web-stack compromise is
contained. The privileged ``pool_manager`` (libvirt + egress + the VM workers) claims the queued
jobs across that boundary and writes the verdict back as the Job's ``result_summary``.

    BLASTBOX_DATABASE_URL   shared JobStore (sqlite:///… | postgresql://… | redis://…)
    WINVAL_JOB_ROOT         shared dir for spooled inputs (default /var/lib/winval/jobs)
    WINVAL_API_KEY_FILE     bearer key file (or WINVAL_API_KEY) — REQUIRED: without one the import raises (auth.py);
                            WINVAL_INSECURE_NO_AUTH=1 opts out for local development only
    WINVAL_TLS_CERT/_KEY    optional: serve https (serve.py)

Run:  python -m winval_blastbox.serve      (uvicorn on 0.0.0.0:8099, https when WINVAL_TLS_CERT + WINVAL_TLS_KEY are set)
"""
from __future__ import annotations

import hashlib
import re
import os
from pathlib import Path
from typing import Annotated

from blastbox.host.jobs.base import Job, JobStatus
from blastbox.host.jobs.factory import build_job_store_from_env
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse

from .auth import BearerAuth, load_api_key
from .body_cap import FRAMING_SLACK, BodyCap
from .revocation import verdict_cert_tbs, verdict_revocation, verdict_status
from .knobs import ENGINE, upload_mb

JOB_ROOT = Path(os.environ.get("WINVAL_JOB_ROOT", "/var/lib/winval/jobs"))
MAX_BYTES = upload_mb() * 1024 * 1024   # the pool-manager enforces the same bound on what it copies: set both tiers alike
CERT_SCAN_LIMIT = 2000   # /cert/{tbs} searches the newest rows only: it answers "seen in the last N scans", and SAYS so (scanned/truncated)

_API_KEY = load_api_key()   # FIRST: no key (and no explicit insecure opt-out) refuses to start before the store is touched
_store = build_job_store_from_env()
app = FastAPI(title="win-validator ingress")


def _verdict(job: Job) -> dict:
    """The myatg verdict the pool_manager stashed in result_summary (or {})."""
    return (job.result_summary or {}).get("verdict") or {}


def _warnings(job: Job) -> list[str]:
    return (job.result_summary or {}).get("warnings") or []


def _summary(job: Job) -> dict:
    """The job's result_summary with the engine's revocation-aware fields present. A row written before the pool-manager
    recorded them (status / myatg_status / revocation) gets the engine's rule applied to its stored raw verdict, so no door
    shows myatg's bare Valid for a verdict whose revocation went unchecked."""
    rs = dict(job.result_summary or {})
    v = rs.get("verdict") or {}
    if v and not rs.get("status") and "validator_receipt" not in rs:
        rs["status"] = verdict_status(v)
        rs["myatg_status"] = v.get("status")
        rs["revocation"] = verdict_revocation(v)
    return rs


def _status(job: Job) -> str | None:
    """The engine's revocation-aware status (ValidRevocationUnchecked where myatg said Valid without checking revocation)."""
    return _summary(job).get("status")


# The per-job knobs this door accepts, as form fields, and their vocabulary (engine.KNOB_VALUES; the ingress does not
# import the engine, whose module pulls in the VM pool). The pool-manager's engine re-validates them (precheck).
_PARAM_FIELDS = {"rev": ("AUTHENTICODE_REV", ("online", "offline", "none")),
                 "scripts": ("AUTHENTICODE_SCRIPTS", ("ps", "native"))}


def _job_params(**given: str) -> dict[str, str]:
    out = {}
    for name, value in given.items():
        key, allowed = _PARAM_FIELDS[name]
        v = (value or "").strip()
        if not v:
            continue
        if v not in allowed:
            raise HTTPException(status_code=400, detail=f"{name}={v[:200]!r} is not one of {'|'.join(allowed)}")
        out[key] = v
    return out


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "store": type(_store).__name__,
            "queued": _store.count(JobStatus.QUEUED), "job_root": str(JOB_ROOT)}


@app.get("/v1/fleet/liveness")
def dispatcher_liveness():
    from .dispatcher_liveness import ROOT, snapshot
    if not (ROOT / "winval").is_dir():
        raise HTTPException(503, "pull telemetry unavailable")
    return snapshot()


@app.post("/scan", status_code=202)
async def scan(file: UploadFile = File(...), rev: str = Form(""), scripts: str = Form(""), challenge: Annotated[str, Form()] = "") -> dict:
    """``rev`` (online|offline|none) and ``scripts`` (ps|native) set this job's AUTHENTICODE_REV / AUTHENTICODE_SCRIPTS;
    blank = the pool-manager's environment. An unknown value is a 400 before anything is spooled."""
    params = _job_params(rev=rev, scripts=scripts)
    if challenge:
        if not re.fullmatch("[a-f0-9]{64}", challenge):
            raise HTTPException(400, "invalid result challenge")
        params["AUTHENTICODE_CHALLENGE"] = challenge
    name = Path(file.filename or "input").name
    if not name or name in (".", "..") or "\x00" in name:   # '.', '..' and '/' have an empty basename (the spool path would be the input DIRECTORY); a NUL made open() raise ValueError as a 500 with a rowless dir left behind
        raise HTTPException(status_code=400, detail="filename has no usable name")
    if len(name.encode("utf-8", "surrogateescape")) > 255:   # NAME_MAX: the open() would fail with ENAMETOOLONG as a 500, leaving a rowless job dir per request
        raise HTTPException(status_code=400, detail="filename is longer than 255 bytes")
    job = Job.new(engine=ENGINE, filename=name)
    job.params = params
    job.result_dir = str(JOB_ROOT / job.job_id)
    indir = Path(job.result_dir) / "input"
    indir.mkdir(parents=True, exist_ok=True)
    path = indir / job.filename
    # Stream to the shared volume in chunks with a hard size cap (no whole-file RAM buffering),
    # hashing as we go; clean up the spool on any failure before the job is created.
    h = hashlib.sha256()
    try:
        written = 0
        with open(path, "wb") as f:
            while chunk := await file.read(1 << 20):
                written += len(chunk)
                if written > MAX_BYTES:
                    raise HTTPException(413, f"upload exceeds {MAX_BYTES} bytes")
                h.update(chunk)
                f.write(chunk)
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        for d in (indir, Path(job.result_dir)):   # no rowless job dir left for the retention sweep (empty after the unlink)
            try:
                d.rmdir()
            except OSError:
                pass
        raise
    job.input_sha256 = h.hexdigest()
    try:
        _store.create(job)
    except Exception:   # the row is what makes the spool a job: without it the upload (up to the cap) and its dir would sit rowless until the retention sweep
        try:   # an AMBIGUOUS failure (the commit landed, the acknowledgement did not): the job is live, its input must stay
            committed = _store.get(job.job_id) is not None
        except Exception:  # noqa: BLE001 — the store cannot say: a store that is DOWN refused the create too (one connection), and keeping every
            committed = False   # refused upload for the outage's length was a disk lever on this untrusted-facing port (5 x 8 MiB retained, measured)
        if not committed:
            for d_ in (path, indir, Path(job.result_dir)):
                try:
                    path.unlink() if d_ is path else d_.rmdir()
                except OSError:
                    pass
        raise
    return {"job_id": job.job_id, "status": job.status.value}


@app.get("/scan/{job_id}")
def scan_status(job_id: str) -> dict:
    job = _store.get(job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    d = job.to_public_dict()
    if job.result_summary:
        d["result_summary"] = _summary(job)
    return d


@app.get("/jobs")
def jobs(limit: int = 80) -> dict:
    out = []
    for j in _store.list(limit=min(max(limit, 1), 500), newest_first=True):
        v = _verdict(j)
        rs = _summary(j)
        out.append({"job_id": j.job_id, "filename": j.filename, "status": j.status.value,
                    "verdict": rs.get("status"), "myatg_status": rs.get("myatg_status"),
                    "revocation": rs.get("revocation"), "signature_type": v.get("signature_type"),
                    "graveyard_hit": "graveyard_hit" in _warnings(j)})
    return {"jobs": out}


@app.get("/cert/{tbs_sha256}")
def cert(tbs_sha256: str) -> dict:
    tbs = tbs_sha256.lower()
    hits = []
    scanned = 0
    truncated = False
    for j in _store.list(limit=CERT_SCAN_LIMIT + 1, newest_first=True):  # bounded: an unauthenticated caller must not make the ingress read the whole table (88 MiB at 10k rows)
        if scanned >= CERT_SCAN_LIMIT:   # one row past the window is asked for and NOT scanned: it says whether the table goes on (exactly 2000 rows used to read as truncated)
            truncated = True
            break
        scanned += 1
        v = _verdict(j)
        if "file_sha256_mismatch" in _warnings(j):   # the engine refused this verdict: it is about other bytes
            continue
        if tbs in verdict_cert_tbs(v):
            hits.append({"job_id": j.job_id, "filename": j.filename, "status": _status(j)})
    # the bound is part of the answer: an older sighting past the window must not read as "never seen"
    return {"tbs_sha256": tbs_sha256, "seen_in": hits, "scanned": scanned, "truncated": truncated}


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return INDEX_HTML


INDEX_HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>win-validator</title>
<style>
  :root{--bg:#0f1419;--panel:#1a212b;--line:#2b3543;--fg:#e6edf3;--mut:#8b98a9;--acc:#4493f8}
  *{box-sizing:border-box}
  body{margin:0;font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
  header{background:#0b0f14;border-bottom:1px solid var(--line);padding:12px 20px;display:flex;align-items:baseline;gap:12px}
  header h1{font-size:17px;margin:0;letter-spacing:.3px} header .sub{color:var(--mut);font-size:12px}
  .wrap{display:grid;grid-template-columns:340px 1fr;gap:16px;padding:16px;max-width:1200px;margin:0 auto}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}
  .drop{border:1.5px dashed var(--line);border-radius:8px;padding:22px;text-align:center;color:var(--mut);cursor:pointer}
  .drop.over{border-color:var(--acc);color:var(--fg)}
  button{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:8px 14px;font-weight:600;cursor:pointer}
  button:disabled{opacity:.5;cursor:default}
  h2{font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--mut);margin:18px 0 8px}
  .job{padding:8px 10px;border:1px solid var(--line);border-radius:6px;margin-bottom:6px;cursor:pointer;display:flex;justify-content:space-between;gap:8px;align-items:center}
  .job:hover{border-color:var(--acc)} .job .fn{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}
  .Valid{background:#1c3a25;color:#5ee08a} .Revoked,.Distrusted,.failed{background:#3a1c1f;color:#ff7b7b}
  .ValidRevocationUnchecked,.UntrustedRoot,.HashMismatch,.Expired,.NotYetValid,.UnknownError,.ContentUnverified{background:#3a311c;color:#ffce6b}
  .NotSigned,.queued,.running,.unknown,.done{background:#2b3543;color:#9fb0c3}
  table{width:100%;border-collapse:collapse} td{padding:4px 8px;vertical-align:top;border-top:1px solid var(--line)}
  td.k{color:var(--mut);width:160px;white-space:nowrap} .mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;word-break:break-all}
  .chain{margin:4px 0;padding-left:0;list-style:none} .chain li{padding:6px 10px;border-left:2px solid var(--line);margin-left:6px}
  .flag{font-size:11px;padding:1px 7px;border-radius:4px;margin-right:5px;background:#2b3543;color:#9fb0c3}
  .flag.ok{background:#1c3a25;color:#5ee08a} .flag.bad{background:#3a1c1f;color:#ff7b7b}
  .gv{border:1px solid #5a2b2b;background:#241416;border-radius:6px;padding:10px;margin:8px 0}
  a{color:var(--acc);cursor:pointer;text-decoration:none} a:hover{text-decoration:underline}
  .muted{color:var(--mut)} .empty{color:var(--mut);text-align:center;padding:30px}
</style></head><body>
<header><h1>win-validator</h1><span class="sub">Authenticode / cert-graveyard trust verdicts</span></header>
<div class="wrap">
  <div>
    <div class="panel">
      <div id="drop" class="drop">Drop a file or click to choose<br><span class="muted">PE / DLL / SYS / MSI / CAB / script / RDP</span></div>
      <input id="file" type="file" style="display:none">
      <div style="margin-top:10px;display:flex;justify-content:space-between;align-items:center">
        <span id="fname" class="muted">no file</span><button id="go" disabled>Validate</button>
      </div>
    </div>
    <h2>Recent scans</h2>
    <div id="list"><div class="empty">none yet</div></div>
  </div>
  <div id="detail" class="panel"><div class="empty">Submit a file or pick a scan to see its verdict.</div></div>
</div>
<script>
const $=s=>document.querySelector(s), esc=s=>(s==null?'':String(s)).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])), js=s=>esc(JSON.stringify(String(s==null?'':s)));
const pill=(s,extra='')=>`<span class="pill ${esc(s||'unknown')}">${esc(s||'—')}</span>${extra}`;
let chosen=null, poll=null;
async function jget(u){const r=await fetch(u);if(!r.ok)throw new Error(r.status);return r.json();}
function pick(f){chosen=f;$('#fname').textContent=f?f.name:'no file';$('#go').disabled=!f;}
$('#file').onchange=e=>pick(e.target.files[0]); $('#drop').onclick=()=>$('#file').click();
['dragover','dragleave','drop'].forEach(ev=>$('#drop').addEventListener(ev,e=>{e.preventDefault();
  $('#drop').classList.toggle('over',ev==='dragover');if(ev==='drop'&&e.dataTransfer.files[0])pick(e.dataTransfer.files[0]);}));
$('#go').onclick=async()=>{if(!chosen)return;$('#go').disabled=true;
  const fd=new FormData();fd.append('file',chosen);
  try{const r=await(await fetch('/scan',{method:'POST',body:fd})).json();watch(r.job_id);await refresh();}
  catch(e){$('#detail').innerHTML='<div class="empty">submit failed: '+esc(e)+'</div>';}
  $('#go').disabled=false;};
function watch(id){clearInterval(poll);const tick=async()=>{const j=await jget('/scan/'+id);render(j);
  if(j.status==='done'||j.status==='failed'){clearInterval(poll);refresh();}};tick();poll=setInterval(tick,1200);}
async function refresh(){try{const {jobs}=await jget('/jobs?limit=80');
  $('#list').innerHTML=jobs.length?jobs.map(j=>`<div class="job" onclick="watch(${js(j.job_id)})">
    <span class="fn" title="${esc(j.filename)}">${esc(j.filename)}</span>
    ${pill(j.verdict||j.status)}${j.graveyard_hit?' <span class="flag bad">graveyard</span>':''}</div>`).join('')
    :'<div class="empty">none yet</div>';}catch(e){}}
function flags(c){const f=[];const F=(ok,t,bad)=>f.push(`<span class="flag ${ok?'ok':(bad?'bad':'')}">${t}</span>`);
  if(c.chains_to_trusted_root!=null)F(c.chains_to_trusted_root,'trusted root',!c.chains_to_trusted_root);
  if(c.revoked)F(false,'revoked',true); if(c.explicit_distrust)F(false,'distrusted',true);
  if(c.valid_at_sign_time!=null)F(c.valid_at_sign_time,'valid@sign',!c.valid_at_sign_time);
  if(c.revocation_checked)f.push(`<span class="flag">rev: ${esc(c.revocation_checked)}</span>`); return f.join('');}
function certRow(c){const cn=c.subject_cn||c.subject||'—';
  return `<li><b>${esc(cn)}</b> ${c.self_signed?'<span class="flag bad">self-signed</span>':''}
    <div class="muted">issuer: ${esc(c.issuer_cn||c.issuer||'—')}${c.not_after?' · expires '+esc(c.not_after.slice(0,10)):''}</div>
    ${c.tbs_sha256?`<div class="mono"><a onclick="cert(${js(c.tbs_sha256)})">${esc(c.tbs_sha256)}</a></div>`:''}</li>`;}
function render(j){const rs=j.result_summary||{}, v=rs.verdict, w=rs.warnings||[];
  if(j.status==='queued'||j.status==='running'){
    $('#detail').innerHTML=`<h3>${esc(j.filename)}</h3>${pill(j.status)} <span class="muted">validating…</span>`;return;}
  if(w.includes('file_sha256_mismatch')){const h0=`<h3>${esc(j.filename)}</h3>${pill('UnknownError')}<span class="flag bad">file_sha256_mismatch</span>
    <div class="muted" style="margin-top:8px">the agent's verdict names other bytes; it is not shown</div>`;$('#detail').innerHTML=h0;return;}
  if(!v){$('#detail').innerHTML=`<h3>${esc(j.filename)}</h3>${pill(j.status)}
    <div class="muted" style="margin-top:8px">${esc(j.error||'no verdict')}</div>`;return;}
  const s=v.signer||{}, ch=v.chain||{}, gv=v.graveyard||{}, rec=rs.record||{};   // rec: the engine's Record (its own hash; the guest's is untrusted)
  let h=`<h3>${esc(j.filename)}</h3><div style="margin:6px 0 14px">${pill(rs.status||v.status)}${rs.status&&rs.status!==v.status?`<span class="flag">myatg: ${esc(v.status)}</span>`:''}
    <span class="flag">${esc(v.signature_type)}</span>${v.is_os_binary?'<span class="flag ok">OS binary</span>':''}
    ${('content_verified' in rec?rec.content_verified:v.content_verified)===false?'<span class="flag bad">content unverified</span>':''}
    ${w.map(x=>`<span class="flag bad">${esc(x)}</span>`).join('')}</div>`;
  if(gv&&(gv.hit||gv.malware)) h+=`<div class="gv"><b>cert-graveyard hit</b> ${gv.matched_on?'· matched on '+esc(gv.matched_on):''}
    <div>${esc(gv.malware||gv.malware_type||'')} ${gv.malware_notes?'— '+esc(gv.malware_notes):''}</div></div>`;
  h+='<table>'; const row=(k,val)=>{if(val==null||val==='')return;h+=`<tr><td class="k">${k}</td><td>${val}</td></tr>`;};
  row('file sha256',`<span class="mono">${esc(rec.file_sha256||j.input_sha256||'')}</span>`);
  if(s.subject||s.subject_cn) row('signer',`${esc(s.subject_cn||s.subject)}<div class="muted">issuer ${esc(s.issuer_cn||s.issuer||'—')}</div>
    <div class="muted">${esc((s.not_before||'').slice(0,10))} → ${esc((s.not_after||'').slice(0,10))}</div>`);
  if(s.tbs_sha256) row('signer cert',`<span class="mono"><a onclick="cert(${js(s.tbs_sha256)})">${esc(s.tbs_sha256)}</a></span>`);
  if(ch.chain&&ch.chain.length) row('chain ('+ch.chain.length+')',`<div>${flags(ch)}</div><ul class="chain">${ch.chain.map(certRow).join('')}</ul>`);
  else if(Object.keys(ch).length) row('chain',flags(ch));
  if(v.timestamped) row('timestamp',`${esc((v.sign_time||'').replace('T',' ').slice(0,19))} ${v.sign_time_verified?'<span class="flag ok">verified</span>':'<span class="flag">unverified</span>'}<div class="muted">${esc((v.timestamper||{}).subject_cn||'')}</div>`);
  row('error',v.error?`<span class="mono">${esc(v.error)}</span>`:'');
  h+='</table>'; $('#detail').innerHTML=h;}
async function cert(tbs){const r=await jget('/cert/'+tbs);
  $('#detail').innerHTML=`<h3>cert <span class="mono">${esc(tbs)}</span></h3>
    <p class="muted">files signed by / chaining to this cert in the last ${r.scanned} scans (${r.seen_in.length})${r.truncated?' — older scans not searched':''}:</p>
    ${r.seen_in.length?r.seen_in.map(x=>`<div class="job" onclick="watch(${js(x.job_id)})"><span class="fn">${esc(x.filename)}</span>${pill(x.status)}</div>`).join(''):`<div class="empty">none in the last ${r.scanned} scans</div>`}`;}
refresh();setInterval(refresh,5000);
</script></body></html>"""

_inner_app = app
# what uvicorn serves, outermost first: the bearer check answers from the headers alone (an unauthenticated request is
# refused before a byte of its body is received), then the cap runs BEFORE the multipart parser spools a part
app = BearerAuth(BodyCap(_inner_app, MAX_BYTES + FRAMING_SLACK), _API_KEY)
