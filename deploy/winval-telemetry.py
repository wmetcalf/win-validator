"""Send aggregate measurements only. Never listen on the Windows worker."""
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import socket
import time

import psycopg
from blastbox import __version__
from blastbox.observability.host_metrics import HostResourceCollector
from prometheus_client import CollectorRegistry, generate_latest

registry = CollectorRegistry()
registry.register(HostResourceCollector(disk_roots={'jobs': '/var/lib/winval'}))
key = bytes.fromhex(os.environ.pop('PUSH_KEY'))
password = os.environ.pop('REPORT_PASSWORD')


def ready():
    try:
        age = time.time() - Path('/run/winval-pull/last_success').stat().st_mtime
        if not 0 <= age <= 20:
            return False
        pid = Path('/run/winval-pool-manager.ready').read_text().split()[0]
        if not pid.isdigit() or int(pid) <= 1:
            return False
        return any(line.endswith('/winval-pool-manager.service')
                   for line in Path(f'/proc/{pid}/cgroup').read_text().splitlines())
    except (OSError, IndexError):
        return False


class HeartbeatConnection(http.client.HTTPConnection):
    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"bbwg0\0")
            sock.connect((self.host, self.port))
            self.sock = sock
        except BaseException:
            sock.close()
            raise


def report(serving, running):
    labels = '{engine="authenticode",tier="vm"}'
    metrics = (generate_latest(registry).decode() +
               f'blastbox_worker_running{labels} {running}\n'
               f'blastbox_worker_serving{labels} {int(serving)}\n'
               f'blastbox_jobs_in_flight {running}\n')
    body = json.dumps(dict(node='winval', version=__version__, metrics=metrics, at=time.time_ns())).encode()
    conn = HeartbeatConnection('10.77.0.1',18556,timeout=4)
    try:
        conn.request('POST','/heartbeat',body,{'X-Signature':hmac.new(key,body,hashlib.sha256).hexdigest()})
        status = conn.getresponse().status
        if status != 204:
            raise RuntimeError('heartbeat rejected')
    finally:
        conn.close()


def observe():
    with psycopg.connect(host='127.0.0.1', port=5433, user='winval_telemetry', password=password,
                         dbname='winval', connect_timeout=3, autocommit=True,
                         options='-c statement_timeout=2000') as conn:
        last = None
        published = 0.0
        while True:
            running, = conn.execute("select running from winval_report.pool").fetchone()
            state = (ready(), running)
            if state != last or time.monotonic() - published >= 5:
                report(*state)
                published = time.monotonic()
                if state != last:
                    print('Heartbeat accepted. Serving %s, running %s' % state, flush=True)
                last = state
            time.sleep(0.5)


while True:
    try:
        observe()
    except Exception as error:
        print('Heartbeat retry', type(error).__name__, flush=True)
        time.sleep(5)
