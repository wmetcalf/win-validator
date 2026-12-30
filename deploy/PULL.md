# Outbound Authenticode pool

The controller runs two separate services. Loadout submits to the controller's
TLS endpoint and polls it for the result. Only the controller stores the
submission queue. Its second endpoint accepts authenticated requests on a
private WireGuard address from a single worker peer. The pool host does not
publish any port. It initiates all claim, download, completion and telemetry
traffic. The VM is disposable and has no controller credentials.

## Deployment

1. Use a dedicated queue and exactly one controller process and one pull
   process per pool. The supplied Compose file illustrates the existing
   private deployment. Set addresses, TLS directory and image tag for the
   deployment. Create a contact directory owned by UID 65534 with mode 0700.
   Place pull.py, ingress.py and dispatcher_liveness.py from the same
   winval_blastbox release beside the Compose file, with
   a private state directory writable by UID 65534. Use different random
   256-bit keys for submit.key and pull.key, readable only by that UID.
   Mount a matching controller TLS identity. Use a local persistent
   filesystem supporting SQLite locking. Back up the database consistently.
2. Run the submit and claims services on the controller. Restrict submission
   to the private Loadout network. The claim endpoint is carried inside
   WireGuard. Keep the worker peer at its own /32 and the receiver bound to
   the local tunnel IP. The worker binds its socket to the tunnel device and
   does not follow redirects or use a proxy.
3. Keep the worker's loopback-only PostgreSQL, local job spool and existing
   isolated VM pool manager. Install pull.py and receipt.py together in the active winval_blastbox
   worker package. Create a non-login winval-pull service account and group.
   Grant that account read and write access to the job spool, never the root scratch
   tree, guest keys or libvirt. Install winval-pull.service, adjusting paths,
   network restrictions and addresses together. Put the local database URL
   and the worker key in a root-only /etc/winval/pull.env as
   BLASTBOX_DATABASE_URL and WINVAL_API_KEY. Match upload limits on both hosts.
4. Enable the pull service at boot. A successful cycle touches the marker
   in /run/winval-pull. The optional telemetry sender also checks the warm
   pool PID, reports unavailability after 20 seconds without a successful
   cycle and reads only the running count via winval_report.pool. Its
   separate signed heartbeat receiver and reporting credentials must be
   provisioned before enabling it.
5. Drain the original ingress, preserve terminal records as needed and
   configure Loadout's Authenticode URL, key and CA for the controller.
   Retire both old worker ingress services. Do not bring the original
   ingress Compose project up on a worker. Verify from the Loadout host
   that both 8099 and 18099 are closed on the worker.

## Delivery and recovery

A job keeps the same UUID on both sides. The controller reoffers the one
outstanding claim on reconnect. The worker streams the input to a temporary
file, checks size and SHA-256, atomically publishes it and queues it locally.
On retry it reuses the local row and returns a terminal result under the
original claim. The controller checks the running state and claim token before
committing and removes the staged input. A stopped worker leaves work pending.
There is no other pool to fail over to. Keep both job stores intact during
outages and monitor space on the controller. Use the existing VM pool's
restart and retention procedures for the local jobs.

Test by stopping only winval-pull, submitting a benign fixture and confirming
it stays queued. Restart the service, match the UUID across both stores and
the Loadout run, and confirm the sealed verdict. No worker listener is needed.

For outbound upgrades use steps 1–4 above with the new release after
draining jobs. Recreate the claims container to reload its bind mount,
reload systemd and restart the pull and telemetry services. Keep pull.env
in place. The legacy two-tier upgrade script refuses this configuration.
The worker enforces WINVAL_VM_DEADLINE_S (default 3600 seconds) from local
VM claim time, excluding queue and download time. Set it above the maximum
VM runtime. An expired claim fails even if the VM is still working. A late
result cannot overwrite this failure. The controller retries terminal
input cleanup at startup and every five minutes of polling.
Rowless submissions are removed after 24 hours without input activity.

### Signed Authenticode results

Set WINVAL_RESULT_KEY on the pull worker to a worker-only Ed25519 private
PEM file, preferably supplied with systemd LoadCredential. Only completed
results are signed. The controller forwards the signed summary unchanged.
Configure LOADOUT_AUTHENTICODE_RESULT_PUBLIC_KEY on Loadout with the 32-byte
raw public key in hex after all workers sign and older jobs drain. Keep the
private key off the controller. The signature binds the job ID, input SHA-256, filename,
per-job validator settings and entire verdict summary. It authenticates the
pull worker's report, without attesting the guest or the PE signer.

Upgrade the submit API, pool manager and pull worker together before
enabling the public key. Pinned clients include a per-job challenge in
the form. The worker signs it with the job settings. It is stripped before
the VM receives its validation options. Drain accepted jobs before enabling
verification because previous submissions do not contain a challenge.

Install cryptography>=42 in the existing worker virtual environment before
enabling WINVAL_RESULT_KEY, including on upgrades. Check that the worker
service can read the credential. A configured but unreadable key prevents
new claims until corrected.
The signing key is loaded once before the first claim. Restart the pull
service after draining jobs when rotating this key.
