# Widget pilot cutover, 10 November 2026

This profile serves the newly registered `machinebridge` integration at the
existing `https://amo.kurzemnek.ru/callback`. It uses a separate configuration,
database, loopback port 8767 and systemd unit. The original app files, broker,
unit and loopback port 8765 remain available for rollback. Both units keep
autostart disabled; CRM autosync is not enabled.

Artifact: `dist/pilots/widget-pairing-2026-11-10/machine-bridge-pairing-pilot.pyz`,
SHA-256 `31d72625e54488660d43f692e876209a5dabe928291d33d23c40ab762bd3b008`.
The package still reports version 0.5.0; this explicitly named pilot is separate
from the unchanged accepted v0.5 distribution archives.

Only the six exact protocol routes reach the backend. CORS remains a backend
decision for the signed widget route. Proxy buffering stays in memory under
the 32 KiB body cap, retries/access logs are disabled, all other paths are 404.
Do not change mail, the main website, DNS, or TLS renewal for this cutover.

## Preflight and installation

1. Confirm the new app credentials differ from the old app and redirect URI is
   exact. Read secrets only inside the consuming process; never print values.
   Prepare the allowlist using the independently accepted worker account ID.
2. Check the old broker has **zero installation rows of every phase**, not just
   `pending`. No old operator invitations may be issued during cutover. New
   user flows start after the switch; old open OAuth tabs must not be reused.
3. Transfer the frozen pyz, this unit and proxy snippet. Configuration paths:
   `/etc/machine-bridge-widget-auth/{app.json,pairing-policy.json}`, owned by
   `machine-bridge-auth`, directory 0700 and files 0600. The fresh broker lives
   under `/var/lib/machine-bridge-widget-auth`, also private. Keep credentials,
   invitations and broker databases out of debug dumps and ordinary backups.
4. Verify artifact hashes and `systemd-analyze verify`, start the new unit
   without enabling it, and check loopback readiness. Verify the new broker
   contains no installations, tokens or pairing codes before public cutover.
5. Preserve the exact old site config in the fixed rollback directory
   `/opt/machine-bridge-auth/widget-pilot-rollback-2026-11-10/`; never overwrite
   a conflicting saved file. Recheck old rows=0 immediately before switching.
   Atomically replace only `/etc/nginx/sites-available/machine-bridge-https`
   with this candidate. Run `nginx -t`, then reload; restore the saved file on
   failure, validate and reload before continuing anything else.
6. Keep the old backend running while invalid-request probes run against the
   new public routes. Expect exact CORS preflight 200 and unsigned/replayed/
   foreign-origin requests rejected; callback still requires state and cookie.
   These are infrastructure checks, not real amoCRM SDK acceptance. Then stop
   the idle old unit; retain its configuration and files for rollback.

## Rollback

Before switching away from the new app, stop new user entry and inspect all
new broker installation phases. Do not strand an active authorization or ready
unclaimed credentials. Preserve private state; resolve an active handoff or
coordinate a fresh authorization before cutover. Never replay one-use requests.
For infrastructure-only rollback, both brokers must have zero installations;
unredeemed codes can be discarded by issuing fresh codes after recovery.

Start `machine-bridge-auth.service`, restore the saved old site config,
`nginx -t` and reload, then verify `/callback` reaches the old backend before
stopping `machine-bridge-widget-auth.service`. Do not delete either broker.

An already claimed old worker continues API reads and direct token refresh.
The old app's **new authorization** is unavailable through the canonical host
while it points to the new app; restoring the old proxy restores that path.
No claim of simultaneous multi-app authorization is made.

## Acceptance boundary

The owner confirmed registration and ZIP upload. Live `$authorizedAjax`, code
redemption, new app OAuth/claim and the new worker snapshot are separate checks
after deployment. The new worker uses a new private state and tenant and must
never replace the accepted `amo_technical` installation.
