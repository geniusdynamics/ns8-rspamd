# Configure and operate a private Rspamd scanner

## Install and enable the endpoint

Install the provider from the NS8 Software Center or use a pinned module
image: `add-module ghcr.io/geniusdynamics/rspamd:<tag> <node>`. Installation
reserves a port on the node without publishing a listener or granting access.

Create a private DNS record pointing only to the selected node's WireGuard
IP. Obtain a certificate with that DNS name in its SAN and a chain trusted
by each consumer container. On the provider's node, prepare the JSON from
protected PEM files and pipe it to the node-local helper:

```bash
umask 077
jq -n --rawfile certificate fullchain.pem --rawfile private_key private.pem \
  --rawfile ca root.pem '{certificate:$certificate,private_key:$private_key,ca:$ca}' |
  runagent -m rspamd1 scanner-control secrets tls
```

For system-trusted issuance, use an empty `root.pem`; otherwise pass the
public root CA. Staging does not change the active listener. In Settings,
enter the DNS name and size limit, then select **Activate staged certificate**
and save. The full `https://<private-name>:<allocated-port>/checkv2` URL appears
in Settings. The gateway is bound to the mesh address only. Do not configure
a public route, firewall service or port forward.

## Authorize consumers and test

On a secure admin shell, generate one credential per provider/consumer pair:

```bash
umask 077
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > scanner.token
sha256sum scanner.token
```

Use the consumer's real NS8 instance ID and UUID. Paste **only** the
hexadecimal verifier from `sha256sum` into **Authorized consumers**. On
KumoMTA, configure the endpoint including `/checkv2` and install the original
`scanner.token` securely as `rspamd_password`. Its HTTPS client must trust
the certificate chain. For an operator script, the scanner's exact
`token_sha256` payload is also accepted on node-local stdin:

```bash
jq -n --arg id kumomta1 --arg uuid "$CONSUMER_UUID" \
  --arg verifier "$(sha256sum scanner.token | cut -d' ' -f1)" \
  '{consumer_module_id:$id,consumer_module_uuid:$uuid,token_sha256:$verifier}' |
  runagent -m rspamd1 scanner-control secrets authorize
```

The web task sends `verifier_key`, a verifier-only alias matched by the
NS8 task context redactor. Prefer the node-local helper when automating;
it does not queue credentials or verifiers in Redis. TLS private keys and
AV tokens must always use the node-local helper. HTTPS authenticates the
server, while the unique credential authorizes the consumer.

Check private DNS and trust **in the actual consumer container**. From a
test client using the same CA and DNS, start with `tests/fixtures/clean.eml`:

```bash
{ printf 'Password: '; cat scanner.token; printf '\n'; } > scanner.headers
curl --include --fail-with-body --cacert root.pem -H @scanner.headers \
  -H 'Content-Type: application/octet-stream' \
  -H 'From: sender@example.org' \
  -H 'Rcpt: first@example.net' -H 'Rcpt: second@example.net' \
  --data-binary @tests/fixtures/clean.eml "$RSPAMD_SCAN_URL"
```

The response contains a known action, numeric score and `is_skipped:false`.
The action depends on the policy and available DNS checks. No header file
returns `401`. To rotate, save a new verifier for the same UUID, then install
the matching token on that consumer. The old token stops authorizing new
requests immediately. Revoke removes the grant; repeated revocation succeeds.

## Require ClamAV

On each selected ClamAV provider authorize this Rspamd instance UUID using
its own distinct verifier. Install the corresponding token through the
private helper on Rspamd's node. `clamav.token` holds the unpadded token
without a trailing newline; `clamav-root.pem` holds that link's public CA,
or is empty for system trust.

```bash
jq -n --arg uuid "$CLAMAV_UUID" --arg tls_name "$CLAMAV_TLS_NAME" \
  --rawfile token clamav.token --rawfile ca clamav-root.pem \
  '{uuid:$uuid,tls_name:$tls_name,token:$token,ca:$ca}' |
  runagent -m rspamd1 scanner-control secrets av
```

Enable **Require ClamAV inspection** and enter selected UUIDs in order.
Discovery matches the NS8 inventory, validates the service's version, mesh
address, path and binding TLS name, and connects directly to the attested IP
while verifying that name and certificate chain. Discovery expires after
30 seconds and refreshes on matching events and every ten seconds.

The entire connection has a 2.5-second scan budget, with up to
700 ms per AV attempt within it. Transport failures, `429` and `503` may
trigger **one** standby attempt. The failed candidate is eligible for a
scan probe again after five seconds. Infection is final; oversize,
incomplete inspection, invalid credentials or an untrusted certificate
defer mail. The gateway never sends mail to Rspamd after an incomplete AV
scan. Set each MTA's message size no higher than the smallest selected
provider's limit. Large/slow scans that exceed the budget defer.

An HTTP `200` includes one `X-NS8-AV-Mode: required` response header only if
that request ran with required AV and ClamAV either returned clean followed
by a successful spam scan, or detected an infection and the gateway returned
`reject`. A successful standby scan also counts. AV-off responses, errors
and incomplete scans omit the header. If the header is absent, callers
cannot assume that this message passed through required AV. The JSON
response is unchanged.

For combined testing, use the fixture and HTTPS command above with required
AV on: confirm the clean verdict and the header, then repeat while the
selected ClamAV instances are stopped (expect `503` without the header).
Run the ClamAV module's benign malware test fixture through this same
command and expect `reject` with the header. Validate the corresponding
KumoMTA SMTP and HTTP responses separately.

## Backup, update and removal

Use NS8 backup. The hook creates a consistent Valkey RDB snapshot. State
includes the Bayes database, private TLS files, desired policy, AV links
and any administrator rules/maps in `state/rules`. The worker only loads
`multimap.conf` and `force_actions.conf` from this directory; map paths can
refer to sibling files under `/etc/rspamd/rules/`. Review and apply rule
changes during a maintenance window. Rules are trusted administrative input.

Restore does not reactivate consumer grants. Reauthorize explicitly once
the restored service, mesh DNS and TLS chain work. A clone has a new UUID
and port, copies the Bayes database and rules, and needs fresh TLS and AV
credentials and consumer grants. For a replacement on another node, arrange
private DNS and renew the certificate if its identity changes; update the
full URL and credential in each KumoMTA consumer.

Update one instance at a time. Traffic may defer while it drains and restarts.
An instance installed from the initial development build (PR #1) kept
live sockets under `state/worker`; the NS8 updater cannot extract over
those container-owned sockets. For that one upgrade, stop
`rspamd.service` first, then delete only `worker/scan.sock` and
`worker/bayes.sock` via the module's `runagent` shell before starting the
NS8 update. The new build places sockets in per-user runtime storage.
Before removal, use Settings to check who is linked, then update their
configuration or move them to a verified equivalent scanner. Remove the
module with NS8; its service discovery record and grants are deleted.

## Diagnose

```bash
api-cli run module/rspamd1/get-configuration --data '{}'
runagent -m rspamd1 export-metrics
runagent -m rspamd1 systemctl --user status rspamd-gateway.service
runagent -m rspamd1 journalctl --user -u rspamd-gateway.service -n 50
```

Readiness checks the private Rspamd worker, the Bayes datastore and a clean
AV probe when mandatory. Read actions and metrics expose only state and
bounded result categories. Normal operation does not log message bodies,
envelope addresses, filenames, credentials or worker diagnostics.
