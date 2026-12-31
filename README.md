# Rspamd scanner for NethServer 8

Install a private mail scanner shared by one or more NS8 mail instances. The
gateway supports KumoMTA's `/checkv2` request and `Password` header. Each
consumer gets its own credential. Each Rspamd instance has its own worker
and persistent Bayes datastore.

- Install the NS8 module image, then follow [the operator guide](docs/operator.md)
  to stage a certificate, authorize consumers and connect KumoMTA.
- Enable **Require ClamAV inspection** only after assigning and authorizing
  the selected ClamAV provider UUIDs. A failed mandatory scan defers mail.
- The Settings and Status pages show endpoint, certificate, links and
  health. See the operator guide for backup, restore and troubleshooting.

The pinned scan engines are `rspamd/rspamd:4.3.5` and
`valkey/valkey:9.2.2-alpine`. The gateway builds with Go 1.27.4.

## Test

```bash
(cd gateway && go test -race ./...)
tests/real-engines.sh
node /path/to/ns8-agent-skills/scripts/ns8-gate.mjs --root . --strict
```

`tests/real-engines.sh` uses an offline Podman pod, a loopback gateway and
a controlled HTTPS ClamAV fixture. `tests/provider.robot` runs the install-to-restore lifecycle
against a disposable NS8 VM in GitHub Actions. Use the fixtures under
`tests/fixtures` for direct and combined scanner tests.
