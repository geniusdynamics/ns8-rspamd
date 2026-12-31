"""NS8 adapter for the private Rspamd gateway."""

import contextlib
import datetime as dt
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile

import agent

STATE = Path(os.environ["AGENT_STATE_DIR"])
MODULE = os.environ["MODULE_ID"]
UUID = os.environ["MODULE_UUID"]
NODE = os.environ["NODE_ID"]
AGENT = os.environ["AGENT_ID"]
PORT = int(os.getenv("TCP_PORT", "0"))
SERVICE = f"{AGENT}/srv/tcp/rspamd-scan"
UUID_RE = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
HOST_RE = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
TOKEN_RE = re.compile(r"[a-zA-Z0-9_-]{42}[AEIMQUYcgkosw048]\Z")
MAX_BYTES = 10 * 1024 * 1024
DEFAULTS = {"tls_name": "", "av_mode": "off", "av_uuids": [], "max_bytes": MAX_BYTES}
UNITS = ("rspamd.service", "rspamd-bayes-app.service", "rspamd-worker-app.service",
         "rspamd-gateway.service")


def read(name, default):
    try:
        with (STATE / name).open() as file:
            return json.load(file)
    except FileNotFoundError:
        return default


def write(name, data):
    target = STATE / name
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".scanner-", delete=False) as file:
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.replace(file.name, target)
        finally:
            Path(file.name).unlink(missing_ok=True)


def write_json(name, data):
    write(name, json.dumps(data).encode())


@contextlib.contextmanager
def locked():
    fd = os.open(STATE / "scanner.lock", os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "r+") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        yield


def call(*args, timeout=30):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout).stdout


def systemctl(*args):
    call("systemctl", "--user", *args, timeout=100)


def ip(value):
    return ipaddress.ip_address(value)


def mesh_host(rdb, node):
    return str(ip(rdb.hget(f"node/{node}/vpn", "ip_address")))


def host_port(host, port):
    return f"[{host}]:{port}" if ip(host).version == 6 else f"{host}:{port}"


def check_name(name, address):
    if not isinstance(name, str) or not HOST_RE.fullmatch(name):
        raise ValueError("invalid TLS DNS name")
    resolved = {str(ip(entry[4][0])) for entry in
                socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
    if resolved != {address}:
        raise ValueError("TLS name must resolve exclusively to the provider's mesh IP")


def validate_tls(bundle, ca, name):
    try:
        with tempfile.TemporaryDirectory(dir=STATE) as tmp:
            path = Path(tmp)
            cert = path / "cert.pem"
            cert.write_bytes(bundle)
            cert.chmod(0o600)
            trust = []
            if ca:
                cafile = path / "ca.pem"
                cafile.write_bytes(ca)
                trust = ["-CAfile", str(cafile)]
            call("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", name,
                 *trust, "-untrusted", str(cert), str(cert), timeout=5)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert)
            # OpenSSL hostname verification can fall back to Common Name.
            # Go and modern clients require a SAN.
            san = call("openssl", "x509", "-in", str(cert), "-noout",
                       "-ext", "subjectAltName", timeout=5)
            if b"DNS:" not in san:
                raise ValueError("missing DNS subject alternative name")
            return call("openssl", "x509", "-in", str(cert), "-noout", "-enddate",
                        timeout=5).decode().strip().split("=", 1)[1]
    except (OSError, subprocess.SubprocessError, ssl.SSLError, IndexError) as error:
        raise ValueError("invalid, expired or untrusted TLS certificate") from error


def publish(record=None):
    with agent.redis_connect(privileged=True) as rdb:
        with rdb.pipeline(transaction=True) as tx:
            tx.delete(SERVICE)
            if record:
                tx.hset(SERVICE, mapping=record)
            tx.publish(f"{AGENT}/event/service-rspamd-scan-changed", json.dumps(
                {"key": SERVICE, "module_id": MODULE, "module_uuid": UUID}))
            tx.execute()


def active_record(config, host):
    return {"module_uuid": UUID, "node": NODE, "host": host, "port": str(PORT),
            "version": "1", "scheme": "https", "tls_name": config["tls_name"],
            "path": "/checkv2", "auth": "password-header",
            "max_bytes": str(config["max_bytes"]), "av_mode": config["av_mode"]}


def discover(rdb):
    providers = {}
    collisions = set()
    for record in agent.list_service_providers(rdb, "clamav-scan", "tcp"):
        module = record.get("module_id", "")
        if not re.fullmatch(r"clamav[1-9][0-9]*", module) or record.get("qualifier"):
            continue
        raw = rdb.hgetall(f"module/{module}/srv/tcp/clamav-scan")
        uuid = record.get("module_uuid") or ""
        node = record.get("node")
        try:
            if (not UUID_RE.fullmatch(uuid) or not node or raw["module_uuid"] != uuid
                    or raw["node"] != node or raw["host"] != mesh_host(rdb, node)
                    or raw["version"] != "1" or raw["scheme"] != "https"
                    or raw["path"] != "/v1/scan" or raw["auth"] != "bearer"):
                continue
            port, limit = int(raw["port"]), int(raw["max_bytes"])
            if not 1 <= port <= 65535 or limit < 1 or not HOST_RE.fullmatch(raw["tls_name"]):
                continue
        except (KeyError, TypeError, ValueError):
            continue
        if uuid in providers:
            collisions.add(uuid)
        providers[uuid] = {"host": raw["host"], "port": port, "tls_name": raw["tls_name"],
                           "max_bytes": limit, "module_id": module}
    return {uuid: value for uuid, value in providers.items() if uuid not in collisions}


def refresh(config=None):
    config = config if config is not None else read("policy.json", DEFAULTS)
    endpoints = {}
    if config["av_mode"] == "required":
        with agent.redis_connect(use_replica=True) as rdb:
            providers = discover(rdb)
        for uuid in config["av_uuids"]:
            provider = providers.get(uuid)
            binding = read(f"av/{uuid}.json", {})
            if provider and provider["tls_name"] == binding.get("tls_name"):
                endpoints[uuid] = provider
    expires = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=30)
    write_json("discovery.json", {"expires": expires.isoformat(), "endpoints": endpoints})


def configure(config, *, inactive_ok=False):
    if config["av_mode"] == "required" and not config["av_uuids"]:
        raise ValueError("required antivirus needs at least one selected provider UUID")
    with agent.redis_connect(use_replica=True) as rdb:
        host = mesh_host(rdb, NODE)
    activate = config.pop("activate_tls", False)
    staged = read("pending-tls.json", {}) if activate else {}
    if staged:
        bundle = (staged["certificate"] + "\n" + staged["private_key"]).encode()
        ca = staged["ca"].encode()
    elif (STATE / "server.pem").exists():
        bundle = (STATE / "server.pem").read_bytes()
        ca = (STATE / "server-ca.pem").read_bytes()
    else:
        bundle = ca = b""
    try:
        if not bundle or PORT == 0:
            raise ValueError("stage TLS material before enabling the gateway")
        check_name(config["tls_name"], host)
        expiry = validate_tls(bundle, ca, config["tls_name"])
    except (ValueError, OSError):
        if not inactive_ok:
            raise
        systemctl("stop", "rspamd-gateway.service")
        write_json("policy.json", config)
        publish()
        return
    refresh(config)
    # The gateway reads policy for each admission. Restart only when its
    # listener or TLS identity changes, with an ordered graceful drain.
    old = read("policy.json", DEFAULTS)
    new_listen = host_port(host, PORT)
    if staged or old["tls_name"] != config["tls_name"] or os.getenv("SCANNER_LISTEN") != new_listen:
        systemctl("stop", "rspamd-gateway.service")
        publish()
    if staged:
        write("server.pem", bundle)
        write("server-ca.pem", ca)
    agent.set_env("SCANNER_LISTEN", new_listen)
    write_json("certificate.json", {"not_after": expiry, "mesh_host": host})
    write_json("policy.json", config)
    systemctl("enable", "rspamd.service", "rspamd-gateway.service", "rspamd-discovery.timer")
    systemctl("start", *UNITS, "rspamd-discovery.timer")
    if staged:
        (STATE / "pending-tls.json").unlink(missing_ok=True)
    publish(active_record(config, host))


def grant(data, revoke=False):
    uuid = data["consumer_module_uuid"]
    if not UUID_RE.fullmatch(uuid):
        raise ValueError("invalid consumer UUID")
    grants = read("grants.json", {})
    if revoke:
        if grants.pop(uuid, None) is not None:
            write_json("grants.json", grants)
        return
    module = data["consumer_module_id"]
    with agent.redis_connect() as rdb:
        if rdb.hget("cluster/module_uuid", module) != uuid or not rdb.hget("cluster/module_node", module):
            raise ValueError("consumer ID and UUID do not match cluster inventory")
    verifier = data.get("verifier_key", data.get("token_sha256", ""))
    if not re.fullmatch(r"[a-f0-9]{64}", verifier):
        raise ValueError("invalid consumer verifier")
    if any(other != uuid and g["verifier"] == verifier for other, g in grants.items()):
        raise ValueError("verifier already assigned to another consumer")
    if grants.get(uuid, {}).get("verifier") != verifier:
        if uuid not in grants and len(grants) >= 128:
            raise ValueError("consumer grant limit reached")
        grants[uuid] = {"module_id": module, "verifier": verifier,
                        "changed": dt.datetime.now(dt.timezone.utc).isoformat()}
        write_json("grants.json", grants)


def health():
    status = read("status.json", {})
    try:
        stamp = dt.datetime.fromisoformat(status["time"])
        elapsed = dt.datetime.now(dt.timezone.utc) - stamp
        if dt.timedelta(0) <= elapsed < dt.timedelta(seconds=15):
            return status
    except (KeyError, TypeError, ValueError):
        pass
    return {}


def configuration():
    config = read("policy.json", DEFAULTS)
    data = read("certificate.json", {})
    grants = read("grants.json", {})
    probe = health()
    expiry = data.get("not_after")
    with agent.redis_connect(use_replica=True) as rdb:
        providers = discover(rdb)
        host = mesh_host(rdb, NODE)
    certificate_valid = bool(expiry and ssl.cert_time_to_seconds(expiry) > dt.datetime.now().timestamp()
                             and data.get("mesh_host") == host)
    data.update(config, ready=certificate_valid and probe.get("ready", False),
                worker_ready=probe.get("worker_ready", False),
                bayes_ready=probe.get("bayes_ready", False),
                av_status=probe.get("av_status", ""), last_provider=probe.get("last_provider", ""),
                endpoint=f"https://{config['tls_name']}:{PORT}/checkv2" if expiry else "",
                certificate_valid=certificate_valid,
                tls_staged=(STATE / "pending-tls.json").exists(),
                consumers=[{"uuid": uuid, "module_id": g["module_id"], "changed": g["changed"]}
                           for uuid, g in sorted(grants.items())],
                providers=[{"uuid": uuid, "credential_set": (STATE / f"av/{uuid}.json").exists(), **r}
                           for uuid, r in providers.items()])
    return data


def lifecycle(mode):
    if mode == "create":
        os.umask(0o077)
        (STATE / "av").mkdir(mode=0o700, exist_ok=True)
        (STATE / "worker").mkdir(mode=0o777, exist_ok=True)
        # Only the module user can traverse STATE. The mapped non-root
        # Rspamd UID must be able to bind inside this separately mounted directory.
        STATE.chmod(0o700)
        (STATE / "worker").chmod(0o777)
        (STATE / "rules").mkdir(mode=0o755, exist_ok=True)
        (STATE / "rules").chmod(0o755)
    elif mode == "destroy":
        systemctl("stop", "rspamd-discovery.timer", *UNITS)
        publish()
        (STATE / "grants.json").unlink(missing_ok=True)
    else:
        config = read("policy.json", DEFAULTS)
        if mode in {"restore", "clone"}:
            for name in ("grants.json", "discovery.json", "status.json", "pending-tls.json", "certificate.json"):
                (STATE / name).unlink(missing_ok=True)
        if mode == "clone":
            for name in ("server.pem", "server-ca.pem"):
                (STATE / name).unlink(missing_ok=True)
            for file in (STATE / "av").glob("*"):
                file.unlink()
        if config["tls_name"]:
            configure(config, inactive_ok=True)


def metrics():
    status = health()
    print(f"rspamd_ready {int(status.get('ready', False))}")
    for reason, count in sorted(status.get("counts", {}).items()):
        print(f'rspamd_scan_total{{result="{reason}"}} {count}')
    print(f"rspamd_scan_duration_seconds_sum {status.get('seconds_total', 0)}")
    print(f"rspamd_scan_duration_seconds_count {sum(status.get('counts', {}).values())}")
    print(f"rspamd_av_failover_total {status.get('failover_count', 0)}")


def secrets_input():
    # This utility is a node-local runagent command. Never expose it as a task:
    # queued NS8 tasks transiently hold their request payload in Redis.
    data = json.loads(sys.stdin.buffer.read(128 << 10))
    if sys.argv[2] == "tls":
        if set(data) != {"certificate", "private_key", "ca"} or not all(isinstance(v, str) for v in data.values()):
            raise ValueError("TLS input needs certificate, private key and CA PEM fields")
        write_json("pending-tls.json", data)
    elif sys.argv[2] == "av":
        uuid, token, name = data["uuid"], data["token"], data["tls_name"]
        if not UUID_RE.fullmatch(uuid) or not TOKEN_RE.fullmatch(token) or not HOST_RE.fullmatch(name):
            raise ValueError("invalid antivirus binding")
        ca = data.get("ca", "")
        if ca:
            ssl.create_default_context(cadata=ca)
        write_json(f"av/{uuid}.json", {"token": token, "tls_name": name, "ca": ca})
        (STATE / f"av/{uuid}.pem").unlink(missing_ok=True)
        refresh()
    elif sys.argv[2] in {"authorize", "revoke"}:
        grant(data, revoke=sys.argv[2] == "revoke")
    elif sys.argv[2] == "av-clear":
        uuid = data["uuid"]
        if not UUID_RE.fullmatch(uuid):
            raise ValueError("invalid antivirus provider UUID")
        (STATE / f"av/{uuid}.json").unlink(missing_ok=True)
        (STATE / f"av/{uuid}.pem").unlink(missing_ok=True)
        refresh()
    else:
        raise ValueError("unknown secret operation")


def main(command):
    try:
        if command == "read":
            print(json.dumps(configuration()))
        elif command == "metrics":
            metrics()
        elif command == "discover":
            # Starting a timer under the configuration lock never blocks the
            # configuration action. Its service runs independently.
            with locked():
                refresh()
        elif command == "event":
            if json.load(sys.stdin).get("module_uuid") in read("policy.json", DEFAULTS)["av_uuids"]:
                with locked():
                    refresh()
        else:
            with locked():
                if command == "configure":
                    configure(json.load(sys.stdin))
                elif command in {"authorize", "revoke"}:
                    user = os.getenv("AGENT_TASK_USER")
                    with agent.redis_connect() as rdb:
                        role = rdb.hget(f"roles/{user}", AGENT) if user and "/" not in user else ""
                    if "owner" not in [name.strip() for name in (role or "").split(",")]:
                        raise ValueError("scanner grants require the instance owner role")
                    grant(json.load(sys.stdin), revoke=command == "revoke")
                elif command == "secrets":
                    secrets_input()
                else:
                    lifecycle(command)
    except ValueError as error:
        # Do not print parser exceptions or the submitted material.
        if type(error) is ValueError:
            print(str(error), file=sys.stderr)
        else:
            print("Invalid scanner input", file=sys.stderr)
        sys.exit(2)
    except Exception:
        print("Scanner operation failed; check mesh, services and private state", file=sys.stderr)
        sys.exit(1)
