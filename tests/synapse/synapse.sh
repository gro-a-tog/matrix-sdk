#!/bin/sh
# Runs a Synapse homeserver on this machine, for the tests that need a
# real server: matrix-sdk's own and the Matrix client's. matrix-fake
# answers as the specification says; Synapse answers as the servers that
# people use do, and the two differ.
#
# Synapse runs in a rootless podman container. It listens on 127.0.0.1
# alone, federates with no server, asks no key server, and keeps its data
# in $SYNAPSE_DATA, by default
# ${XDG_DATA_HOME:-$HOME/.local/share}/matrix-sdk-synapse, outside every
# repository. Its server name is `localhost`, so a user is
# @NAME:localhost. No one registers but through this script, and rate
# limits are high enough for tests.
#
#   tests/synapse/synapse.sh start                   makes the data at the first start, starts the server and waits until it answers
#   tests/synapse/synapse.sh register NAME PASSWORD  makes a user; one that exists is left as it is
#   tests/synapse/synapse.sh url                     prints the server's address
#   tests/synapse/synapse.sh prune MINUTES [PREFIX...]  deletes the devices that no request has used for MINUTES, of every user or of those whose names start with a PREFIX
#   tests/synapse/synapse.sh status                  prints whether it runs, and its version
#   tests/synapse/synapse.sh logs                    prints its log
#   tests/synapse/synapse.sh stop                    stops it and keeps its data
#   tests/synapse/synapse.sh reset                   stops it and deletes its data
#
# Several lanes share one server, so each names its users after itself,
# as `media-alice`, and none resets the server while another may use it.
# The passwords are for this server alone, which only this machine
# reaches.
#
# A test that signs in again leaves its old device on the server, and
# everyone who writes to that user then encrypts for it. A test signs out
# the devices it leaves, and `prune` deletes what one left anyway. It
# deletes a device with its keys through Synapse's admin API, as an admin
# that it registers with the server's shared secret, whose token it keeps
# in the data directory. A device that a running client syncs with is
# used every 30 seconds, so a prune of 30 minutes or more leaves it alone.
#
# The image is pinned by its digest: Synapse 1.167.1, pulled on
# 2026-12-17. Synapse is a test server here, outside matrix-sdk and the
# client; its image ships compiled parts, and nothing here builds them.
set -eu
image=docker.io/matrixdotorg/synapse@sha256:0d66e0a2bdfc5d4e2c926ad6b2c6a7ed88232dea635ac8d0fa73a797b536bb6c
name=matrix-sdk-synapse
data=${SYNAPSE_DATA:-${XDG_DATA_HOME:-$HOME/.local/share}/matrix-sdk-synapse}
port=${SYNAPSE_PORT:-8008}
url=http://localhost:$port
user="$(id -u):$(id -g)"

# The settings this script gives over what Synapse generates.
overrides='
import yaml
path = "/data/homeserver.yaml"
config = yaml.safe_load(open(path))
many = {"per_second": 1000, "burst_count": 1000}
config.update({
    "enable_registration": False,
    "federation_domain_whitelist": [],
    "trusted_key_servers": [],
    "suppress_key_server_warning": True,
    "report_stats": False,
    "max_upload_size": "200M",
    "rc_message": many,
    "rc_registration": many,
    "rc_login": {"address": many, "account": many, "failed_attempts": many},
    "rc_joins": {"local": many, "remote": many},
    "rc_joins_per_room": many,
    "rc_invites": {"per_room": many, "per_user": many, "per_issuer": many},
    "rc_admin_redaction": many,
    "rc_3pid_validation": many,
    "rc_media_create": many,
    "rc_room_creation": many,
    "rc_presence": {"per_user": many},
    "rc_delayed_event_mgmt": many,
    "rc_reports": many,
})
yaml.safe_dump(config, open(path, "w"), sort_keys=False)
'

isRunning() {
    [ "$(podman container inspect --format '{{.State.Running}}' "$name" 2>/dev/null)" = true ]
}

waitForServer() {
    tries=0
    until curl -fsS "$url/health" > /dev/null 2>&1; do
        tries=$((tries + 1))
        if [ "$tries" -gt 120 ]; then
            echo "synapse.sh: the server did not answer at $url/health within 60 seconds; its log:" >&2
            podman logs --tail 40 "$name" >&2
            exit 1
        fi
        sleep 0.5
    done
}

case "${1:-}" in
start)
    if ! [ -f "$data/homeserver.yaml" ]; then
        mkdir -p "$data"
        podman run --rm --userns=keep-id --user "$user" -v "$data:/data" \
            -e SYNAPSE_SERVER_NAME=localhost -e SYNAPSE_REPORT_STATS=no \
            "$image" generate
        podman run --rm --userns=keep-id --user "$user" -v "$data:/data" \
            --entrypoint python "$image" -c "$overrides"
    fi
    if isRunning; then
        :
    elif podman container exists "$name"; then
        podman start "$name" > /dev/null
    else
        podman run -d --name "$name" --userns=keep-id --user "$user" \
            -v "$data:/data" -p "127.0.0.1:$port:8008" "$image" > /dev/null
    fi
    waitForServer
    echo "synapse.sh: Synapse answers at $url"
    ;;
register)
    [ $# -eq 3 ] || { echo "usage: synapse.sh register NAME PASSWORD" >&2; exit 2; }
    isRunning || { echo "synapse.sh: the server is not running; run synapse.sh start" >&2; exit 1; }
    if out=$(podman exec "$name" register_new_matrix_user -c /data/homeserver.yaml \
        -u "$2" -p "$3" --no-admin http://localhost:8008 2>&1); then
        echo "synapse.sh: made @$2:localhost"
    elif printf '%s' "$out" | grep -q 'User ID already taken'; then
        echo "synapse.sh: @$2:localhost exists already"
    else
        printf '%s\n' "$out" >&2
        exit 1
    fi
    ;;
prune)
    [ $# -ge 2 ] || { echo "usage: synapse.sh prune MINUTES [PREFIX...]" >&2; exit 2; }
    isRunning || { echo "synapse.sh: the server is not running; run synapse.sh start" >&2; exit 1; }
    minutes=$2
    shift 2
    python3 -I - "$url" "$data" "$minutes" "$@" <<'EOF'
import hashlib, hmac, json, os, re, secrets, sys, time, urllib.error, urllib.parse, urllib.request

url, data, minutes, prefixes = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]
token_path = os.path.join(data, "admin-token")

def call(method, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    payload = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url + path, data=payload, method=method, headers=headers)
    with urllib.request.urlopen(request) as response:
        return json.load(response)

def adminToken():
    if os.path.exists(token_path):
        token = open(token_path).read().strip()
        try:
            call("GET", "/_matrix/client/v3/account/whoami", token=token)
            return token
        except urllib.error.HTTPError:
            pass
    config = open(os.path.join(data, "homeserver.yaml")).read()
    secret = re.search(r"^registration_shared_secret:\s*(.+)$", config, re.M).group(1).strip().strip("'\"")
    nonce = call("GET", "/_synapse/admin/v1/register")["nonce"]
    user = "synapse-sh-admin-" + secrets.token_hex(4)
    password = secrets.token_urlsafe(24)
    mac = hmac.new(secret.encode(), digestmod=hashlib.sha1)
    mac.update(b"\x00".join(part.encode() for part in (nonce, user, password, "admin")))
    answer = call("POST", "/_synapse/admin/v1/register", {
        "nonce": nonce, "username": user, "password": password, "admin": True, "mac": mac.hexdigest(),
    })
    fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(answer["access_token"])
    return answer["access_token"]

token = adminToken()
cutoff = (time.time() - minutes * 60) * 1000
users = call("GET", "/_synapse/admin/v2/users?from=0&limit=10000&guests=false&deactivated=false", token=token)["users"]
total = 0
for user in users:
    name = user["name"]
    local = name[1:].split(":", 1)[0]
    if user.get("admin") or (prefixes and not any(local.startswith(p) for p in prefixes)):
        continue
    quoted = urllib.parse.quote(name, safe="")
    devices = call("GET", f"/_synapse/admin/v2/users/{quoted}/devices", token=token)["devices"]
    idle = [d["device_id"] for d in devices if (d.get("last_seen_ts") or 0) < cutoff]
    if idle:
        call("POST", f"/_synapse/admin/v2/users/{quoted}/delete_devices", {"devices": idle}, token=token)
        print(f"synapse.sh: deleted {len(idle)} of {len(devices)} devices of {name}")
        total += len(idle)
print(f"synapse.sh: deleted {total} devices unused for {minutes} minutes")
EOF
    ;;
url)
    echo "$url"
    ;;
status)
    if isRunning; then
        echo "synapse.sh: running at $url, $(curl -fsS "$url/_matrix/federation/v1/version" 2>/dev/null || echo 'no version')"
    else
        echo "synapse.sh: not running"
        exit 1
    fi
    ;;
logs)
    podman logs "$name"
    ;;
stop)
    podman stop "$name" > /dev/null 2>&1 || true
    podman rm "$name" > /dev/null 2>&1 || true
    echo "synapse.sh: stopped"
    ;;
reset)
    podman stop "$name" > /dev/null 2>&1 || true
    podman rm "$name" > /dev/null 2>&1 || true
    podman unshare rm -rf "$data"
    echo "synapse.sh: stopped and deleted $data"
    ;;
*)
    echo "usage: synapse.sh start | register NAME PASSWORD | prune MINUTES [PREFIX...] | url | status | logs | stop | reset" >&2
    exit 2
    ;;
esac
