#!/bin/sh
# Turns a fresh Debian or Ubuntu machine into an isolated Bytewharf runner: one that may run
# pipelines of people you do not trust.
#
#   - Steps run in containers under gVisor (runsc), a user-space kernel, so a job that breaks
#     out of its container lands in gVisor's sandbox, not on this machine's kernel.
#   - Jobs reach the internet but not private networks, the cloud metadata service or this
#     machine itself (only the Bytewharf server, for its container registry).
#   - Containers of concurrent jobs cannot talk to each other.
#   - Each step gets memory, CPU and process limits.
#   - The runner refuses to start if any of this is missing, and tells the server it runs in
#     isolated mode; the server gives untrusted projects' jobs only to runners that do and that
#     an admin marked isolated.
#
# Use a machine (a VM or cloud instance) that does nothing else and holds no other secrets.
#
# Usage, as root:
#   BYTEWHARF_URL=https://bytewharf.example.com \
#   BYTEWHARF_RUNNER_TOKEN=bwr_... \
#   BYTEWHARF_RUNNER_BIN=./bytewharf-runner \
#   sh setup-isolated-runner.sh
#
# Optional: BYTEWHARF_RUNNER_LABELS (default linux,isolated), BYTEWHARF_RUNNER_CONCURRENCY (1),
# BYTEWHARF_RUNNER_MEMORY (4g), BYTEWHARF_RUNNER_CPUS (2), BYTEWHARF_RUNNER_PIDS_LIMIT (2048),
# BYTEWHARF_ALLOW_HTTP=1 to accept an http:// server URL (secrets then cross the network in the
# clear: only for a server on the same private network).
#
# Running it again updates the configuration and restarts the runner.
set -eu

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
[ "$(uname -s)" = Linux ] || die "isolated runners need Linux"
command -v apt-get >/dev/null 2>&1 || die "this script supports Debian and Ubuntu (apt)"

: "${BYTEWHARF_URL:?set BYTEWHARF_URL to the server's address, e.g. https://bytewharf.example.com}"
: "${BYTEWHARF_RUNNER_TOKEN:?set BYTEWHARF_RUNNER_TOKEN to the token shown when you registered the runner}"
case "$BYTEWHARF_RUNNER_TOKEN" in bwr_*) ;; *) die "BYTEWHARF_RUNNER_TOKEN does not look like a runner token (bwr_...)" ;; esac
case "$BYTEWHARF_URL" in
  https://*) ;;
  http://*) [ "${BYTEWHARF_ALLOW_HTTP:-}" = 1 ] || die "BYTEWHARF_URL is not https: job secrets would cross the network unencrypted (set BYTEWHARF_ALLOW_HTTP=1 to accept that)" ;;
  *) die "BYTEWHARF_URL must start with https://" ;;
esac
BIN_SRC=${BYTEWHARF_RUNNER_BIN:-/usr/local/bin/bytewharf-runner}
[ -f "$BIN_SRC" ] || die "no runner binary at $BIN_SRC: build it with 'cargo build --release --bin bytewharf-runner' for this machine's architecture, copy it here and set BYTEWHARF_RUNNER_BIN"

LABELS=${BYTEWHARF_RUNNER_LABELS:-linux,isolated}
CONCURRENCY=${BYTEWHARF_RUNNER_CONCURRENCY:-1}
MEMORY=${BYTEWHARF_RUNNER_MEMORY:-4g}
CPUS=${BYTEWHARF_RUNNER_CPUS:-2}
PIDS=${BYTEWHARF_RUNNER_PIDS_LIMIT:-2048}

# The server's host and port, which jobs may reach (its registry) even on a private network.
hostport=${BYTEWHARF_URL#*://}
hostport=${hostport%%/*}
case "$hostport" in
  \[*\]*) die "IPv6 server addresses are not supported by this script; use a host name" ;;
  *:*) SERVER_HOST=${hostport%:*}; SERVER_PORT=${hostport##*:} ;;
  *) SERVER_HOST=$hostport
     case "$BYTEWHARF_URL" in https://*) SERVER_PORT=443 ;; *) SERVER_PORT=80 ;; esac ;;
esac

export DEBIAN_FRONTEND=noninteractive

say "installing Docker, iptables and gVisor"
apt-get update -q
apt-get install -y -q ca-certificates curl gnupg iptables docker.io
install -d -m 0755 /usr/share/keyrings
curl -fsSL https://gvisor.dev/archive.key | gpg --batch --yes --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  > /etc/apt/sources.list.d/gvisor.list
apt-get update -q
apt-get install -y -q runsc

say "configuring Docker: no traffic between containers, public DNS, gVisor runtime"
install -d -m 0755 /etc/docker
# Public resolvers: a cloud's own resolver usually sits on a private or link-local address,
# which jobs are not allowed to reach.
cat > /etc/docker/daemon.json <<'EOF'
{
  "icc": false,
  "dns": ["1.1.1.1", "8.8.8.8"],
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
EOF
runsc install
systemctl enable docker >/dev/null 2>&1 || true
systemctl restart docker
docker info --format '{{json .Runtimes}}' | grep -q '"runsc"' || die "Docker does not list the runsc runtime after installing gVisor"

say "installing the firewall for job containers"
cat > /usr/local/sbin/bytewharf-runner-firewall <<EOF
#!/bin/sh
# Keeps job containers (on docker0) away from private networks, the metadata service and this
# machine; only the Bytewharf server ($SERVER_HOST:$SERVER_PORT) is allowed among private addresses.
set -eu
SERVER_HOST='$SERVER_HOST'
SERVER_PORT='$SERVER_PORT'
EOF
cat >> /usr/local/sbin/bytewharf-runner-firewall <<'EOF'
chain() { iptables -N "$1" 2>/dev/null || true; iptables -F "$1"; }
hook() { iptables -C "$1" -i docker0 -j "$2" 2>/dev/null || iptables -I "$1" 1 -i docker0 -j "$2"; }

# Forwarded traffic: from job containers to anywhere but this machine.
chain BW-JOBS-OUT
iptables -A BW-JOBS-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
for ip in $(getent ahostsv4 "$SERVER_HOST" | awk '{print $1}' | sort -u); do
  iptables -A BW-JOBS-OUT -d "$ip" -p tcp --dport "$SERVER_PORT" -j RETURN
done
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
           192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
  iptables -A BW-JOBS-OUT -d "$net" -j REJECT --reject-with icmp-net-prohibited
done
iptables -A BW-JOBS-OUT -j RETURN
hook DOCKER-USER BW-JOBS-OUT

# Traffic to this machine itself (its SSH, Docker, anything listening): only replies.
chain BW-JOBS-IN
iptables -A BW-JOBS-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A BW-JOBS-IN -j REJECT --reject-with icmp-host-prohibited
hook INPUT BW-JOBS-IN

# Job containers get no IPv6 (Docker's default bridge has none); refuse it outright anyway.
if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -C INPUT -i docker0 -j DROP 2>/dev/null || ip6tables -I INPUT 1 -i docker0 -j DROP
  ip6tables -C FORWARD -i docker0 -j DROP 2>/dev/null || ip6tables -I FORWARD 1 -i docker0 -j DROP
fi
EOF
chmod 0755 /usr/local/sbin/bytewharf-runner-firewall
/usr/local/sbin/bytewharf-runner-firewall

say "installing the runner"
install -m 0755 "$BIN_SRC" /usr/local/bin/bytewharf-runner.new
mv /usr/local/bin/bytewharf-runner.new /usr/local/bin/bytewharf-runner
id bytewharf-runner >/dev/null 2>&1 || useradd --system --home-dir /var/lib/bytewharf-runner --create-home --shell /usr/sbin/nologin bytewharf-runner
# Membership of the docker group is root on this machine: fine on a machine that does nothing
# else. Job code never runs here directly: only in gVisor containers.
usermod -aG docker bytewharf-runner
install -d -m 0750 /etc/bytewharf
umask 077
cat > /etc/bytewharf/runner.env <<EOF
BYTEWHARF_URL=$BYTEWHARF_URL
BYTEWHARF_RUNNER_TOKEN=$BYTEWHARF_RUNNER_TOKEN
BYTEWHARF_RUNNER_EXECUTOR=docker
BYTEWHARF_RUNNER_ISOLATED=1
BYTEWHARF_RUNNER_RUNTIME=runsc
BYTEWHARF_RUNNER_LABELS=$LABELS
BYTEWHARF_RUNNER_CONCURRENCY=$CONCURRENCY
BYTEWHARF_RUNNER_MEMORY=$MEMORY
BYTEWHARF_RUNNER_CPUS=$CPUS
BYTEWHARF_RUNNER_PIDS_LIMIT=$PIDS
EOF
chown root:bytewharf-runner /etc/bytewharf/runner.env
chmod 0640 /etc/bytewharf/runner.env
umask 022

cat > /etc/systemd/system/bytewharf-runner.service <<'EOF'
[Unit]
Description=Bytewharf isolated runner
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
User=bytewharf-runner
Group=bytewharf-runner
WorkingDirectory=/var/lib/bytewharf-runner
EnvironmentFile=/etc/bytewharf/runner.env
# The firewall again, after Docker (re)starts: it must be in place before any job runs.
ExecStartPre=+/usr/local/sbin/bytewharf-runner-firewall
ExecStart=/usr/local/bin/bytewharf-runner
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/bytewharf-runner

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable bytewharf-runner >/dev/null
systemctl restart bytewharf-runner

say "checking a sandboxed container"
kernel=$(docker run --rm --runtime runsc alpine:3 dmesg 2>/dev/null | head -n 1 || true)
case "$kernel" in
  *gVisor*) say "gVisor is running job containers" ;;
  *) die "a test container did not run under gVisor (got: ${kernel:-nothing})" ;;
esac
if docker run --rm --runtime runsc alpine:3 wget -q -T 5 -O /dev/null http://169.254.169.254/ 2>/dev/null; then
  die "a test container reached the cloud metadata service: the firewall is not working"
fi
say "the metadata service is blocked for jobs"

sleep 3
if systemctl is-active --quiet bytewharf-runner; then
  say "runner started. In Bytewharf, under Settings > Runners, mark this runner isolated, then"
  say "turn on 'Run untrusted pipelines only on isolated runners' in the admin settings."
else
  journalctl -u bytewharf-runner -n 30 --no-pager >&2 || true
  die "the runner did not start (log above)"
fi
