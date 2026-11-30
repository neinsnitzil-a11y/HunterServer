#!/usr/bin/env bash
# Installs the COD Hunter account server on a Linux box (Amazon Linux 2023, Ubuntu, Debian) as a service.
# Run from this folder on the server:   sudo bash setup.sh
# Safe to run again: it keeps your data, config and certificate, and just updates server.js.
#
# Storage: users' files go on the biggest disk. If you attached a big EBS volume (the 18 TB one), either
#   - it's already formatted and mounted: setup.sh finds it and puts the data on it, or
#   - it's brand new and empty:  sudo bash setup.sh --format-volume /dev/nvme1n1
#     (formats it as XFS, mounts it at /srv/codhunter and adds it to /etc/fstab; it refuses to touch a disk
#     that already has a filesystem or is mounted). Find the name with: lsblk
#   - or pick a folder yourself:  sudo bash setup.sh --data /some/folder
set -euo pipefail

DEST=/opt/codhunter-server
PORT=8443
DATA=""
FORMAT_DEV=""
while [ $# -gt 0 ]; do
  case "$1" in
    --data) DATA="$2"; shift 2 ;;
    --format-volume) FORMAT_DEV="$2"; shift 2 ;;
    *) echo "Unknown option $1 (use --data FOLDER or --format-volume /dev/…)"; exit 1 ;;
  esac
done
cd "$(dirname "$0")"

echo "== COD Hunter account server setup =="
[ "$(id -u)" = 0 ] || { echo "Run it with sudo."; exit 1; }

# 0. the big data volume
if [ -n "$FORMAT_DEV" ]; then
  [ -b "$FORMAT_DEV" ] || { echo "$FORMAT_DEV isn't a disk. Check the name with: lsblk"; exit 1; }
  if [ -n "$(blkid -o value -s TYPE "$FORMAT_DEV" 2>/dev/null || true)" ] || lsblk -no MOUNTPOINT "$FORMAT_DEV" | grep -q .; then
    echo "$FORMAT_DEV already has a filesystem or is in use: NOT formatting it (nothing on it was touched)."
    echo "If it's the data volume, mount it and run:  sudo bash setup.sh --data /its/mount/point"
    exit 1
  fi
  if lsblk -no TYPE "$FORMAT_DEV" | grep -q part || [ "$(lsblk -no PKNAME "$FORMAT_DEV" 2>/dev/null | head -1)" != "" ]; then
    echo "$FORMAT_DEV has partitions or is a partition of another disk: NOT formatting it."; exit 1
  fi
  size=$(lsblk -bdno SIZE "$FORMAT_DEV")
  echo "-- formatting $FORMAT_DEV ($((size / 1000000000000)) TB) as XFS, mounting at /srv/codhunter"
  command -v mkfs.xfs >/dev/null 2>&1 || { command -v dnf >/dev/null && dnf install -y xfsprogs || apt-get install -y xfsprogs; }
  mkfs.xfs -q -L codhunter "$FORMAT_DEV"
  mkdir -p /srv/codhunter
  uuid=$(blkid -o value -s UUID "$FORMAT_DEV")
  [ -n "$uuid" ] || { echo "Formatting $FORMAT_DEV didn't work (no filesystem id)."; exit 1; }
  grep -q "$uuid" /etc/fstab || echo "UUID=$uuid /srv/codhunter xfs defaults,noatime,nofail 0 2" >> /etc/fstab
  mount /srv/codhunter
  DATA=/srv/codhunter/data
fi
if [ -z "$DATA" ]; then
  # keep what config.json already says, unless it's still the default folder next to server.js
  DATA=$(node -e "try{const d=require('$DEST/config.json').data_dir||'';process.stdout.write(d.startsWith('/')?d:'')}catch(e){}" 2>/dev/null || true)
fi
if [ -z "$DATA" ]; then
  # the biggest mounted filesystem that isn't the system disk, if it's at least 500 GB
  big=$(df -B1 --output=target,size -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null | tail -n +2 |
        awk '$1 != "/" && $1 !~ /^\/(boot|efi)/ && $2 >= 500000000000 {print $2, $1}' | sort -rn | head -1 | cut -d' ' -f2-)
  if [ -n "$big" ]; then DATA="$big/codhunter-data"; else DATA="$DEST/data"; fi
fi
unmounted=$(lsblk -bdnpo NAME,SIZE,TYPE 2>/dev/null | awk '$3 == "disk" && $2 >= 500000000000 {print $1}' | while read -r d; do
  [ -z "$(lsblk -no MOUNTPOINT "$d" | tr -d '[:space:]')" ] && [ -z "$(blkid -o value -s TYPE "$d" 2>/dev/null || true)" ] &&
  [ "$(lsblk -no NAME "$d" | wc -l)" = 1 ] && echo "$d"; done || true)
if [ "$DATA" = "$DEST/data" ] && [ -n "$unmounted" ]; then
  echo "!! There's a big empty disk that isn't set up yet: $unmounted"
  echo "   Your users' files should go there, not on the small system disk. Run:"
  echo "     sudo bash setup.sh --format-volume $(echo "$unmounted" | head -1)"
  echo "   (or add --data /some/folder to use another place)."
  exit 1
fi
mkdir -p "$DATA"
echo "-- data folder: $DATA ($(df -h --output=avail "$DATA" | tail -1 | tr -d ' ') free)"

# 1. Node.js 18 or newer
need_node=1
if command -v node >/dev/null 2>&1; then
  major=$(node -p 'process.versions.node.split(".")[0]')
  [ "$major" -ge 18 ] && need_node=0
fi
if [ $need_node = 1 ]; then
  echo "-- installing Node.js"
  if command -v dnf >/dev/null 2>&1; then dnf install -y nodejs
  elif command -v apt-get >/dev/null 2>&1; then apt-get update -y && apt-get install -y nodejs
  else echo "Install Node.js 18+ yourself, then run this again."; exit 1; fi
fi
command -v openssl >/dev/null 2>&1 || { command -v dnf >/dev/null && dnf install -y openssl || apt-get install -y openssl; }
# distro Node can be too old (Ubuntu 22.04 ships v12): get a current one
major=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)
if [ "$major" -lt 18 ]; then
  echo "-- Node $major is too old, installing Node 20"
  if command -v dnf >/dev/null 2>&1; then dnf install -y nodejs20 && alternatives --set node /usr/bin/node-20 2>/dev/null || true
  else curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt-get install -y nodejs; fi
fi
major=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)
[ "$major" -ge 18 ] || { echo "Node.js 18+ is needed and couldn't be installed automatically."; exit 1; }
echo "-- node $(node --version)"

# 2. files + a service account that owns only this folder
id codhunter >/dev/null 2>&1 || useradd --system --home "$DEST" --shell /usr/sbin/nologin codhunter
mkdir -p "$DEST/certs"
# moving to a new data folder: bring the old data along (once)
if [ "$DATA" != "$DEST/data" ] && [ -d "$DEST/data/db" ] && [ ! -e "$DATA/db" ]; then
  echo "-- moving existing data from $DEST/data to $DATA"
  systemctl stop codhunter-server 2>/dev/null || true
  cp -a "$DEST/data/." "$DATA/" && mv "$DEST/data" "$DEST/data.moved-$(date +%Y%m%d)"
fi
install -m 0644 server.js "$DEST/server.js"
install -m 0644 sfu.js "$DEST/sfu.js"
install -m 0755 show_pin.sh "$DEST/show_pin.sh"
install -m 0755 storage_report.sh "$DEST/storage_report.sh"
[ -f "$DEST/config.json" ] || install -m 0644 config.example.json "$DEST/config.json"

# 3. a TLS certificate (self-signed, 10 years). The app pins its fingerprint, so no domain is needed.
if [ ! -f "$DEST/certs/server.key" ]; then
  ip=$(curl -s --max-time 3 http://checkip.amazonaws.com || true)
  san="DNS:codhunter"
  [ -n "$ip" ] && san="$san,IP:$ip"
  echo "-- making a certificate for ${ip:-this server}"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 -nodes \
    -keyout "$DEST/certs/server.key" -out "$DEST/certs/server.crt" -subj "/CN=codhunter" -addext "subjectAltName=$san" 2>/dev/null
fi
chmod 600 "$DEST/certs/server.key"

# 3b. WebRTC: node-datachannel (the media forwarder) + coturn (TURN relay for strict networks)
PUBIP=$(curl -s --max-time 3 http://checkip.amazonaws.com || true)
PRIVIP=$(hostname -I 2>/dev/null | awk '{print $1}')
if ! command -v npm >/dev/null 2>&1; then
  echo "-- installing npm"
  if command -v dnf >/dev/null 2>&1; then dnf install -y npm nodejs-npm 2>/dev/null || dnf install -y nodejs20-npm 2>/dev/null || true
  else apt-get install -y npm || true; fi
fi
WEBRTC=no
if command -v npm >/dev/null 2>&1; then
  echo "-- installing node-datachannel 0.33.7 (WebRTC)"
  [ -f "$DEST/package.json" ] || echo '{"name":"codhunter-server","private":true}' > "$DEST/package.json"
  if (cd "$DEST" && npm install --omit=dev --no-audit --no-fund node-datachannel@0.33.7 >/tmp/codh-npm.log 2>&1) &&
     (cd "$DEST" && node -e "require('node-datachannel')" 2>/dev/null); then
    WEBRTC=yes; echo "-- WebRTC forwarder ready ✓"
  else
    echo "-- node-datachannel didn't install (see /tmp/codh-npm.log). Calls still work over the TLS relay."
  fi
else
  echo "-- npm not available: skipping WebRTC (calls still work over the TLS relay)"
fi

TURN=no
if ! command -v turnserver >/dev/null 2>&1; then
  echo "-- installing coturn (TURN)"
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y coturn || true
  elif command -v dnf >/dev/null 2>&1; then dnf install -y coturn 2>/dev/null || echo "   (coturn isn't packaged for this Linux; TURN skipped — the WebRTC ports + TLS relay still work)"; fi
fi
TURNSECRET=""
if command -v turnserver >/dev/null 2>&1; then
  TURNSECRET=$(node -e "try{process.stdout.write(require('$DEST/config.json').turn_secret||'')}catch(e){}")
  [ -n "$TURNSECRET" ] || TURNSECRET=$(openssl rand -hex 24)
  TCONF=/etc/turnserver.conf; [ -d /etc/coturn ] && TCONF=/etc/coturn/turnserver.conf
  mkdir -p /etc/coturn
  install -m 0644 "$DEST/certs/server.crt" /etc/coturn/turn.crt
  install -m 0640 "$DEST/certs/server.key" /etc/coturn/turn.key
  getent group turnserver >/dev/null && chgrp turnserver /etc/coturn/turn.key || chmod 0644 /etc/coturn/turn.key
  cat > "$TCONF" <<TURNCONF
# written by COD Hunter setup.sh — TURN relay for calls (credentials come from the account server)
listening-port=3478
tls-listening-port=5349
min-port=49160
max-port=49200
fingerprint
use-auth-secret
static-auth-secret=$TURNSECRET
realm=codhunter
cert=/etc/coturn/turn.crt
pkey=/etc/coturn/turn.key
${PUBIP:+external-ip=$PUBIP${PRIVIP:+/$PRIVIP}}
no-cli
no-multicast-peers
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
${PUBIP:+allowed-peer-ip=$PUBIP}
${PRIVIP:+allowed-peer-ip=$PRIVIP}
total-quota=200
user-quota=12
TURNCONF
  [ -f /etc/default/coturn ] && sed -i 's/^#\?TURNSERVER_ENABLED=.*/TURNSERVER_ENABLED=1/' /etc/default/coturn
  systemctl enable coturn >/dev/null 2>&1 || true
  systemctl restart coturn && TURN=yes && echo "-- coturn running ✓" || echo "-- coturn didn't start: journalctl -u coturn -n 30"
fi

# tell the account server its public IP and the TURN secret (only fills in empty settings)
SIZE=$(df -B1 --output=size "$DATA" | tail -1 | tr -d ' ')
node - "$DEST/config.json" "$PUBIP" "$TURNSECRET" "$DATA" "$SIZE" <<'JS'
const fs = require('fs');
const [file, ip, secret, data, size] = process.argv.slice(2);
const c = JSON.parse(fs.readFileSync(file, 'utf8'));
// a new machine (new public IP) gets its own address; the TURN secret is kept
if (ip && c.sfu_public_ip !== ip) c.sfu_public_ip = ip;
if (secret && !c.turn_secret) c.turn_secret = secret;
c.data_dir = data;
// 25 GB per user is the default now (configs from before still say 10 GB: raise those, keep any other choice)
if (!c.quota_bytes || c.quota_bytes === 10 * 1024 ** 3) c.quota_bytes = 25 * 1024 ** 3;
// keep 0.5% of the disk free (at least 2 GB, at most 100 GB) so the server never fills it completely
const GiB = 1024 ** 3;
c.min_free_disk_bytes = Math.round(Math.min(100 * GiB, Math.max(2 * GiB, Number(size) * 0.005)));
fs.writeFileSync(file, JSON.stringify(c, null, 2) + '\n');
JS
chmod 640 "$DEST/config.json"
chown -R codhunter:codhunter "$DEST"
chown -R codhunter:codhunter "$DATA"
chmod 750 "$DATA"

# 4. the service
cat > /etc/systemd/system/codhunter-server.service <<UNIT
[Unit]
Description=COD Redemption Hunter account server
After=network-online.target
Wants=network-online.target

[Service]
User=codhunter
WorkingDirectory=$DEST
ExecStart=$(command -v node) $DEST/server.js
Restart=always
RestartSec=3
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
# check everything the server needs before starting it: folders, permissions, certificate, config
echo "-- checking the server can start"
if ! (cd "$DEST" && runuser -u codhunter -- "$(command -v node)" "$DEST/server.js" --check); then
  echo
  echo "!! The server can't start (the reason is on the STARTUP FAILED line above). Fix that and run setup.sh again."
  exit 1
fi
systemctl enable --now codhunter-server
systemctl restart codhunter-server
sleep 1
systemctl --no-pager --lines=3 status codhunter-server || true

# 5. host firewall (the AWS security group is separate, see below)
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=$PORT/tcp
  firewall-cmd --permanent --add-port=50000-50200/udp
  firewall-cmd --permanent --add-port=3478/udp --add-port=3478/tcp --add-port=5349/tcp --add-port=49160-49200/udp
  firewall-cmd --reload
elif command -v ufw >/dev/null 2>&1 && ufw status | grep -q active; then
  ufw allow $PORT/tcp
  ufw allow 50000:50200/udp
  ufw allow 3478 && ufw allow 5349/tcp && ufw allow 49160:49200/udp
fi

if curl -sk --max-time 5 "https://127.0.0.1:$PORT/health" | grep -q cod-hunter-accounts; then
  echo "-- health check: the server answers on port $PORT ✓"
else
  sleep 3
  if ! curl -sk --max-time 5 "https://127.0.0.1:$PORT/health" | grep -q cod-hunter-accounts; then
    echo "-- health check FAILED: the server isn't answering. Its last log lines:"
    journalctl -u codhunter-server -n 25 --no-pager -o cat 2>/dev/null | sed 's/^/     /' || true
    echo "   (full log: journalctl -u codhunter-server -n 100 --no-pager)"
  else
    echo "-- health check: the server answers on port $PORT ✓"
  fi
fi
fp=$(openssl x509 -in "$DEST/certs/server.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
echo
echo "== Done. The server runs on port $PORT and starts by itself after a reboot. =="
echo
echo "1) In the AWS console: EC2 → your instance → Security → security group → Edit inbound rules → add"
echo "   (source 0.0.0.0/0 for each, and ::/0 for IPv6):"
echo "     Custom TCP  $PORT            the app's connection (needed)"
echo "     Custom UDP  50000-50200      WebRTC voice/video        (WebRTC: $WEBRTC)"
echo "     Custom UDP  3478  + Custom TCP 3478 + Custom TCP 5349   TURN (coturn: $TURN)"
echo "     Custom UDP  49160-49200      TURN relay ports"
echo "   Without the UDP rules calls still work, just through the slower TLS relay."
echo "2) Paste this certificate fingerprint into backend/server/server_pin.txt in the app's source, then build the app:"
echo
echo "   $fp"
echo
echo "3) Put your own username in $DEST/config.json → \"admins\", then: sudo systemctl restart codhunter-server"
echo "   Storage report any time:  sudo bash $DEST/storage_report.sh"
echo "   Logs: journalctl -u codhunter-server -f        Data: $DATA (back it up: EBS snapshots of the volume)"
