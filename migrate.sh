#!/usr/bin/env bash
# Moves the account server from the old machine to this one: accounts, chats, servers, files and the TLS
# certificate (so the fingerprint in server_pin.txt stays the same).
#
# Run it ON THE NEW SERVER, after setup.sh:
#   sudo bash migrate.sh OLD_IP /path/to/your-key.pem            (ssh user ec2-user)
#   sudo bash migrate.sh OLD_IP /path/to/your-key.pem ubuntu     (another ssh user)
# Add --keep-new-cert to keep this machine's own certificate instead (then every app needs the new fingerprint).
#
# The old server is stopped while copying (a few minutes of downtime) and left switched off, with all its
# data still there. Nothing on the old machine is deleted.
set -euo pipefail

OLD="${1:-}"; KEY="${2:-}"; SSHUSER=ec2-user; KEEPCERT=0
[ -n "$OLD" ] && [ -n "$KEY" ] || { sed -n '2,12p' "$0"; exit 1; }
shift 2
for a in "$@"; do
  case "$a" in
    --keep-new-cert) KEEPCERT=1 ;;
    -*) echo "Unknown option $a"; exit 1 ;;
    *) SSHUSER="$a" ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "Run it with sudo."; exit 1; }
DEST=/opt/codhunter-server
[ -f "$DEST/config.json" ] || { echo "Run setup.sh on this machine first."; exit 1; }
[ -r "$KEY" ] || { echo "Can't read the key file $KEY"; exit 1; }
chmod 600 "$KEY" 2>/dev/null || true
SSH=(ssh -i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 "$SSHUSER@$OLD")

echo "== moving the account server from $OLD to this machine =="
OLDDATA=$("${SSH[@]}" "sudo node -e \"const p=require('path');let d='data';try{d=require('$DEST/config.json').data_dir||d}catch(e){};process.stdout.write(p.resolve('$DEST',d))\"") ||
  { echo "Can't log in to $OLD (check the IP, the key, and that port 22 is open to this machine)."; exit 1; }
"${SSH[@]}" "sudo test -f '$OLDDATA/db/state.json'" || { echo "No account data found on $OLD in $OLDDATA."; exit 1; }
SIZE=$("${SSH[@]}" "sudo du -sb '$OLDDATA' | cut -f1")
NEWDATA=$(node -e "process.stdout.write(require('path').resolve('$DEST', require('$DEST/config.json').data_dir || 'data'))")
FREE=$(df -B1 --output=avail "$(dirname "$NEWDATA")" | tail -1 | tr -d ' ')
echo "-- old data: $OLDDATA ($((SIZE / 1048576)) MB) → new: $NEWDATA ($((FREE / 1073741824)) GB free)"
[ "$SIZE" -lt "$FREE" ] || { echo "Not enough space here."; exit 1; }

echo "-- stopping the old server (its data stays there)"
"${SSH[@]}" "sudo systemctl stop codhunter-server && sudo systemctl disable codhunter-server" >/dev/null 2>&1 || true
systemctl stop codhunter-server

STAMP=$(date +%Y%m%d-%H%M%S)
if [ -d "$NEWDATA" ] && [ -n "$(ls -A "$NEWDATA" 2>/dev/null)" ]; then
  mv "$NEWDATA" "$NEWDATA.before-migrate-$STAMP"
fi
mkdir -p "$NEWDATA"
echo "-- copying data"
"${SSH[@]}" "sudo tar -C '$OLDDATA' -cf - ." | tar -C "$NEWDATA" -xf -
[ -f "$NEWDATA/db/state.json" ] || { echo "The copy didn't arrive. The old server is stopped: start it again with
  ssh -i $KEY $SSHUSER@$OLD 'sudo systemctl enable --now codhunter-server'"; exit 1; }

if [ $KEEPCERT = 0 ]; then
  echo "-- copying the certificate (the fingerprint stays the same, so apps don't need a new one)"
  mkdir -p "$DEST/certs.new-$STAMP" && cp -a "$DEST/certs/." "$DEST/certs.new-$STAMP/"
  "${SSH[@]}" "sudo tar -C '$DEST/certs' -cf - server.crt server.key" | tar -C "$DEST/certs" -xf -
  chmod 600 "$DEST/certs/server.key"
  if [ -d /etc/coturn ] && [ -f /etc/coturn/turn.crt ]; then  # coturn uses the same certificate
    install -m 0644 "$DEST/certs/server.crt" /etc/coturn/turn.crt
    install -m 0640 "$DEST/certs/server.key" /etc/coturn/turn.key
    getent group turnserver >/dev/null && chgrp turnserver /etc/coturn/turn.key || chmod 0644 /etc/coturn/turn.key
    systemctl restart coturn 2>/dev/null || true
  fi
fi

echo "-- merging settings (your admins, quotas and limits come along; this machine keeps its IP, disk and TURN secret)"
"${SSH[@]}" "sudo cat '$DEST/config.json'" > "/tmp/codh-old-config-$STAMP.json"
node - "$DEST/config.json" "/tmp/codh-old-config-$STAMP.json" <<'JS'
const fs = require('fs');
const [mine, theirs] = process.argv.slice(2);
const n = JSON.parse(fs.readFileSync(mine, 'utf8')), o = JSON.parse(fs.readFileSync(theirs, 'utf8'));
const keep = ['data_dir', 'sfu_public_ip', 'turn_secret', 'turn_host', 'min_free_disk_bytes', 'tls_cert', 'tls_key'];
const out = Object.assign({}, n, o);
for (const k of keep) if (n[k] !== undefined) out[k] = n[k]; else delete out[k];
if (!out.quota_bytes || out.quota_bytes === 10 * 1024 ** 3) out.quota_bytes = 25 * 1024 ** 3;  // the new default
fs.writeFileSync(mine, JSON.stringify(out, null, 2) + '\n');
JS
rm -f "/tmp/codh-old-config-$STAMP.json"
chown -R codhunter:codhunter "$NEWDATA" "$DEST"
chmod 640 "$DEST/config.json"

systemctl start codhunter-server
sleep 2
if curl -sk --max-time 5 "https://127.0.0.1:8443/health" | grep -q cod-hunter-accounts; then
  echo "-- health check: the server answers on port 8443 ✓"
else
  echo "-- health check FAILED: journalctl -u codhunter-server -n 50"
fi
users=$(node -e "const s=require('$NEWDATA/db/state.json');process.stdout.write(String(Object.keys(s.users||{}).length))" 2>/dev/null || echo '?')
fp=$(openssl x509 -in "$DEST/certs/server.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
echo
echo "== Done: $users accounts moved. =="
echo "Certificate fingerprint (server_pin.txt): $fp"
[ $KEEPCERT = 1 ] && echo "   (this machine's own certificate: paste it into backend/server/server_pin.txt and rebuild the app)"
echo "The old server ($OLD) is stopped and won't start on reboot. Its data is untouched; to go back:"
echo "   ssh -i $KEY $SSHUSER@$OLD 'sudo systemctl enable --now codhunter-server'"
