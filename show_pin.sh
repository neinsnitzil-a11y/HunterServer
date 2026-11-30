#!/usr/bin/env bash
# Prints the account server's certificate fingerprint: the line that goes into backend/server/server_pin.txt.
# Run it ON the server (over SSH), never copy the fingerprint from a connection test: that's what pinning protects.
set -euo pipefail
CRT=${1:-/opt/codhunter-server/certs/server.crt}
[ -r "$CRT" ] || { echo "Can't read $CRT (run with sudo, or pass the certificate's path)"; exit 1; }
fp=$(openssl x509 -in "$CRT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
echo "$fp"
echo "valid until: $(openssl x509 -in "$CRT" -noout -enddate | cut -d= -f2)" >&2
