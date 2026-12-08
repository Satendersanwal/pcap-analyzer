#!/usr/bin/env bash
# Capture the generator's traffic into samples/sample_http.pcap.
#
# Steps: start the mock API (HTTP :8000 and HTTPS :8443), start a packet capture on
# the loopback interface, run the traffic generator, then stop everything.
# The HTTPS session keys are saved to samples/sample_tls.keylog so the TLS part
# of the capture can be decrypted later with --keylog.
#
# Needs root for packet capture:  sudo ./capture.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SAMPLES="$HERE/../samples"
OUT="${1:-$SAMPLES/sample_http.pcap}"
KEYLOG="${KEYLOG:-$SAMPLES/sample_tls.keylog}"
PY="${PYTHON:-python3}"

# Loopback is "lo" on Linux and "lo0" on macOS.
if [[ "$(uname)" == "Darwin" ]]; then IFACE="${IFACE:-lo0}"; else IFACE="${IFACE:-lo}"; fi

mkdir -p "$SAMPLES"
rm -f "$KEYLOG"

# Self-signed certificate for the HTTPS server (created once).
if [[ ! -f "$HERE/cert.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=secure.shop.local" \
    -keyout "$HERE/key.pem" -out "$HERE/cert.pem" 2>/dev/null
fi

PIDS=()
cleanup() { for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT

"$PY" "$HERE/mock_api.py" --port 8000 & PIDS+=($!)
"$PY" "$HERE/mock_api.py" --port 8443 --tls "$HERE/cert.pem" "$HERE/key.pem" & PIDS+=($!)
# Wait until both servers accept connections (uvicorn needs a moment to start).
for port in 8000 8443; do
  for _ in $(seq 50); do
    "$PY" -c "import socket,sys; socket.create_connection(('127.0.0.1', $port), 0.2)" 2>/dev/null && break
    sleep 0.2
  done
done

if command -v tcpdump >/dev/null 2>&1; then
  echo "capturing with tcpdump on $IFACE"
  # -s 0: full packets, -U: write each packet immediately
  tcpdump -i "$IFACE" -s 0 -U -w "$OUT" 'tcp port 8000 or tcp port 8443' & CAP=$!; PIDS+=($CAP)
else
  echo "tcpdump not found, using pycapture.py (Linux only)"
  "$PY" "$HERE/pycapture.py" --iface "$IFACE" --ports 8000 8443 --out "$OUT" & CAP=$!; PIDS+=($CAP)
fi
sleep 1

SSLKEYLOGFILE="$KEYLOG" "$PY" "$HERE/generate_traffic.py"
sleep 1
kill -INT "$CAP"; wait "$CAP" || true
echo "saved $OUT (TLS keys: $KEYLOG)"
