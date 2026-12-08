#!/usr/bin/venv/bash
set -euo pipefail
INTERFACE="${1:-wlo1}"
DURATION="${2:-60}"
OUTPUT_FILE="${3:-data/capture.csv}"

echo "[*] Capturing on '$INTERFACE' for ${DURATION}s -> $OUTPUT_FILE"

tshark -i "$INTERFACE" -a duration:"$DURATION" -T fields -E header=y -E separator=, -E quote=d -e frame.time_delta -e ip.src -e ip.dst -e ip.proto -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e frame.len -e tcp.flags > "$OUTPUT_FILE"

echo "[+] Done. Total line written (including header): $(wc -l < "$OUTPUT_FILE")"
