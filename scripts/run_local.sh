#!/usr/bin/env bash
# Run both services locally without Docker (for CI / environments without a
# container runtime). Uses the venv given by $VENV_PY (default /tmp/venvtest).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${VENV_PY:-/tmp/venvtest/bin/python}"
export SEG1_CIDR="${SEG1_CIDR:-10.10.1.0/24}"
export SEG2_CIDR="${SEG2_CIDR:-10.10.2.0/24}"
export DNS_DOMAIN="${DNS_DOMAIN:-intranet.local}"
export DNS_TTL_MAX="${DNS_TTL_MAX:-300}"
export DNS_POLL_INTERVAL="${DNS_POLL_INTERVAL:-0.2}"
export DNS_DATA_DIR="${DNS_DATA_DIR:-$ROOT/.local-data}"
export API_LISTEN_PORT="${API_LISTEN_PORT:-8080}"
export DNS_LISTEN_PORT="${DNS_LISTEN_PORT:-5354}"

mkdir -p "$DNS_DATA_DIR"
cd "$ROOT"

echo "starting API on :$API_LISTEN_PORT and DNS on udp/:$DNS_LISTEN_PORT, data=$DNS_DATA_DIR"
"$PY" -m uvicorn app.api:app --host 127.0.0.1 --port "$API_LISTEN_PORT" >"$ROOT/.local-api.log" 2>&1 &
API_PID=$!
"$PY" -m app.run_dns >"$ROOT/.local-dns.log" 2>&1 &
DNS_PID=$!
echo "$API_PID" >"$ROOT/.local-api.pid"
echo "$DNS_PID" >"$ROOT/.local-dns.pid"
echo "pids: api=$API_PID dns=$DNS_PID"
echo "stop with: kill \$(cat $ROOT/.local-api.pid $ROOT/.local-dns.pid)"
