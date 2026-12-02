#!/usr/bin/env bash
# End-to-end trial run.
#
# Mode 1 (recommended): docker compose up -d, then run this script.
#   It talks to http://127.0.0.1:8080 and UDP 127.0.0.1:5353 and uses the
#   bundled dnslib dig inside the running dns container.
#
# Mode 2 (no docker): start services locally with scripts/run_local.sh first,
#   then run:  API_BASE=http://127.0.0.1:8080 DNS_PORT=5354 ./scripts/trial.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API_BASE="${API_BASE:-http://127.0.0.1:8080}"
DNS_HOST="${DNS_HOST:-127.0.0.1}"
DNS_PORT="${DNS_PORT:-5353}"
DOMAIN="${DNS_DOMAIN:-intranet.local}"
USE_COMPOSE="${USE_COMPOSE:-1}"

say() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
fail() { printf '\033[1;31mFAIL: %s\033[0m\n' "$*" >&2; exit 1; }

PY="${PY:-python3}"

dig() { # dig NAME TYPE
  if [[ "$USE_COMPOSE" == "1" ]] && docker compose ps dns >/dev/null 2>&1; then
    docker compose exec -T dns python -m app.dig "@127.0.0.1" "$1" -t "$2" -p 53
  else
    "$PY" -m app.dig "@${DNS_HOST}" "$1" -t "$2" -p "$DNS_PORT"
  fi
}

wait_dns() {
  for _ in $(seq 1 30); do
    if dig "startup-probe.${DOMAIN}" A >/dev/null 2>&1; then return 0; fi
    sleep 0.3
  done
  fail "DNS server did not become ready"
}

# Always regenerate so the ~45s short lease is fresh for the expiry test.
python3 "$ROOT/scripts/make_samples.py"

say "1. health and empty state"
curl -fsS "$API_BASE/health"; echo
curl -fsS "$API_BASE/segments" | python3 -m json.tool

say "2. import both segments (independent full-file replacements)"
curl -fsS -X PUT --data-binary @"$ROOT/samples/seg1.leases" "$API_BASE/segments/seg1/leases" | python3 -m json.tool
curl -fsS -X PUT --data-binary @"$ROOT/samples/seg2.leases" "$API_BASE/segments/seg2/leases" | python3 -m json.tool

say "3. wait for DNS hot-reload, then forward and reverse lookups"
wait_dns
dig "inspect-bench-1.${DOMAIN}" A
dig "inspect-bench-4.${DOMAIN}" A
dig "21.1.10.10.in-addr.arpa" PTR  # 10.10.1.21
dig "22.2.10.10.in-addr.arpa" PTR  # 10.10.2.22
dig "10.1.10.10.in-addr.arpa" PTR  # 10.10.1.10 fixed-jig-10, non-expiring

say "4. TTL must not exceed remaining lease time (seg2 short-dhcp-6 has ~45s)"
dig "short-dhcp-6.${DOMAIN}" A

say "5. duplicate hostname laptop-7 -> forward AND reverse suspended (NXDOMAIN)"
dig "laptop-7.${DOMAIN}" A
dig "30.1.10.10.in-addr.arpa" PTR
dig "30.2.10.10.in-addr.arpa" PTR

say "6. bad upload is rejected and the previous seg1 snapshot keeps serving"
curl -sS -o /tmp/bad-resp.json -w "HTTP %{http_code}\n" \
  -X PUT --data-binary @"$ROOT/samples/seg1-bad.leases" "$API_BASE/segments/seg1/leases"
cat /tmp/bad-resp.json; echo
dig "inspect-bench-1.${DOMAIN}" A

say "7. lease expiry removes the binding automatically (short-dhcp-6, ~50s wait)"
expiry=$(awk '/short-dhcp-6/{print $1}' "$ROOT/samples/seg2.leases")
now=$(date +%s)
wait_for=$(( expiry - now + 2 ))
if (( wait_for < 3 )); then
  fail "short lease already expired before the test; re-run the trial (samples are regenerated on start)"
fi
echo "sleeping ${wait_for}s until the short lease is past expiry..."
sleep "$wait_for"
dig "short-dhcp-6.${DOMAIN}" A
dig "23.2.10.10.in-addr.arpa" PTR

say "8. conflict recovery: re-import seg1 without laptop-7, reverse+forward return"
grep -v 'laptop-7' "$ROOT/samples/seg1.leases" > /tmp/seg1-recovered.leases
curl -fsS -X PUT --data-binary @/tmp/seg1-recovered.leases "$API_BASE/segments/seg1/leases" | python3 -m json.tool
sleep 1
dig "laptop-7.${DOMAIN}" A
dig "30.2.10.10.in-addr.arpa" PTR
dig "30.1.10.10.in-addr.arpa" PTR   # now no lease at all -> NXDOMAIN

say "9. re-import full seg1 to restore the initial state"
curl -fsS -X PUT --data-binary @"$ROOT/samples/seg1.leases" "$API_BASE/segments/seg1/leases" >/dev/null

say "10. upload the install capture (DHCPv4 first allocation) for review"
python3 "$ROOT/scripts/make_pcap_samples.py"
review=$(curl -fsS -X POST \
  -H 'Content-Type: application/vnd.tcpdump.pcap' \
  --data-binary @"$ROOT/samples/seg1-install.pcap" \
  "$API_BASE/segments/seg1/pcap")
echo "$review" | python3 -m json.tool
review_id=$(echo "$review" | python3 -c 'import json,sys; print(json.load(sys.stdin)["review_id"])')
echo "review id: $review_id"

say "11. snapshot has no capture time yet -> verification explains why"
curl -fsS "$API_BASE/pcap-reviews/$review_id" | python3 -m json.tool

say "12. re-import seg1 with the UTC capture time -> next query uses the new snapshot"
captured=$(date -u +%Y-%m-%dT%H:%M:%SZ)
curl -fsS -X PUT --data-binary @"$ROOT/samples/seg1.leases" \
  "$API_BASE/segments/seg1/leases?captured_at=$captured" | python3 -m json.tool
curl -fsS "$API_BASE/pcap-reviews/$review_id" | python3 -m json.tool
# Expect: install-node-41 = match, install-node-42 = mac_mismatch,
#         install-node-43 = missing_lease, four transactions pending.

say "13. list archived reviews"
curl -fsS "$API_BASE/pcap-reviews?segment=seg1" | python3 -m json.tool
echo "trial completed"
