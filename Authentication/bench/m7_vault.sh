#!/bin/bash
# M7 key fetch from Vault (run as root on srv4; Vault on srv8).
#
#   bench/m7_vault.sh <out.jsonl> [count=100]
#
# Part 1: the two HTTPS requests LiHA's xdp_bpf_user add-key makes, each on a
#   fresh connection (as libcurl does there): POST /v1/auth/cert/login (mTLS)
#   then GET /v1/secret/data/networks/10.8.9.0/24 with the returned token.
#   Per request, from curl -w: TCP connect, TLS handshake (appconnect - connect),
#   Vault processing (starttransfer - appconnect) and total.
# Part 2: end-to-end `xdp_bpf_user add-key` (both requests + JSON parse + BPF
#   map update), timed with date +%s%N.
# The token and the key never leave this process: only timings are written.
set -euo pipefail
OUT=$1; N=${2:-100}
VAULT=https://10.8.9.28:8200; CIDR=10.8.9.0/24
C=/etc/xdp/certs; PS=/root/Rutgers/Authentication/packet-solutions
TLS=(--cacert $C/ca.pem --cert $C/client.pem --key $C/client-key.pem)
FMT='{"connect":%{time_connect},"appconnect":%{time_appconnect},"starttransfer":%{time_starttransfer},"total":%{time_total},"http":%{http_code}}'
mkdir -p "$(dirname "$OUT")"
TMP=$(mktemp -d); chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT

for i in $(seq 1 "$N"); do
  t_login=$(curl -sS "${TLS[@]}" -X POST -o "$TMP/login" -w "$FMT" "$VAULT/v1/auth/cert/login")
  token=$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1]))["auth"]["client_token"])
except Exception: print("")' "$TMP/login")
  rm -f "$TMP/login"
  t_get=$(curl -sS "${TLS[@]}" -H "X-Vault-Token: $token" -o "$TMP/get" -w "$FMT" "$VAULT/v1/secret/data/networks/$CIDR")
  ok=$(python3 -c 'import json,sys
try: d=json.load(open(sys.argv[1])); print(int(len(d["data"]["data"]["key"]) == 128))
except Exception: print(0)' "$TMP/get")
  rm -f "$TMP/get"; unset token
  echo "{\"part\":\"requests\",\"i\":$i,\"login\":$t_login,\"get\":$t_get,\"key_ok\":$ok}" >> "$OUT"
done

# Part 2 needs the LiHA map loaded: attach the verifier (same program as M1 L).
$PS/xdp_loader DATA1a detach >/dev/null 2>&1 || true
(cd $PS && ./xdp_loader DATA1a attach >/dev/null)
for i in $(seq 1 "$N"); do
  t0=$(date +%s%N)
  out=$(cd $PS && ./xdp_bpf_user add-key $CIDR $VAULT 2>&1)
  t1=$(date +%s%N)
  ok=0; grep -q Added <<< "$out" && ok=1
  echo "{\"part\":\"add_key\",\"i\":$i,\"total_s\":$(awk -v a=$t0 -v b=$t1 'BEGIN{printf "%.6f",(b-a)/1e9}'),\"ok\":$ok}" >> "$OUT"
done
$PS/xdp_loader DATA1a detach >/dev/null 2>&1 || true
echo "m7 done: $(grep -c requests "$OUT") request pairs, $(grep -c add_key "$OUT") add-key runs"
