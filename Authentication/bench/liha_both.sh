#!/bin/bash
# LiHA in both directions on one host: XDP verifier (ingress) + TC signer (egress).
# Each program has its own src_ip_key_map and config_map, so the key and
# use_kfunc = 2 are written to each map by id (xdp_bpf_user picks one map by
# name otherwise). Works on srv4 and on the peers (paths are relative to this file).
#
#   bench/liha_both.sh up   <cidr> <vault_url>
#   bench/liha_both.sh down
#
# mlx5 striding RQ must be off for multi-buffer XDP at MTU 9000 (see PLAN.md);
# "up" turns it off and records the previous state, "down" restores it.
set -euo pipefail
IF=DATA1a
PS=$(cd "$(dirname "$0")/../packet-solutions" && pwd)
STATE=/run/liha_both_striding

maps_of() {   # $1 = prog id -> "src_ip_key_map_id config_map_id"
  python3 - "$1" <<'EOF'
import json, subprocess, sys
p = json.loads(subprocess.check_output(["bpftool", "-j", "prog", "show", "id", sys.argv[1]]))
ids = {}
for m in p.get("map_ids", []):
    n = json.loads(subprocess.check_output(["bpftool", "-j", "map", "show", "id", str(m)]))["name"]
    ids[n] = m
print(ids["src_ip_key_map"], ids["config_map"])
EOF
}

case "${1:-}" in
  up)
    CIDR=$2; VAULT=$3
    [ -f $STATE ] || ethtool --show-priv-flags $IF | awk '/rx_striding_rq/{print $3}' > $STATE
    ethtool --set-priv-flags $IF rx_striding_rq off
    "$PS/xdp_loader" $IF detach >/dev/null 2>&1 || true
    (cd "$PS" && ./xdp_loader $IF attach >/dev/null)
    tc qdisc del dev $IF clsact 2>/dev/null || true
    tc qdisc add dev $IF clsact
    tc filter add dev $IF egress bpf da obj "$PS/tc_prog_kern_02.o" sec tc_ip_hash
    XID=$(ip -d link show $IF | grep -o 'prog/xdp id [0-9]*' | awk '{print $3}')
    TID=$(tc filter show dev $IF egress | grep -o ' id [0-9]*' | awk '{print $2}' | head -1)
    for pid in $XID $TID; do
      read -r kmap cmap <<< "$(maps_of "$pid")"
      (cd "$PS" && LIHA_MAP_ID=$kmap ./xdp_bpf_user add-key "$CIDR" "$VAULT" 2>&1 | grep -q Added) \
        || { echo "key load failed for prog $pid" >&2; exit 1; }
      bpftool map update id "$cmap" key 0 0 0 0 value 2
    done
    echo "liha both: xdp prog $XID, tc prog $TID, keys loaded, use_kfunc=2 on both"
    ;;
  down)
    tc qdisc del dev $IF clsact 2>/dev/null || true
    "$PS/xdp_loader" $IF detach >/dev/null 2>&1 || true
    if [ -f $STATE ]; then ethtool --set-priv-flags $IF rx_striding_rq "$(cat $STATE)"; rm -f $STATE; fi
    echo "liha both: down"
    ;;
  *) echo "usage: $0 up <cidr> <vault_url> | down"; exit 2 ;;
esac
