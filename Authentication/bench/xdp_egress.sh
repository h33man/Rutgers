#!/bin/bash
# LiHA signing at XDP for host-originated traffic (veth workaround).
# Run on the sender (a peer, e.g. srv6). The application runs in netns
# liha_tx and sends from SRC through veth0 -> veth1 (root ns). The XDP program
# on veth1 signs (mode sign) or only forwards (mode fwd, veth baseline) and
# redirects to $IF. mlx5 transmits redirected frames only with an XDP program
# attached, so liha_xdp_pass goes on $IF (needs rx_striding_rq off at MTU 9000).
# Replies to SRC come back through the host stack (forwarding on $IF and veth1
# only) and the route SRC/32 dev veth1.
#
#   bench/xdp_egress.sh up <sign|fwd|none> <cidr> <vault_url>
#   bench/xdp_egress.sh mode <sign|fwd|none>     switch the veth1 program
#   bench/xdp_egress.sh stats                    per-path counters (JSON)
#   bench/xdp_egress.sh down
# mode none: same topology and $IF state, nothing on veth1 (packets go
# through the host stack's forwarding path).
# The DUT needs a neighbour entry for SRC -> this host's $IF MAC.
set -euo pipefail
IF=${IF:-DATA1a}; NS=liha_tx; SRC=${SRC:-10.8.9.238}; DST=${DST:-10.8.9.24}
PS=$(cd "$(dirname "$0")/../packet-solutions" && pwd)
PIN=/sys/fs/bpf/liha_xs; STATE=/run/liha_xdp_egress

prog_id() { bpftool -j prog show pinned "$PIN/$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])'; }
map_id() {   # $1 = map name, of the programs loaded from xdp_sign_kern.o
  local pid; pid=$(prog_id liha_xdp_sign)
  for m in $(bpftool -j prog show id "$pid" | python3 -c 'import json,sys; print(*json.load(sys.stdin)["map_ids"])'); do
    [ "$(bpftool -j map show id "$m" | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')" = "$1" ] && { echo "$m"; return; }
  done
  echo "map $1 not found" >&2; return 1
}
set_mode() {
  ip link set dev veth1 xdp off 2>/dev/null || true
  case $1 in
    sign) ip link set dev veth1 xdpdrv pinned "$PIN/liha_xdp_sign" ;;
    fwd)  ip link set dev veth1 xdpdrv pinned "$PIN/liha_xdp_fwd" ;;
    none) ;;
    *) echo "mode: sign|fwd|none" >&2; exit 2 ;;
  esac
}

case "${1:-}" in
  up)
    MODE=$2; CIDR=$3; VAULT=$4
    if [ ! -f $STATE ]; then
      { ethtool --show-priv-flags $IF | awk '/rx_striding_rq/{print $3}'
        sysctl -n net.ipv4.conf.$IF.forwarding; } > $STATE
    fi
    ethtool --set-priv-flags $IF rx_striding_rq off
    rm -rf "$PIN"; bpftool prog loadall "$PS/xdp_sign_kern.o" "$PIN" type xdp
    ip link set dev $IF xdp off 2>/dev/null || true
    ip link set dev $IF xdpdrv pinned "$PIN/liha_xdp_pass"
    ip netns del $NS 2>/dev/null || true
    ip netns add $NS
    ip link add veth1 numtxqueues 16 numrxqueues 16 mtu 9000 type veth \
       peer name veth0 numtxqueues 16 numrxqueues 16 mtu 9000 netns $NS
    ip link set veth1 up
    ip -n $NS link set lo up
    ip -n $NS link set veth0 up
    ip -n $NS addr add $SRC/32 dev veth0
    ip -n $NS route add $DST/32 dev veth0
    ip -n $NS neigh replace $DST lladdr "$(cat /sys/class/net/veth1/address)" dev veth0 nud permanent
    ip netns exec $NS ethtool -K veth0 tx off >/dev/null      # UDP checksum in software (XDP drops CHECKSUM_PARTIAL state)
    ip route replace $SRC/32 dev veth1
    sysctl -qw net.ipv4.conf.$IF.forwarding=1 net.ipv4.conf.veth1.forwarding=1
    ping -c1 -W1 $DST >/dev/null                              # resolve the next hop for bpf_fib_lookup
    KM=$(map_id src_ip_key_map); CM=$(map_id config_map); TX=$(map_id liha_tx_port)
    (cd "$PS" && LIHA_MAP_ID=$KM ./xdp_bpf_user add-key "$CIDR" "$VAULT" 2>&1 | grep -q Added) \
      || { echo "key load failed" >&2; exit 1; }
    bpftool map update id "$CM" key 0 0 0 0 value 2
    ifx=$(cat /sys/class/net/$IF/ifindex)
    bpftool map update id "$TX" key 0 0 0 0 value $((ifx & 255)) $((ifx >> 8 & 255)) 0 0
    set_mode "$MODE"
    echo "xdp egress up: mode $MODE, netns $NS src $SRC, key map $KM, use_kfunc 2, tx ifindex $ifx"
    ;;
  mode) set_mode "$2"; echo "xdp egress mode $2" ;;
  tc)   # TC signer on $IF (root ns path), key and use_kfunc 2 written to its own maps by id
    CIDR=${3:-}; VAULT=${4:-}
    tc qdisc del dev $IF clsact 2>/dev/null || true
    [ "$2" = off ] && { echo "tc signer off"; exit 0; }
    tc qdisc add dev $IF clsact
    tc filter add dev $IF egress bpf da obj "$PS/tc_prog_kern_02.o" sec tc_ip_hash
    TID=$(tc filter show dev $IF egress | grep -o ' id [0-9]*' | awk '{print $2}' | head -1)
    for m in $(bpftool -j prog show id "$TID" | python3 -c 'import json,sys; print(*json.load(sys.stdin)["map_ids"])'); do
      n=$(bpftool -j map show id "$m" | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')
      [ "$n" = src_ip_key_map ] && KM=$m; [ "$n" = config_map ] && CM=$m
    done
    (cd "$PS" && LIHA_MAP_ID=$KM ./xdp_bpf_user add-key "$CIDR" "$VAULT" 2>&1 | grep -q Added) \
      || { echo "tc key load failed" >&2; exit 1; }
    bpftool map update id "$CM" key 0 0 0 0 value 2
    echo "tc signer on: prog $TID key map $KM use_kfunc 2"
    ;;
  progstats)   # run_cnt run_time_ns of the active signer programs (needs kernel.bpf_stats_enabled=1)
    { ip -d link show veth1 2>/dev/null | grep -o 'prog/xdp id [0-9]*' | awk '{print $3}' || true
      tc filter show dev $IF egress 2>/dev/null | grep -o ' id [0-9]*' | awk '{print $2}' | head -1 || true; } |
    while read -r id; do bpftool -j prog show id "$id"; echo; done |
    python3 -c 'import json,sys; print(json.dumps({p["name"]: [p.get("run_cnt",0), p.get("run_time_ns",0)] for p in map(json.loads, filter(str.strip, sys.stdin))}))'
    ;;
  stats)
    bpftool -j map dump id "$(map_id liha_xs_stats)" | python3 -c '
import json,sys
names=["signed","forwarded","pass_other","pass_nokey","drop_nofib","drop_hash","drop_adjust"]
out={}
for e in json.load(sys.stdin):
    k=e.get("formatted",{}).get("key", e.get("key"))
    k=k if isinstance(k,int) else int(k[0],16)
    vals=e.get("formatted",{}).get("values", e.get("values"))
    out[names[k]]=sum(v["value"] if isinstance(v["value"],int) else int.from_bytes(bytes(int(x,16) for x in v["value"]),"little") for v in vals)
print(json.dumps(out))'
    ;;
  down)
    ip link set dev veth1 xdp off 2>/dev/null || true
    ip netns del $NS 2>/dev/null || true
    ip route del $SRC/32 2>/dev/null || true
    ip link set dev $IF xdp off 2>/dev/null || true
    rm -rf "$PIN"
    if [ -f $STATE ]; then
      { read -r stride; read -r fwd; } < $STATE
      ethtool --set-priv-flags $IF rx_striding_rq "$stride"
      sysctl -qw net.ipv4.conf.$IF.forwarding="$fwd"
      rm -f $STATE
    fi
    echo "xdp egress down"
    ;;
  *) echo "usage: $0 up <sign|fwd|none> <cidr> <vault_url> | mode <m> | stats | down"; exit 2 ;;
esac
