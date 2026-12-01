#!/bin/bash
# test/auth_benchmark.py (sockperf tp + ping-pong) from srv6 to the DUT, comparing
# the TC signer with the XDP signer on a veth (bench/xdp_egress.sh).
# Run as root on the DUT. srv6's NIC is in the same state in every phase
# (rx_striding_rq off, liha_xdp_pass attached: needed for XDP redirect).
#
#   bench/run_auth_xdp.sh <out_dir> <reps> <sizes...>
#
# Phases (sender path / DUT program):
#   no_auth      root ns, nothing on DATA1a egress      / none
#   crypto_auth  root ns, TC signer (use_kfunc 2)       / LiHA verifier (use_kfunc 2)
#   veth_fwd     netns + veth, XDP forward only          / none
#   xdp_auth     netns + veth, XDP signer (use_kfunc 2)  / LiHA verifier (use_kfunc 2)
set -euo pipefail
OUT=$1; REPS=$2; shift 2; SIZES=("$@")
CLIENT=srv6; IFACE=DATA1a; DUT_IP=10.8.9.24; NET=10.8.9.0/24; VAULT=https://10.8.9.28:8200
NS_SRC=10.8.9.238; CLIENT_MAC=98:03:9b:7f:71:d0
PS=/root/Rutgers/Authentication/packet-solutions
RC=/root/liha
mkdir -p "$OUT"
ssh_c() { ssh -o BatchMode=yes root@"$CLIENT" "$@"; }

dut_off() { $PS/xdp_loader $IFACE detach >/dev/null 2>&1 || true; }
dut_on() {
  dut_off; (cd $PS && ./xdp_loader $IFACE attach >/dev/null &&
    ./xdp_bpf_user add-key $NET $VAULT 2>&1 | grep -q Added && ./xdp_use_kfunc config_map 2 >/dev/null)
}
counters() {
  local nic udp
  nic=$(ethtool -S $IFACE | awk '/ rx_packets_phy:/{print $2}')
  udp=$(awk '/^Udp: [0-9]/{print $2, $4, $6, $8}' /proc/net/snmp)   # InDatagrams InErrors RcvbufErrors InCsumErrors
  echo "$nic $udp $(ethtool -S $IFACE | awk '/ rx_xdp_drop:/{print $2}')"
}

cleanup() {
  kill "$SRV" 2>/dev/null || true; dut_off
  ip neigh del $NS_SRC dev $IFACE 2>/dev/null || true
  ssh_c "cd $RC && bench/xdp_egress.sh tc off >/dev/null; bench/xdp_egress.sh down; sysctl -qw kernel.bpf_stats_enabled=0" || true
}

pkill -x sockperf 2>/dev/null || true
sockperf server -i $DUT_IP -p 11111 >/dev/null 2>&1 &
SRV=$!
trap cleanup EXIT
ip neigh replace $NS_SRC lladdr $CLIENT_MAC dev $IFACE nud permanent
ssh_c "cd $RC && bench/xdp_egress.sh up none $NET $VAULT && sysctl -qw kernel.bpf_stats_enabled=1"
awk '/^Udp: [a-zA-Z]/{print "udp snmp fields:", $2, $4, $6, $8; exit}' /proc/net/snmp
sleep 1

for rep in $(seq 1 "$REPS"); do
  for phase in no_auth crypto_auth veth_fwd xdp_auth; do
    case $phase in
      no_auth)     dut_off;  ssh_c "cd $RC && bench/xdp_egress.sh tc off && bench/xdp_egress.sh mode none" ;;
      crypto_auth) dut_on;   ssh_c "cd $RC && bench/xdp_egress.sh mode none && bench/xdp_egress.sh tc on $NET $VAULT" ;;
      veth_fwd)    dut_off;  ssh_c "cd $RC && bench/xdp_egress.sh tc off && bench/xdp_egress.sh mode fwd" ;;
      xdp_auth)    dut_on;   ssh_c "cd $RC && bench/xdp_egress.sh tc off && bench/xdp_egress.sh mode sign" ;;
    esac >/dev/null
    case $phase in veth_fwd|xdp_auth) NSX="ip netns exec liha_tx" ;; *) NSX="" ;; esac
    for size in "${SIZES[@]}"; do
      echo "=== rep $rep  $phase  ${size}B"
      log="$OUT/${phase}_${size}_r${rep}.log"
      read -r n0 u0 e0 b0 c0 x0 <<< "$(counters)"
      p0=$(ssh_c "cd $RC && bench/xdp_egress.sh progstats"); s0=$(ssh_c "cd $RC && bench/xdp_egress.sh stats")
      ssh_c "cd $RC/test && $NSX python3 auth_benchmark.py -d $DUT_IP -p $size -a $phase -o /root/auth_xdp_r$rep.json" > "$log" 2>&1
      read -r n1 u1 e1 b1 c1 x1 <<< "$(counters)"
      p1=$(ssh_c "cd $RC && bench/xdp_egress.sh progstats"); s1=$(ssh_c "cd $RC && bench/xdp_egress.sh stats")
      sent=$(awk '/^Packets sent:/{print $3}' "$log")
      grep -E "^(Bandwidth|RTT|Range):" "$log" | sed 's/^/   /'
      echo "   DUT: nic_rx=$((n1-n0)) udp_in=$((u1-u0)) udp_err=$((e1-e0)) csum_err=$((c1-c0)) xdp_drop=$((x1-x0)) (client sent $sent)"
      python3 - "$phase" "$size" "$rep" "${sent:-0}" $((n1-n0)) $((u1-u0)) $((e1-e0)) $((b1-b0)) $((c1-c0)) $((x1-x0)) "$p0" "$p1" "$s0" "$s1" >> "$OUT/counters.jsonl" <<'EOF'
import json, sys
a = sys.argv[1:]
p0, p1, s0, s1 = (json.loads(x) for x in a[10:14])
prog = {k: {"run_cnt": p1[k][0] - p0.get(k, [0, 0])[0], "run_time_ns": p1[k][1] - p0.get(k, [0, 0])[1]} for k in p1}
for v in prog.values():
    v["ns_per_run"] = v["run_time_ns"] / v["run_cnt"] if v["run_cnt"] else None
print(json.dumps({"phase": a[0], "size": int(a[1]), "rep": int(a[2]), "client_sent": int(a[3]),
                  "dut_nic_rx": int(a[4]), "dut_udp_in": int(a[5]), "dut_udp_errors": int(a[6]),
                  "dut_rcvbuf_errors": int(a[7]), "dut_csum_errors": int(a[8]), "dut_xdp_drop": int(a[9]),
                  "sender_prog": prog, "xdp_path": {k: s1[k] - s0.get(k, 0) for k in s1}}))
EOF
    done
  done
  scp -q root@"$CLIENT":/root/auth_xdp_r$rep.json "$OUT/auth_results_r$rep.json"
done
echo "results: $OUT"
