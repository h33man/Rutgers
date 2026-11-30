#!/bin/bash
# Run test/auth_benchmark.py (sockperf throughput + RTT) from a client host
# against the DUT, once per phase, configuring LiHA on both ends.
# Run as root on the DUT (server). Also records DUT-side receive counters,
# because sockperf tp reports the sender's rate only.
#
#   bench/run_auth_benchmark.sh <client_host> <out_dir> <sizes...>
#
# Phases: no_auth (no programs), ebpf_auth (use_kfunc 0, in-BPF SHA-256),
#         kernel_auth (1, sha256_kfunc.ko), crypto_auth (2, sha256_crypto.ko)
set -euo pipefail
CLIENT=$1; OUT=$2; shift 2; SIZES=("$@")
IFACE=DATA1a; DUT_IP=10.8.9.24; NET=10.8.9.0/24; VAULT=https://10.8.9.28:8200
PS=/root/Rutgers/Authentication/packet-solutions
RC=/root/liha            # repo copy on the client
mkdir -p "$OUT"
ssh_c() { ssh -o BatchMode=yes root@"$CLIENT" "$@"; }

dut_off() { $PS/xdp_loader $IFACE detach >/dev/null 2>&1 || true; }
dut_on() {
  dut_off; (cd $PS && ./xdp_loader $IFACE attach >/dev/null &&
    ./xdp_bpf_user add-key $NET $VAULT 2>&1 | grep -q Added && ./xdp_use_kfunc config_map "$1" >/dev/null)
}
cli_off() { ssh_c "tc qdisc del dev $IFACE clsact 2>/dev/null || true"; }
cli_on() {
  cli_off
  ssh_c "cd $RC/packet-solutions && tc qdisc add dev $IFACE clsact &&
         tc filter add dev $IFACE egress bpf da obj tc_prog_kern_02.o sec tc_ip_hash &&
         ./xdp_bpf_user add-key $NET $VAULT 2>&1 | grep -q Added && ./xdp_use_kfunc config_map $1 >/dev/null"
}
counters() {
  local nic udp
  nic=$(ethtool -S $IFACE | awk '/ rx_packets_phy:/{print $2}')
  udp=$(awk '/^Udp: [0-9]/{print $2, $4, $6}' /proc/net/snmp)   # InDatagrams InErrors RcvbufErrors
  echo "$nic $udp"
}

pkill -x sockperf 2>/dev/null || true
sockperf server -i $DUT_IP -p 11111 >/dev/null 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null; dut_off; cli_off' EXIT
sleep 1

for phase in no_auth ebpf_auth kernel_auth crypto_auth; do
  case $phase in
    no_auth) dut_off; cli_off ;;
    ebpf_auth) dut_on 0; cli_on 0 ;;
    kernel_auth) dut_on 1; cli_on 1 ;;
    crypto_auth) dut_on 2; cli_on 2 ;;
  esac
  for size in "${SIZES[@]}"; do
    echo "=== $phase  ${size}B"
    read -r n0 u0 e0 b0 <<< "$(counters)"
    ssh_c "cd $RC/test && python3 auth_benchmark.py -d $DUT_IP -p $size -a $phase -o /root/auth_results.json" \
      > "$OUT/${phase}_${size}.log" 2>&1
    read -r n1 u1 e1 b1 <<< "$(counters)"
    sent=$(awk '/^Packets sent:/{print $3}' "$OUT/${phase}_${size}.log")
    grep -E "^(Bandwidth|RTT|Range):" "$OUT/${phase}_${size}.log" | sed 's/^/   /'
    echo "   DUT: nic_rx=$((n1-n0)) udp_delivered=$((u1-u0)) udp_errors=$((e1-e0)) rcvbuf_errors=$((b1-b0)) (client sent $sent)"
    printf '{"phase":"%s","size":%s,"client_sent":%s,"dut_nic_rx":%s,"dut_udp_delivered":%s,"dut_udp_errors":%s,"dut_rcvbuf_errors":%s}\n' \
      "$phase" "$size" "${sent:-0}" $((n1-n0)) $((u1-u0)) $((e1-e0)) $((b1-b0)) >> "$OUT/dut_counters.jsonl"
  done
done
scp -q root@"$CLIENT":/root/auth_results.json "$OUT/auth_results.json"
echo "results: $OUT"
