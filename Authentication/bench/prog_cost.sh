#!/bin/bash
# Per-packet cost of the LiHA TC signer (client) and XDP verifier (DUT) on real
# traffic, from kernel BPF stats (run_time_ns / run_cnt). Run as root on the DUT.
#
#   bench/prog_cost.sh <client> <dut_obj_dir> <client_obj_dir> <size> <secs> <modes...>
#
# dut_obj_dir must contain xdp_prog_kern_05.o; client_obj_dir (on the client)
# must contain tc_prog_kern_02.o. Lets old and new builds be compared directly.
set -euo pipefail
CLIENT=$1; DOBJ=$2; COBJ=$3; SIZE=$4; SECS=$5; shift 5
IFACE=DATA1a; DUT_IP=10.8.9.24; NET=10.8.9.0/24; VAULT=https://10.8.9.28:8200
PS=/root/Rutgers/Authentication/packet-solutions; RC=/root/liha/packet-solutions
ssh_c() { ssh -o BatchMode=yes root@"$CLIENT" "$@"; }
stat_of() { awk '{for(i=1;i<=NF;i++){if($i=="run_time_ns")t=$(i+1); if($i=="run_cnt")c=$(i+1)}} END{print t+0, c+0}'; }

pkill -x sockperf 2>/dev/null || true
sockperf server -i $DUT_IP -p 11111 >/dev/null 2>&1 & SRV=$!
cleanup() { kill $SRV 2>/dev/null; (cd "$DOBJ" && $PS/xdp_loader $IFACE detach >/dev/null 2>&1) || true
            ssh_c "tc qdisc del dev $IFACE clsact 2>/dev/null; sysctl -qw kernel.bpf_stats_enabled=0" || true
            sysctl -qw kernel.bpf_stats_enabled=0; }
trap cleanup EXIT
sysctl -qw kernel.bpf_stats_enabled=1
ssh_c "sysctl -qw kernel.bpf_stats_enabled=1"

for mode in "$@"; do
  (cd "$DOBJ" && $PS/xdp_loader $IFACE detach >/dev/null 2>&1; $PS/xdp_loader $IFACE attach >/dev/null)
  $PS/xdp_bpf_user add-key $NET $VAULT 2>&1 | grep -q Added
  $PS/xdp_use_kfunc config_map $mode >/dev/null
  ssh_c "tc qdisc del dev $IFACE clsact 2>/dev/null; tc qdisc add dev $IFACE clsact &&
         tc filter add dev $IFACE egress bpf da obj $COBJ/tc_prog_kern_02.o sec tc_ip_hash &&
         $RC/xdp_bpf_user add-key $NET $VAULT 2>&1 | grep -q Added && $RC/xdp_use_kfunc config_map $mode >/dev/null"
  XID=$(ip -d link show $IFACE | grep -o 'prog/xdp id [0-9]*' | awk '{print $3}')
  TID=$(ssh_c "tc filter show dev $IFACE egress" | grep -o ' id [0-9]*' | awk '{print $2}')
  read -r xt0 xc0 <<< "$(bpftool prog show id $XID | stat_of)"
  read -r tt0 tc0 <<< "$(ssh_c "bpftool prog show id $TID" | stat_of)"
  ssh_c "sockperf tp -i $DUT_IP -p 11111 -t $SECS -m $((SIZE-28)) --mps max" > /dev/null 2>&1
  read -r xt1 xc1 <<< "$(bpftool prog show id $XID | stat_of)"
  read -r tt1 tc1 <<< "$(ssh_c "bpftool prog show id $TID" | stat_of)"
  awk -v m=$mode -v s=$SIZE -v xt=$((xt1-xt0)) -v xc=$((xc1-xc0)) -v tt=$((tt1-tt0)) -v tc=$((tc1-tc0)) \
    'BEGIN{printf "mode %d size %d: sign %.0f ns/pkt (%d pkts)  verify %.0f ns/pkt (%d pkts)\n", m, s, tc?tt/tc:0, tc, xc?xt/xc:0, xc}'
done
