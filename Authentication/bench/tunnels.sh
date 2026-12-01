#!/bin/bash
# Bring WireGuard or IPsec tunnels up/down between the DUT and the peers.
# Run as root on the DUT (srv4).
#
#   bench/tunnels.sh wg up|down
#   bench/tunnels.sh ipsec gcm|gmac up|down      gcm  = rfc4106(gcm(aes)), AES-128, ICV 128
#                                                gmac = rfc4543(gcm(aes)), AES-128 GMAC, null encryption
#
# K flows per peer so the DUT's RSS spreads the load:
#   WireGuard: K wg interfaces per peer (own key, listen port 51821+k) -> DUT wg0:51820.
#              Inner: peer p flow k = 10.9.<p>.<k+1>, DUT = 10.9.0.24
#   IPsec:     K tunnel-mode SA pairs per peer, each with its own outer source address
#              10.8.9.<230+8*i+k> on the peer (ESP is hashed on IP addresses only).
#              Inner: peer p flow k = 10.10.<p>.<k+1>, DUT = 10.10.0.24
# Both directions are configured (the reverse is used by sockperf for RTT).
# Keys are random per bring-up and kept only in memory on each host / in xfrm.
# Senders: blaster -d <DUT inner> -S <inner srcs> on each peer.
set -euo pipefail
PEERS=(srv3 srv6 srv7); PNUM=(3 6 7); K=${K:-8}
# Flows per peer (default K each). Equal-flow runs: KS="22 21 21" OUTER_BASE=190, so the
# 64 IPsec outer addresses are 10.8.9.190-253, the same 64 sources TRex uses for A/LiHA.
read -r -a KS <<< "${KS:-$K $K $K}"
OUTER_BASE=${OUTER_BASE:-}
outer_of() {   # $1 = peer index, $2 = flow k
  if [ -n "$OUTER_BASE" ]; then
    local off=0 j; for ((j = 0; j < $1; j++)); do off=$((off + KS[j])); done
    echo "10.8.9.$((OUTER_BASE + off + $2))"
  else echo "10.8.9.$((230 + 8*$1 + $2))"; fi
}
DUT_OUT=10.8.9.24; IF=DATA1a
ssh_p() { ssh -o BatchMode=yes root@"$1".sb9.cosmos-lab.org "${@:2}"; }

wg_up() {
  wg_down 2>/dev/null || true
  local dpriv dpub; dpriv=$(wg genkey); dpub=$(echo "$dpriv" | wg pubkey)
  ip link add wg0 type wireguard
  wg set wg0 listen-port 51820 private-key <(echo "$dpriv")
  ip addr add 10.9.0.24/16 dev wg0
  ip link set wg0 mtu 8920 up          # 9000 - 80 (IPv4 + UDP + WG header + tag)
  for i in "${!PEERS[@]}"; do
    local h=${PEERS[$i]} p=${PNUM[$i]}
    # each peer creates its K interfaces and prints "<k> <pubkey>"
    ssh_p "$h" bash -s "$p" "${KS[$i]}" "$dpub" "$DUT_OUT" > /tmp/wg_pub_$h <<'EOS'
p=$1; K=$2; dpub=$3; dut=$4
for k in $(seq 0 $((K-1))); do
  priv=$(wg genkey); ip link del wgb$k 2>/dev/null || true
  ip link add wgb$k type wireguard
  wg set wgb$k listen-port $((51821+k)) private-key <(echo "$priv") \
     peer "$dpub" endpoint $dut:51820 allowed-ips 10.9.0.24/32
  ip addr add 10.9.$p.$((k+1))/32 dev wgb$k
  ip link set wgb$k mtu 8920 up
  ip rule add from 10.9.$p.$((k+1)) table $((200+k)) 2>/dev/null || true
  ip route replace 10.9.0.24/32 dev wgb$k table $((200+k))
  echo "$k $(echo "$priv" | wg pubkey)"
done
EOS
    while read -r k pub; do
      wg set wg0 peer "$pub" allowed-ips 10.9.$p.$((k+1))/32 endpoint 10.8.9.2$p:$((51821+k))   # srv3 -> .23, srv6 -> .26, srv7 -> .27
    done < /tmp/wg_pub_$h
    rm -f /tmp/wg_pub_$h
  done
  echo "wireguard up: $(wg show wg0 peers | wc -l) peers on wg0"
}

wg_down() {
  ip link del wg0 2>/dev/null || true
  for h in "${PEERS[@]}"; do
    ssh_p "$h" "for k in \$(seq 0 31); do ip link del wgb\$k 2>/dev/null; ip rule del table \$((200+k)) 2>/dev/null; ip route flush table \$((200+k)) 2>/dev/null; done; true"
  done
}

ipsec_up() {
  local mode=$1 alg
  case $mode in
    gcm)  alg="rfc4106(gcm(aes))" ;;
    gmac) alg="rfc4543(gcm(aes))" ;;
    *) echo "mode must be gcm or gmac"; exit 2 ;;
  esac
  ipsec_down 2>/dev/null || true
  ip addr add 10.10.0.24/32 dev lo
  for i in "${!PEERS[@]}"; do
    local h=${PEERS[$i]} p=${PNUM[$i]} cmds_dut="" cmds_peer=""
    cmds_peer+="ip route replace 10.10.0.24/32 via $DUT_OUT dev $IF;"
    for k in $(seq 0 $((KS[i]-1))); do
      local outer; outer=$(outer_of "$i" "$k"); local inner=10.10.$p.$((k+1))
      local spi_in spi_out key_in key_out
      spi_in=$(printf '0x%x' $((0x1000 + 32*p + k)))    # peer -> DUT
      spi_out=$(printf '0x%x' $((0x2000 + 32*p + k)))   # DUT -> peer
      key_in=0x$(openssl rand -hex 20); key_out=0x$(openssl rand -hex 20)   # 16-byte key + 4-byte salt
      local st_in="ip xfrm state add src $outer dst $DUT_OUT proto esp spi $spi_in reqid $((1000+32*p+k)) mode tunnel aead '$alg' $key_in 128 replay-window 1024"
      local st_out="ip xfrm state add src $DUT_OUT dst $outer proto esp spi $spi_out reqid $((2000+32*p+k)) mode tunnel aead '$alg' $key_out 128 replay-window 1024"
      cmds_dut+="$st_in; $st_out;"
      cmds_dut+="ip xfrm policy add src $inner/32 dst 10.10.0.24/32 dir in tmpl src $outer dst $DUT_OUT proto esp reqid $((1000+32*p+k)) mode tunnel;"
      cmds_dut+="ip xfrm policy add src 10.10.0.24/32 dst $inner/32 dir out tmpl src $DUT_OUT dst $outer proto esp reqid $((2000+32*p+k)) mode tunnel;"
      cmds_dut+="ip route replace $inner/32 via $outer dev $IF src 10.10.0.24;"
      cmds_peer+="ip addr add $outer/24 dev $IF 2>/dev/null; ip addr add $inner/32 dev lo 2>/dev/null;"
      cmds_peer+="$st_in; $st_out;"
      cmds_peer+="ip xfrm policy add src $inner/32 dst 10.10.0.24/32 dir out tmpl src $outer dst $DUT_OUT proto esp reqid $((1000+32*p+k)) mode tunnel;"
      cmds_peer+="ip xfrm policy add src 10.10.0.24/32 dst $inner/32 dir in tmpl src $DUT_OUT dst $outer proto esp reqid $((2000+32*p+k)) mode tunnel;"
    done
    # keys go over SSH stdin, never on a command line or in a file
    echo "$cmds_peer" | ssh_p "$h" bash -s
    bash -c "$cmds_dut"
  done
  echo "ipsec $mode up: $(ip xfrm state | grep -c '^src') SAs, $(ip xfrm policy | grep -c '^src') policies on DUT"
}

ipsec_down() {
  ip xfrm state flush; ip xfrm policy flush
  ip addr del 10.10.0.24/32 dev lo 2>/dev/null || true
  ip route show | awk '/^10\.10\./{print $1}' | xargs -r -n1 ip route del 2>/dev/null || true
  for i in "${!PEERS[@]}"; do
    local h=${PEERS[$i]} p=${PNUM[$i]}
    ssh_p "$h" "ip xfrm state flush; ip xfrm policy flush; ip route del 10.10.0.24/32 2>/dev/null;
      for k in \$(seq 0 31); do ip addr del 10.10.$p.\$((k+1))/32 dev lo 2>/dev/null; done;
      for a in \$(seq 190 253); do ip addr del 10.8.9.\$a/24 dev $IF 2>/dev/null; done; true"
  done
}

case "${1:-}" in
  wg)    case "${2:-}" in up) wg_up ;; down) wg_down ;; *) exit 2 ;; esac ;;
  ipsec) case "${3:-}" in up) ipsec_up "$2" ;; down) ipsec_down ;; *) exit 2 ;; esac ;;
  *) echo "usage: $0 wg up|down | ipsec gcm|gmac up|down"; exit 2 ;;
esac
