#!/bin/bash
# Core-count control on the DUT (run as root on srv4).
#
#   bench/cores.sh set <N>    online exactly CPU0 + the N measured CPUs, N RX queues,
#                             RSS spread evenly, queue i IRQ pinned to measured CPU i
#   bench/cores.sh list <N>   print the measured CPU list (comma separated)
#   bench/cores.sh reset      all CPUs online, 48 queues, default RSS
#
# Measured CPUs (DATA1a is on NUMA node 1):
#   N <= 12 : physical cores on node 1        1,3,5,...,23
#   N = 16  : the 12 above + HT siblings      25,27,29,31
#   N = 24  : all 24 physical cores           1,3,...,23 + 2,4,...,22 + 0  (half remote)
# CPU0 cannot be offlined; it stays online for housekeeping in every config and
# perf counts it too. IRQs and RSS never use it except in N = 24.
set -euo pipefail
IF=DATA1a; PCI=0000:af:00.0

cpus_for() {
  local n=$1
  local node1=(1 3 5 7 9 11 13 15 17 19 21 23) sib=(25 27 29 31) node0=(0 2 4 6 8 10 12 14 16 18 20 22)
  if [ "$n" -le 12 ]; then echo "${node1[@]:0:$n}"
  elif [ "$n" -eq 16 ]; then echo "${node1[@]} ${sib[@]}"
  elif [ "$n" -eq 24 ]; then echo "${node1[@]} ${node0[@]}"
  else echo "unsupported N=$n" >&2; exit 2; fi
}

set_online() {   # $@ = CPUs to keep online (CPU0 always stays)
  local keep=" 0 $* "
  for c in /sys/devices/system/cpu/cpu[0-9]*; do
    local id=${c##*cpu}; [ "$id" = 0 ] && continue
    local want=0; [[ "$keep" == *" $id "* ]] && want=1
    [ "$(cat $c/online)" = "$want" ] || echo $want > $c/online
  done
}

pin_irqs() {     # $@ = CPU per queue
  local cpus=("$@") i=0
  while read -r irq q; do
    [ "$q" -lt "${#cpus[@]}" ] || continue
    echo "${cpus[$q]}" > /proc/irq/$irq/smp_affinity_list
  done < <(awk -v pci="$PCI" '$NF ~ "^mlx5_comp[0-9]+@pci:"pci"$" {sub(":","",$1); q=$NF; sub("^mlx5_comp","",q); sub("@.*","",q); print $1, q}' /proc/interrupts)
}

case "${1:-}" in
  list) cpus_for "$2" | tr ' ' ',' ;;
  set)
    read -ra C <<< "$(cpus_for "$2")"
    set_online 1 3 5 7 9 11 13 15 17 19 21 23 25 27 29 31 33 35 37 39 41 43 45 47 \
               0 2 4 6 8 10 12 14 16 18 20 22 24 26 28 30 32 34 36 38 40 42 44 46   # all on first, so queues can move
    cur=$(ethtool -l $IF | awk '/Current/{f=1} f&&/Combined/{print $2}')
    if [ "${#C[@]}" -lt "$cur" ]; then      # shrink: move RSS off the queues first
      ethtool -X $IF equal "${#C[@]}"; ethtool -L $IF combined "${#C[@]}"
    else
      ethtool -L $IF combined "${#C[@]}"; ethtool -X $IF equal "${#C[@]}"
    fi
    pin_irqs "${C[@]}"
    set_online "${C[@]}"
    echo "N=${#C[@]} cpus=$(echo "${C[@]}" | tr ' ' ',') online=$(cat /sys/devices/system/cpu/online) queues=$(ethtool -l $IF | awk '/Current/{f=1} f&&/Combined/{print $2}')"
    ;;
  reset)
    set_online $(seq 1 47)
    ethtool -L $IF combined 48; ethtool -X $IF default
    echo "online=$(cat /sys/devices/system/cpu/online) queues=48"
    ;;
  *) echo "usage: $0 set <N> | list <N> | reset"; exit 2 ;;
esac
