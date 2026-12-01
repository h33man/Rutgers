#!/bin/bash
# Resume after the first chain: forged W/G/M variants (Lb/Lj/Lju done), latency with a fixed probe rate, M10.
cd /root/Rutgers/Authentication; H=results/raw/headline
step() { n=$1; shift; echo "$(date '+%F %T') START $n" >> $H/rest_chain.log
  "$@" > $H/$n.log 2>&1; echo "$(date '+%F %T') END $n rc=$?" >> $H/rest_chain.log; }
step forged_part2 python3 bench/run_forged.py --out $H/forged.jsonl --variants Wb Wj Gb Gj Mb Mj --cores 1 12 --sizes 64 1500 8192 --reps 3
step latency   python3 bench/m5_latency.py --out $H/latency.jsonl
step m10       python3 bench/m10_state.py --out-dir $H/m10
