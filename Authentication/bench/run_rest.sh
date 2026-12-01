#!/bin/bash
# Remaining tests, in order; each step logs to results/raw/headline/<name>.log and the chain continues on failure.
cd /root/Rutgers/Authentication; H=results/raw/headline
step() { n=$1; shift; echo "$(date '+%F %T') START $n" >> $H/rest_chain.log
  "$@" > $H/$n.log 2>&1; echo "$(date '+%F %T') END $n rc=$?" >> $H/rest_chain.log; }
step forged    python3 bench/run_forged.py --out $H/forged.jsonl --cores 1 12 --sizes 64 1500 8192 --reps 3
step wire      python3 bench/m6_wire.py --out $H/wire.jsonl
step vault     bench/m7_vault.sh $H/vault.jsonl 100
step rotation  python3 bench/m8_rotation.py --out $H/rotation.jsonl
step latency   python3 bench/m5_latency.py --out $H/latency.jsonl
step m10       python3 bench/m10_state.py --out-dir $H/m10
