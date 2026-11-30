#!/bin/bash
# Copy the current LiHA sources and bench tools from srv4 to the peers'
# /root/liha copy and rebuild there, so every host runs identical code.
# Objects, keys and results are not copied; lib/ (already built) is left alone.
#   bench/sync_peers.sh [hosts...]      default: srv3 srv6 srv7
set -euo pipefail
SRC=/root/Rutgers/Authentication/
for h in "${@:-srv3 srv6 srv7}"; do
  for host in $h; do
    rsync -a --exclude .git --exclude results --exclude lib --exclude '*.o' --exclude '*.ko' \
          --exclude '*.mod*' --exclude '__pycache__' --exclude 'bench-secrets' \
          "$SRC" root@$host.sb9.cosmos-lab.org:/root/liha/
    ssh -o BatchMode=yes root@$host.sb9.cosmos-lab.org \
      "make -C /root/liha/packet-solutions >/tmp/liha_build.log 2>&1 && gcc -O2 -Wall -pthread -o /root/liha/bench/blaster /root/liha/bench/blaster.c && md5sum /root/liha/packet-solutions/sha256.h /root/liha/packet-solutions/tc_prog_kern_02.c | cut -c1-12 | tr '\n' ' '" \
      && echo "$host: synced and built"
  done
done
md5sum ${SRC}packet-solutions/sha256.h ${SRC}packet-solutions/tc_prog_kern_02.c | cut -c1-12 | tr '\n' ' '; echo "(srv4)"
