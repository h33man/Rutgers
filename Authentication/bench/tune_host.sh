I=DATA1a
for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > $g; done
sysctl -qw net.core.rmem_max=536870912 net.core.rmem_default=134217728 net.core.wmem_max=536870912 net.core.wmem_default=134217728 net.core.netdev_max_backlog=30000 net.core.netdev_budget=600
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.$I.rp_filter=0
ethtool -G $I rx 8192 tx 8192 2>&1 | grep -v "^$"
ethtool -K $I gro on rx-udp-gro-forwarding on 2>&1 | grep -v "^$"
echo "$(hostname): governor=$(sort -u /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | tr '\n' ' ') rings=$(ethtool -g $I | awk '/Current/{f=1} f&&/^RX:|^TX:/{printf "%s%s ",$1,$2}') gro=$(ethtool -k $I | awk '/^generic-receive-offload|rx-udp-gro-forwarding/{printf "%s ",$2}') rmem_max=$(sysctl -n net.core.rmem_max)"
