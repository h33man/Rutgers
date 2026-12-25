# Task: Benchmark LiHA against IPsec and WireGuard for a published article

## Context
You are working in the LiHA repository at <REPO_PATH>. LiHA (Lightweight Hash-based Source Authentication) authenticates each packet with one longest-prefix-match lookup (source prefix -> 64-byte key, held in a radix trie) and one SHA-256 over immutable IP header fields with the key appended. The 32-byte MAC is carried in an IPv4 option. Implementations to test:

- eBPF: a TC egress hook stamps packets and an XDP ingress hook verifies them. SHA-256 runs as a kfunc (kernel module, or kernel crypto API kfuncs on Linux 6.10+).
- FPGA: Alveo U200 with the OpenNIC shell, driven by DPDK (only if <FPGA_HOST> is available).

Keys come from HashiCorp Vault over mutual TLS at <VAULT_ADDR>.

The results will be published in an article for network engineers, so they must be reproducible, fair and honest. Never invent or estimate a number. If a test cannot run, record why and move on.

## Testbed
- DUT (device under test): <DUT_HOST>, NIC interface <DUT_IFACE>
- Traffic generator(s): <GEN_HOSTS>. Use as many as needed so the DUT, not the generator, is the bottleneck.
- Peer/sender for tunnel tests: <PEER_HOST>
- Link: 100 GbE through <SWITCH>

Only touch these hosts. Do not change anything on any other machine or network.

## Before running anything
1. Read the repo: build steps, existing benchmark scripts, how keys are loaded, the packet format, and the existing Scapy/golden-MAC test code.
2. Inventory every host: CPU model, cores and NUMA layout, NIC model/firmware/driver, kernel version, `ethtool -k` (including esp-hw-offload), MTU, and which tools exist (TRex or MoonGen/DPDK, kernel pktgen, iperf3, sockperf, perf, bpftool, ip xfrm, wireguard-tools).
3. Write a short test plan with the exact commands and configs, then STOP and wait for my approval before changing system configuration, installing packages or rebooting.
4. Save each host's current network, sysctl and IRQ configuration so it can be restored afterwards.

## Systems to compare (same hosts, NIC, kernel, MTU and core counts)
1. Baseline A: no XDP program (plain kernel receive/forward).
2. Baseline B: an XDP program that parses the same headers and passes the packet, with no crypto (the floor cost of the hook).
3. LiHA eBPF (sign on egress, verify on ingress).
4. WireGuard (in-kernel module, default settings).
5. IPsec ESP tunnel mode with AES-GCM-128 (`rfc4106(gcm(aes))`), static SAs via `ip xfrm` (no IKE, so only the data plane is measured).
6. IPsec ESP integrity-only: AES-GMAC with null encryption (`rfc4543(gcm(aes))`), same setup. This is the fair authentication-only baseline.
7. LiHA FPGA via DPDK, if available. Report it separately, not against kernel software.

If the NIC supports IPsec crypto offload, run 5 and 6 both with and without offload and label the results clearly.

## Tuning (identical for all systems, recorded with the results)
- Performance CPU governor; record whether turbo is on.
- Disable irqbalance. Pin RX queues and IRQs to the cores under test, with RSS queues equal to the core count, on the NUMA node local to the NIC.
- WireGuard spreads its crypto across all online CPUs with its own workers. To measure per-core cost fairly, restrict the CPUs it can use (cpusets or offlining other cores) and record exactly how.
- Same MTU for all: 1500, and 9000 only for the 8192-byte test. Identical sysctls.
- Run each data point 5 times for 30 s after a 10 s warm-up. Report median, min and max.

## Measurements
Packet sizes: 64, 128, 512, 1024 and 1500 bytes (the IP packet before authentication is added), plus 8192 bytes with a jumbo MTU. Core counts: 1, 2, 4, 8, 16, 24 (or the maximum available).

1. **Verify throughput (receive side, on the DUT).** Mpps and Gbps of valid packets accepted, for every size and core count. Measure two modes:
   - (i) verify-and-count: LiHA verifies then counts and drops in XDP. This isolates the verification cost; compare it with Baseline B.
   - (ii) verify-and-deliver: verified packets continue to the stack or are forwarded. This is comparable with WireGuard and IPsec, which decrypt and then deliver. Use mode (ii) for head-to-head comparisons.

   For LiHA, replay pre-built pcaps with valid MACs computed offline (reuse the golden-MAC code) from a DPDK generator (TRex or MoonGen) or kernel pktgen. For WireGuard and IPsec, send real traffic from a sender peer with enough sender cores that the DUT is the bottleneck. Confirm the bottleneck for every point: DUT cores near 100%, generator not.
2. **Sign throughput (transmit side).** The same matrix for LiHA egress, WireGuard encryption and IPsec encryption. Kernel pktgen bypasses the TC egress hook, so use a socket-based multi-threaded sender (iperf3 -u with parallel streams, or a sendmmsg blaster). Report Baseline A's send throughput as the stack's ceiling.
3. **Forged-packet drop rate** (DUT, 100% invalid traffic), in Mpps per core, two variants:
   - (a) Random junk: unknown source prefix (LiHA), unknown receiver index (WireGuard), unknown SPI (IPsec).
   - (b) Worst case: a valid identifier with a bad MAC. That means a source inside a protected prefix (LiHA), a live receiver index (WireGuard), or a live SPI (IPsec), so each system must run its full crypto before rejecting the packet.
4. **CPU cost per packet.** Nanoseconds and cycles per packet for verify and for sign. For eBPF, enable `kernel.bpf_stats_enabled=1` and use `bpftool prog show` (run_time_ns / run_cnt). For every system, also use `perf stat` cycles on the pinned cores divided by packets processed.
5. **Latency.** RTT p50, p99 and p99.9 with sockperf ping-pong at 64, 512 and 1500 bytes, both unloaded and at 50% of each system's maximum throughput.
6. **Bytes on the wire.** Capture with tcpdump and report each system's per-packet overhead against Baseline A for every size, plus the resulting goodput at a 1500 MTU.
7. **Key fetch.** 100 fetches from Vault; report p50 and p99 total time and the split between TLS handshakes and Vault processing.
8. **Key rotation.** Run steady traffic at 50% load, rotate keys at several intervals (for example 1 s, 10 s and 60 s), and count valid packets lost or rejected during each swap. Zero is expected; report what you actually see.
9. **Scaling.** Explain the multi-core curve. If throughput stops scaling (for example 96 Gbps on 24 cores when one core does about 9 Gbps), identify the limit with evidence: NIC line rate, PCIe, RSS imbalance, memory bandwidth or the generator.
10. **State and memory vs number of senders.** For N = 1,000, 10,000, 100,000 and 1,000,000 senders:
    - WireGuard: N peers on one interface, each with its own key and allowed-IPs. The driver caps peers per device at 2^20, so stop there and report the cap.
    - IPsec: N SA pairs plus their policies via `ip xfrm`.
    - LiHA: N prefixes (one key each) in the prefix trie. Also report the realistic case where the N senders are grouped into far fewer prefixes (for example 1,000 prefixes covering 1,000,000 hosts).

    Measure kernel memory actually used, not estimated: deltas in `/proc/meminfo` (Slab, SUnreclaim) and `/proc/slabinfo` for WireGuard and IPsec, and BPF map memory from `bpftool map show` for LiHA. Report total bytes and bytes per sender. Then rerun the 64-byte and 1500-byte verify throughput on 1 core with traffic spread across 1,000 and 100,000 distinct active senders, to show whether per-packet cost changes as state grows. Also record setup time: how long it takes to configure N peers, SAs or prefixes.

## Outputs
Commit to a new branch `bench/part1`. Never commit keys, Vault tokens or other secrets.

- `bench/`: scripts and configs that reproduce every test end to end.
- `results/raw/`: JSON or CSV for every run, with the host inventory and software versions.
- `results/summary.md`: a table per measurement, the headline numbers, and a list of caveats and threats to validity.
- `results/plots/`: Mpps vs cores for each packet size; Gbps vs packet size; forged-packet drop rate (both variants); ns per packet; latency CDFs; memory vs number of senders (log scale).
- `results/methodology.md`: a plain-English methodology section of about 200 words, ready to paste into the article (hardware, software versions, generator, tuning, how each number was measured).

When finished, restore every host's original configuration and confirm it.

## Headline numbers I need for the article
For each of LiHA eBPF, WireGuard, IPsec AES-GCM and IPsec integrity-only (and LiHA FPGA where available):
- Mpps per core at 64 and 1500 bytes, for verify and for forged-packet drop (both variants)
- Gbps at 1500 and 8192 bytes, on 1 core and on all cores
- ns per packet for verify and sign
- Added latency, p50 and p99
- Bytes added per packet
- Memory per sender at 1,000,000 senders (or at WireGuard's cap), and verify throughput with 100,000 active senders
