# LiHA benchmark — test plan (part 1)

Status: **approved 2026-11-30.** Before any change, each host's original config was snapshotted to `/root/bench-baseline-config/<host>/`.

### Decisions made after approval

- **MAC definition (changed before any measurement):** `MAC = SHA-256( hdr[20] || key[64] )`. `hdr` is the IPv4 header without options (ihl = 5, tot_len without options), with TOS (DSCP/ECN), TTL and the checksum zeroed, as IPsec AH does. Previously the key came first and TTL/TOS were hashed, so the MAC broke at the first router hop. The reference implementation is `bench/liha_mac.py`. `bench/mac_selftest.py` checks it against the real TC and XDP programs for `use_kfunc` 0, 1 and 2.
- LiHA under test uses `use_kfunc = 2` (`sha256_crypto.ko`, kernel Crypto API).
- **mlx5 striding RQ is turned off on the DUT** (`ethtool --set-priv-flags DATA1a rx_striding_rq off`). At MTU 9000 with a multi-buffer XDP program, striding RQ hands XDP a linear area too short for the Ethernet header, so the verifier returned `XDP_ABORTED` for every packet. This is applied to every system for the whole run, and `restore.sh` reverts it.
- The client for `test/auth_benchmark.py` runs is srv6 (as in your previous runs).
- Host tuning on srv3, srv4, srv6 and srv7 (user's settings, `bench/tune_host.sh`): governor `performance`; rmem/wmem max 512 MB and default 128 MB; `netdev_max_backlog=30000`; `netdev_budget=600`; DATA1a rings 8192/8192; GRO and `rx-udp-gro-forwarding` on; `rp_filter=0`.
- TRex v3.08 runs on srv3/srv6 as a background server (`t-rex-64 -i --no-ofed-check`). The configs are in `bench/trex/`, with `port_mtu: 9000` because mlx5 rejects TRex's default MTU of 65518. Traffic profile: `bench/trex/liha_stl.py`, with 128 sources in 10.8.9.0/24, one fixed packet per source.
- Delivery sink on the DUT: nftables table `inet liha_bench` drops UDP dport 9000 at prerouting (priority -300) and counts the packets as "delivered".
- TRex is installed in `/root/trex` on srv3/srv6, and Vault data is in `/var/lib/vault-bench` on srv8, because `/opt` is a shared NFS mount on every srv host.
- Vault: KV v2 key at `secret/networks/<net>/<len>`, mTLS cert auth. Client certs are in `/etc/xdp/certs` (used by `xdp_bpf_user`) and `/etc/liha/certs` (used by `vault_fetch_key`). Server-side secrets live only in `/root/bench-secrets` on srv8.

## 1. Testbed (from inventory, 2026-11-30)

All hosts are identical:
- CPU: 2× Xeon Gold 6126 (12 cores per socket, hyperthreading on, 2.6 GHz base, 3.7 GHz turbo), 187 GB RAM
- OS: Ubuntu 24.04.5, kernel 7.0.0-38-generic
- Data NIC: `DATA1a`, ConnectX-5 Ex at 100 GbE, on NUMA node 1 (odd CPUs 1,3,…,47), subnet 10.8.9.0/24
- No ESP or TLS hardware offload (`esp-hw-offload: off [fixed]`)

| Role | Host | DATA1a IP |
|---|---|---|
| DUT | srv4 | 10.8.9.24 |
| Generator / tunnel peer 1 | srv3 | 10.8.9.23 |
| Generator / tunnel peer 2 | srv6 | 10.8.9.26 |
| Tunnel peer 3, sockperf client, sign-test sink | srv7 | 10.8.9.27 |
| Vault server | srv8 | 10.8.9.28 (not measured; it has no cpufreq control and a higher RTT) |
| — | srv5 | unreachable, not used |

## 2. Software to install (requires approval)

| Host | Packages |
|---|---|
| all of srv3, 4, 6, 7 | `iperf3 sockperf wireguard-tools python3-scapy linux-tools-$(uname -r)` (only where perf is missing) |
| srv3, srv6 | TRex v3.x (tarball from trex-tgn.cisco.com, installed in `/opt/trex`), plus `rdma-core` / `libibverbs` for mlx5 |
| srv8 | HashiCorp Vault (official apt repo), file storage backend, TLS with a self-signed CA made for this test |
| srv4 | the repo build (already done), plus `kmodule/` built against the running kernel |

TRex runs on the mlx5 bifurcated driver, so the kernel netdev on the generators stays up and no driver rebinding is needed.

## 3. Tuning (identical for every system, recorded with each run)

- Governor `performance` on srv3, 4, 6 and 7. Turbo stays **on** (the current state), and this is recorded.
- irqbalance is already inactive everywhere and stays that way.
- MTU 1500 on DATA1a for all hosts (srv3, 6, 7 and 8 are currently at 9000). MTU 9000 is used only for the 8192-byte test.
- **Core count N** on the DUT: N physical cores on NUMA node 1 (CPUs 1,3,5,…), with one RX queue per core (`ethtool -L DATA1a combined N`), RSS spread evenly across them (`ethtool -X DATA1a equal N`), and the IRQ for each queue pinned to its core.
- **Main curve: N = 1, 2, 4, 8, 12.** N = 16 and 24 are reported separately, because they need either hyperthread siblings (16: 12 physical cores + 4 siblings) or the far socket (24: all 24 physical cores, half of them remote from the NIC). Both effects are labelled.
- **Limiting WireGuard's crypto workers:** at each N, every CPU outside the N-core set is taken offline through `/sys/devices/system/cpu/cpuX/online`, except CPU0, which can't be offlined. The same offline set is used for **every** system at that N. Because CPU0 stays online and may run WireGuard work, `perf stat` counts cycles on all online CPUs (the N cores plus CPU0) for every system.
- Sysctls are identical across systems; the only change is `kernel.bpf_stats_enabled=1`, which is set during every run, including the baselines.
- Each data point: 10 s warm-up, then 5 × 30 s runs. Report median, min and max.

## 4. Systems under test

| # | System | DUT setup |
|---|---|---|
| A | Baseline A | no XDP or TC program |
| B | Baseline B | new `xdp_parse_pass`: parses Eth/IPv4/options/UDP the same way the verifier does, then `XDP_PASS` |
| L | LiHA eBPF | XDP `xdp_ip_hash_verify` + TC `tc_ip_hash`, `xdp_use_kfunc config_map 2` (sha256_crypto.ko, `bpf_sha256_keyed_hash`) |
| W | WireGuard | in-kernel module, `wg` with default settings, one tunnel per peer |
| G | IPsec ESP tunnel, AES-GCM-128 | `ip xfrm` static SAs, `rfc4106(gcm(aes))`, 160-bit key, ICV 128 |
| M | IPsec ESP integrity-only | `rfc4543(gcm(aes))` (AES-GMAC, null encryption), same layout |

There is no ESP offload on these NICs, so G and M are software-only, and no "with offload" variant will be run. FPGA: skipped, as you asked.

Example of the IPsec configuration (one direction; keys are random, generated per run, and never written to the repo):
```
ip xfrm state add src 10.8.9.23 dst 10.8.9.24 proto esp spi 0x100 mode tunnel \
   aead 'rfc4106(gcm(aes))' 0x<20-byte key> 128
ip xfrm policy add src 10.9.23.0/24 dst 10.9.24.0/24 dir in tmpl src 10.8.9.23 dst 10.8.9.24 proto esp mode tunnel
# integrity-only: aead 'rfc4543(gcm(aes))' 0x<20-byte key> 128
```

## 5. Code I will add (in `bench/`)

1. `gen_liha_pcap.py`: builds packets with Scapy and computes the LiHA MAC offline, using the same algorithm as `sha256.h`/`sha256_crypto` (SHA-256 over the immutable IP header fields under `field_mask`, with the 64-byte key appended). There is no golden-MAC code in the repo, so this is new. It is checked two ways: (a) a packet stamped by TC on srv3 and the offline MAC for the same headers must match byte for byte; (b) the XDP verifier on srv4 must accept 100% of replayed packets. If either check fails, nothing gets measured until it is fixed.
2. `xdp_bench_kern.c`: Baseline B (`xdp_parse_pass`) and a **verify-and-count** variant (verifies, counts in a per-CPU map, then `XDP_DROP`) for mode (i). It reuses the code from `xdp_prog_kern_05.c`, so the verification path is identical.
3. Drivers: `run_verify.sh`, `run_sign.sh`, `run_forged.sh`, `run_latency.sh`, `run_overhead.sh`, `run_vault.sh` and `run_rotation.sh`, plus a shared `lib.sh` (setting cores/queues, offlining CPUs, collecting bpftool and perf stats, writing JSON).
4. `sign_blaster.c`: a multi-threaded `sendmmsg` UDP sender, pinned one thread per core (unless `test/udp_bench` already does this; I'll check and reuse it if so).
5. `plot.py`, `summarize.py` and `restore.sh`. `restore.sh` restores each host from `/root/bench-baseline-config`.

## 6. Measurements

Sizes: 64, 128, 512, 1024 and 1500 B (IP length before authentication is added), plus 8192 B at MTU 9000.

**M1. Verify throughput (receive side, on srv4).**
- LiHA mode (i), verify-and-count: TRex on srv3 + srv6 replays the pcaps from `gen_liha_pcap.py`. Source IPs are varied inside the protected prefix and UDP ports are varied, so RSS spreads the load. *Risk: mlx5 RSS may not hash L4 for IPv4 packets that carry options; the smoke test checks the per-queue distribution, and if it's uneven I rely on source-IP variation.* Compared with Baseline B.
- Mode (ii), verify-and-deliver (the head-to-head comparison): packets go up the stack and are dropped by an nftables rule at `prerouting` (for W, on `wg0` ingress; for G and M, after decapsulation). This means every system pays receive + verify/decrypt + IP-layer delivery and nobody pays socket cost. One extra reference point at 1500 B, N = 4 delivers to a UDP socket.
- W, G and M: real tunnel traffic from srv3, srv6 and srv7 (iperf3 -u / pktgen into the tunnel device, with each peer using all its cores).
- **Bottleneck check for every point:** DUT cores ≥ 95% busy (from `mpstat`) and generator cores under 90%. Otherwise the point is flagged and not reported as a DUT number.

**M2. Sign throughput (transmit side, on srv4).** `sign_blaster` on N cores sends to srv7, which drops with XDP. Systems: Baseline A (the stack's ceiling), LiHA TC egress, WireGuard encryption, and both IPsec variants. Results in Mpps and Gbps, as counted on srv7.

**M3. Forged-packet drop rate (100% invalid traffic), Mpps per core.**
- (a) Junk: LiHA with a source outside every prefix (*note: by current design this is `XDP_PASS`, not a drop; I'll report it as-is and add a variant where unknown prefixes are dropped, labelled as such*); WireGuard with an unknown receiver index; IPsec with an unknown SPI.
- (b) Worst case: valid identifier, bad MAC. LiHA: source inside the prefix with a flipped MAC byte. WireGuard: live receiver index with a corrupted tag. IPsec: live SPI with a corrupted ICV (anti-replay window spread so packets are not dropped as replays before the crypto runs). These packets are built with Scapy from captured live headers and replayed with TRex.

**M4. CPU cost per packet.** With `bpf_stats_enabled=1`, `run_time_ns / run_cnt` from `bpftool prog show` for the XDP and TC programs. For every system, `perf stat -e cycles -C <online cpus>` over the measured window, divided by packets processed. Measured at N = 1 for all sizes, and for both verify and sign.

**M5. Latency.** `sockperf ping-pong` between srv7 and srv4 at 64, 512 and 1500 B, reporting p50, p99 and p99.9. Run unloaded, and with background load at 50% of that system's own maximum throughput from M1 (generated by srv3).

**M6. Bytes on the wire.** `tcpdump -s 0` on srv7 for every system and size; report bytes per packet minus Baseline A, plus goodput at MTU 1500. LiHA adds 36 B by design, and the capture verifies this.

**M7. Key fetch.** 100 × `vault_fetch_key` from srv4 to srv8. Wall time split with `curl -w` (`time_connect`, `time_appconnect` for TLS, `time_starttransfer` − `time_appconnect` for Vault). Report p50 and p99.

**M8. Key rotation.** Steady LiHA traffic from srv3 to srv4 (TC-signed, real sender) at 50% of the maximum. Keys are swapped every 1, 10 and 60 s on both sides with `xdp_bpf_user add-hex` over 5 minutes, counting MAC failures (`verify_result == -2`) and missing packets. Sender and receiver keys are not updated atomically, so losses are possible; I will report what actually happens.

**M9. Scaling analysis.** For every N, collect per-queue packet counts (RSS balance), `ethtool -S` drops and pause frames (`rx_out_of_buffer`, `rx_discards_phy`), PCIe/memory bandwidth via `perf stat` uncore counters if available, and generator CPU. Each plateau is explained with this evidence. The NIC limits are 100 GbE line rate and PCIe 3.0 x16 (~126 Gb/s raw).

## 7. Smoke test before the full matrix

1. Load LiHA on srv3 (TC) and srv4 (XDP); send 1000 packets from srv3 and check all of them are accepted and stripped.
2. Check the offline pcap MAC matches the TC MAC (§5.1).
3. Check RSS spreads LiHA packets across N = 4 queues.
4. Do one short point per system to check the scripts work end to end.

## 8. Runtime estimate

Core matrix: 6 sizes × 7 core counts × 6 systems × (10 s + 5 × 30 s), about 11 h for M1 mode (ii); a similar order for M2; about 3 h each for M1 (i) and M3. Including M4–M9, roughly **30–40 h of unattended running**, done in stages. Each stage is committed as it completes.

## 9. Outputs and safety

- Branch `bench/part1`: `bench/`, `results/raw/` (JSON per run, including the inventory), `results/summary.md`, `results/plots/`, `results/methodology.md`.
- Keys, Vault tokens, IPsec/WireGuard keys and TLS private keys live only in `/root/bench-secrets/` on each host (mode 700) and are never committed. A pre-commit grep checks this.
- Only srv3, 4, 6, 7 and 8 are touched. The switch is not touched.
- When finished: `restore.sh` reverts the MTU, queues, RSS, IRQ affinity, governor, CPU online state and sysctls, removes the XDP/TC programs, WireGuard interfaces, xfrm states and the Vault service, and then diffs each host against its snapshot to confirm.

## Switch

No switch details are needed. Every DATA1a link negotiates 100 Gb/s (per `ethtool`). A 9000-byte frame (`ping -M do -s 8972`) passes through the switch between srv3, srv6, srv7 and srv8 in both directions. One early probe from srv3 to srv7 was lost and the retries all succeeded. srv4 is at MTU 1500, so its jumbo path gets the same check before the 8192-byte test.

## M10: state and memory vs number of senders (added after approval)
- N = 1k, 10k, 100k, 1M for WireGuard peers, IPsec SA pairs + policies, LiHA prefixes. M9 skipped at the user's request.
- Memory: /proc/meminfo + /proc/slabinfo deltas (WG, IPsec); bpftool map memlock cross-checked with /proc/meminfo (LiHA). Setup time recorded.
- LiHA key map size raised only for this test: built with -DLIHA_KEY_MAP_MAX=1048576 (default stays 1000).
- Throughput (a), all systems, comparable: N configured, exactly the same active flows and generators as M1 (TRex 128 sources for LiHA, 24 tunnel flows for WG/IPsec), so the only change from M1 is the table size, 1 core, 64/1500 B.
- Throughput (b), LiHA and IPsec only: 1k and 100k active senders replayed by TRex (pre-signed / pre-encrypted). WireGuard excluded: each active peer needs a real handshake.
- LiHA grouped-prefix case (e.g. 1k prefixes covering 1M hosts) is reported separately as LiHA-only.

## Deviation: MTU 9000 for all sizes (user decision, 2026-11-30)
The plan said MTU 1500 except for the 8192-byte test. M1 and M2 actually ran with MTU 9000 on DATA1a of every host
for all sizes, and the user chose to keep it that way rather than re-run. At 64 B and 1500 B no packet is fragmented
at either MTU, so per-packet cost is not expected to change. Running at MTU 1500 would also have pushed a 1500-byte packet
plus the LiHA option (36 B) or tunnel overhead over the MTU, forcing a smaller test size such as 1464 B.
This is reported as a deviation in results/methodology.md and in the caveats of results/summary.md.

## M5–M10 runners: decisions and deviations (2026-11-30)
- Chain after the IPsec M1 re-run: bench/sync_peers.sh (identical LiHA code on srv3/6/7), M6, M7, M8, M5, M10. M9 skipped.
- M5 latency: client **srv6, not srv7** (srv7 has no Vault client certs and no kfunc module). srv4 at 12 cores.
  LiHA protects both directions (bench/liha_both.sh: XDP verifier + TC signer on each host; striding RQ turned off on
  srv6 while it runs, then restored). Background load: 1500-byte packets from srv3 at 50% of the system's own M1
  maximum at 12 cores / 1500 B, for every probe size (M1 has no 512 B point). 3 × 20 s sockperf runs per point.
- M6: captured on srv7, 20 data packets per system and size (handshakes and keepalives filtered out).
- M7: 100 × (login + secret GET) with curl -w timings, plus 100 × end-to-end `xdp_bpf_user add-key`.
- M8: sender srv6 (TC-signed blaster, 16 threads, 1500 B) at 50% of LiHA's M1 12-core 1500 B maximum; srv4 at 12 cores.
  Phases of 300 s: control, rotation every 60, 10 and 1 s; srv4 and srv6 updated concurrently.
- xdp_bpf_user: new opt-in LIHA_MAP_ID env var selects a map by id (a host running both the signer and the verifier
  has two src_ip_key_maps; the name search returns only the oldest). Default behaviour unchanged.
- M10: memory via /proc/meminfo + /proc/slabinfo deltas (and bpftool bytes_memlock for LiHA, which is a computed
  figure: ~100 B per entry). LiHA entries are random /32s in 10.0.0.0/8 (outside 10.8.9.0/24), so the lookup for the
  test traffic walks a dense trie. thr_a uses exactly M1's procedure with N extra senders configured (N = 0, 1k, 1M).
  thr_b (LiHA and IPsec only) replays one pre-built packet per sender with TRex push_remote; the IPsec SAs there use
  replay-window 0 (verified in a netns: identical replays are decrypted and delivered; a corrupted ICV is rejected).
