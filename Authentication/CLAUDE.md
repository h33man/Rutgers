# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Research code for per-packet network authentication in eBPF. The sender adds a keyed SHA-256 digest to each outgoing IPv4/UDP packet as an IP option. The receiver checks it at XDP and either drops the packet or strips the option. The build setup comes from the xdp-project `xdp-tutorial`. That is why `common/`, `basic-solutions/`, `testenv/` and the vendored `lib/` (libbpf + xdp-tools, checked into the tree) look like tutorial code.

## Build

This project is the `Authentication/` subdirectory of a larger git repo rooted at `/root/Rutgers`, so run git commands with that in mind. The Makefiles break on paths with spaces, so keep the directory name one word. The `ddos/` playbooks hardcode `/root/Rutgers/Authentication`.

```sh
./configure && make              # top level: builds lib/, basic-solutions/, packet-solutions/
make -C packet-solutions         # main XDP/TC programs + userspace tools
make -C kmodule                  # kfunc kernel modules against running kernel (KDIR=... to override)
make -C kmodule sha256           # single module: sha256 | sha512 | hmac | blake3 | sha256_kfunc | chacha20_kfunc
make -C packet-solutions/hash    # hash-benchmark XDP variants (xdp_<algo>.o)
make -C ddos                     # udp_client (attack generator) + vault_fetch_key
make -C test                     # udp_bench + udp_echo_server
```

Dependencies (clang/llc, libelf, kernel headers, bpftool) are listed in `setup_dependencies.org`. `packet-solutions` also links against `libcurl` and `libcjson` for Vault. BPF objects are built with `-Werror`. Define `BPF_DEBUG` (commented out in `packet-solutions/Makefile`) to turn on the `bpf_printk` timing instrumentation.

There is no unit-test suite. Testing means loading programs onto real or veth interfaces and measuring them. `testenv/testenv.sh setup --name=test` creates a veth/netns pair for local testing.

## Architecture

**Wire format.** The hash is carried as IP option `IP_OPT_HASH_ID` = 27, length `IP_OPT_HASH_LEN` = 36: 2 bytes of option header, 2 marker bytes `0x12 0x34`, and a 32-byte SHA-256 digest (`packet-solutions/sha256.h`). Only UDP over IPv4 is processed. Everything else passes through.

**Sender (egress, TC).** `packet-solutions/tc_prog_kern_02.c`, section `tc_ip_hash`, is attached with `tc filter add dev <if> egress bpf obj tc_prog_kern_02.o sec tc_ip_hash` after a `clsact` qdisc. It grows the IP header, computes the digest and inserts the option.

**Receiver (ingress, XDP).** `packet-solutions/xdp_prog_kern_05.c` is the current program (`xdp_prog_kern_02.c` is an older version). Its sections:
- `xdp_ip_hash_verify`: looks up the key by source IP, verifies the digest, then applies the per-rule action (ALLOW strips the option, MARK passes it, DROP drops it). A digest mismatch is dropped (`verify_result == -2`). Packets with no key or no options pass through.
- `xdp_ip_hash`: the XDP-side adder. `xdp_pass` is a baseline.
- The section names are non-standard, so `packet-solutions/xdp_loader.c` forces the XDP program type and sets `BPF_F_XDP_HAS_FRAGS` (for 9000 MTU) on every program before loading. It loads `xdp_prog_kern_05.o` and pins to `/sys/fs/bpf/xdp_verify`.

**Maps shared by the kernel and userspace programs** (defined in `packet-solutions/helpers.h` and `sha256.h`):
- `src_ip_key_map`: an `LPM_TRIE` keyed by `{u32 prefixlen, u32 addr}`. Each value holds `{field_mask, key[64], action}`. Any struct change must be mirrored in `xdp_bpf_user.c`, which says "Must match the eBPF program definitions".
- `config_map`: holds `use_kfunc`, which selects at runtime between the in-BPF SHA-256 (`sha256.h`) and a kernel-module kfunc.
- `sha256_ctx_map`, `sha256_temp_map` and `verify_map` are per-CPU scratch space. They work around the 512-byte BPF stack limit, so put large buffers there, not on the stack.

**Userspace control tools** (`packet-solutions/`):
- `xdp_bpf_user {init|add <cidr> <password>|add-hex <cidr> <128-hex>|add-key <cidr> <vault_url>|delete|list|show-key}` manages `src_ip_key_map`. It finds maps by name with `bpf_map_get_next_id`. `add-key` fetches the key from HashiCorp Vault over mTLS using certs in `/etc/xdp/certs`; see `install_vault.sh` and `ddos/vault-key-daemon.sh`.
- `xdp_use_kfunc config_map [0|1]` switches between the custom SHA-256 (0) and the kfunc (1).

**Kfunc kernel modules** (`kmodule/`). These register BPF kfuncs such as `bpf_sha256_*`, a ChaCha20/Poly1305 MAC, SHA-512, HMAC and BLAKE3. The BPF side declares them as `extern ... __ksym` in `packet-solutions/*_kfunc.h` / `sha256_crypto.h`. The matching `.ko` must be `insmod`ed before a program that references its kfuncs will pass the verifier. The two SHA-256 modules work differently. `sha256_crypto.ko` exposes one kfunc, `bpf_sha256_keyed_hash`, built on the kernel Crypto API. `sha256_kfunc.ko` exposes a context-based API (`bpf_sha256_ctx_create`, `bpf_sha256_oneshot`, …).

**Hash benchmark** (`packet-solutions/hash/`). `xdp_hash_bench.c` is compiled once per `-DALGO_*` flag into `xdp_<algo>.o`:
- `make load_<algo> IFACE=...` and `make unload` attach and detach a variant through bpftool.
- `make instrcount` prints verifier instruction counts, and needs the kmodules loaded.
- `bench_tool.py` and `pktgen.sh` drive the measurements.
- The `modules` target refers to a `hash_kfunc.c` that does not exist in that directory, which is why it is commented out of `all`. Build modules from `kmodule/` instead.

**Experiments**:
- `ddos/` holds the Ansible playbooks for the ORBIT testbed. `setup_ebpf.yml` shows the full bring-up order on a node: insmod modules → clsact → attach TC → `xdp_bpf_user add-hex` → `xdp_use_kfunc config_map 1`. `ddos/README` covers the rest.
- `test/` holds the Python benchmark, monitor and plot scripts (iperf3/sockperf). Results go to JSON, and the plotting scripts read that JSON.
- `lookup_table_builder.py` generates realistic prefix/key sets like `prefixes.txt` and loads them through `xdp_bpf_user`.
