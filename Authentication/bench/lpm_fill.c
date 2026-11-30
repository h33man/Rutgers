// SPDX-License-Identifier: GPL-2.0
/*
 * lpm_fill - bulk-load LiHA's src_ip_key_map (M10).
 *
 *   lpm_fill <map_id> <entries.bin>
 *
 * entries.bin: packed records of 80 bytes
 *   u32 prefixlen | u32 addr (network order) | value (72 bytes: struct ip_auth_data,
 *   field_mask = FIELD_SRC_IP|FIELD_DST_IP (24) as xdp_bpf_user writes,
 *   {u32 field_mask; u8 key[64]; u8 action;} with its padding)
 * One bpf(BPF_MAP_UPDATE_ELEM) per record, the same call xdp_bpf_user makes.
 * Prints {"entries":N,"secs":T,"errors":E}. The file holds throwaway benchmark
 * keys: keep it on tmpfs and delete it after use.
 */
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct rec { uint32_t prefixlen, addr; uint8_t value[72]; };

static long bpf(int cmd, union bpf_attr *a) { return syscall(__NR_bpf, cmd, a, sizeof(*a)); }

int main(int argc, char **argv)
{
	if (argc != 3) { fprintf(stderr, "usage: %s <map_id> <entries.bin>\n", argv[0]); return 2; }
	union bpf_attr a; memset(&a, 0, sizeof(a));
	a.map_id = strtoul(argv[1], NULL, 10);
	int fd = bpf(BPF_MAP_GET_FD_BY_ID, &a);
	if (fd < 0) { perror("BPF_MAP_GET_FD_BY_ID"); return 1; }
	FILE *f = fopen(argv[2], "rb");
	if (!f) { perror("open"); return 1; }
	struct rec r; long n = 0, err = 0;
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	while (fread(&r, sizeof(r), 1, f) == 1) {
		memset(&a, 0, sizeof(a));
		a.map_fd = fd; a.key = (uintptr_t)&r; a.value = (uintptr_t)r.value; a.flags = BPF_ANY;
		if (bpf(BPF_MAP_UPDATE_ELEM, &a)) err++;
		n++;
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	printf("{\"entries\":%ld,\"secs\":%.3f,\"errors\":%ld}\n", n,
	       (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9, err);
	return err ? 1 : 0;
}
