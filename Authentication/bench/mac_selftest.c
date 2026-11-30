// SPDX-License-Identifier: GPL-2.0
/*
 * mac_selftest - run the real LiHA TC signer and XDP verifier on crafted
 * packets with BPF_PROG_TEST_RUN (no NIC involved).
 *
 * Usage: mac_selftest <obj_dir> <use_kfunc> < cases
 *   Each input line:  "<tc|xdp> <hex packet starting at Ethernet>"
 *   Each output line: "<tc|xdp> ret=<retval> <hex output packet>"
 *
 * The test key is bytes 0x00..0x3f for 10.0.0.0/8 with action ALLOW
 * (verifier strips the option). bench/mac_selftest.py drives this and
 * checks the MACs against a Python reference implementation.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define PIN_DIR "/sys/fs/bpf/liha_selftest"
#define MAX_PKT 16384

/* Must match packet-solutions/helpers.h */
struct ip_auth_data {
	__u32 field_mask;
	__u8  key[64];
	__u8  action;
};
struct ipv4_lpm_key {
	__u32 prefixlen;
	__u32 data;
};
#define ACTION_ALLOW 1

static struct bpf_object *open_obj(const char *dir, const char *name)
{
	char path[512];
	LIBBPF_OPTS(bpf_object_open_opts, o, .pin_root_path = PIN_DIR);
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	struct bpf_object *obj = bpf_object__open_file(path, &o);
	if (!obj) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		exit(1);
	}
	return obj;
}

static int hex2bin(const char *h, unsigned char *out, int max)
{
	int n = 0;
	while (h[0] && h[1] && n < max) {
		unsigned v;
		if (sscanf(h, "%2x", &v) != 1)
			break;
		out[n++] = v;
		h += 2;
	}
	return n;
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s <obj_dir> <use_kfunc>\n", argv[0]);
		return 2;
	}
	mkdir(PIN_DIR, 0700);

	struct bpf_object *tc = open_obj(argv[1], "tc_prog_kern_02.o");
	struct bpf_object *xdp = open_obj(argv[1], "xdp_prog_kern_05.o");
	struct bpf_program *p;

	bpf_object__for_each_program(p, tc)
		bpf_program__set_type(p, BPF_PROG_TYPE_SCHED_CLS);
	bpf_object__for_each_program(p, xdp) {
		bpf_program__set_type(p, BPF_PROG_TYPE_XDP);
		bpf_program__set_flags(p, bpf_program__flags(p) | BPF_F_XDP_HAS_FRAGS);
	}

	if (bpf_object__load(tc)) {
		fprintf(stderr, "load tc object failed\n");
		return 1;
	}
	/* Share the key map so both programs see the same key. config_map is
	 * shared through LIBBPF_PIN_BY_NAME under PIN_DIR. */
	int keymap = bpf_object__find_map_fd_by_name(tc, "src_ip_key_map");
	if (bpf_map__reuse_fd(bpf_object__find_map_by_name(xdp, "src_ip_key_map"), keymap)) {
		fprintf(stderr, "reuse src_ip_key_map failed\n");
		return 1;
	}
	if (bpf_object__load(xdp)) {
		fprintf(stderr, "load xdp object failed\n");
		return 1;
	}

	struct ipv4_lpm_key k = { .prefixlen = 8, .data = inet_addr("10.0.0.0") };
	struct ip_auth_data v = { .field_mask = 0, .action = ACTION_ALLOW };
	for (int i = 0; i < 64; i++)
		v.key[i] = i;
	__u32 zero = 0;
	__u8 cfg[8] = { (__u8)atoi(argv[2]) };
	if (bpf_map_update_elem(keymap, &k, &v, BPF_ANY) ||
	    bpf_map_update_elem(bpf_object__find_map_fd_by_name(tc, "config_map"), &zero, cfg, BPF_ANY)) {
		fprintf(stderr, "map update failed: %s\n", strerror(errno));
		return 1;
	}

	int tc_fd = bpf_program__fd(bpf_object__find_program_by_name(tc, "tc_ip_hash_func"));
	int xdp_fd = bpf_program__fd(bpf_object__find_program_by_name(xdp, "xdp_ip_hash_verify_func"));

	static char line[2 * MAX_PKT + 16];
	static unsigned char in[MAX_PKT], out[MAX_PKT];
	while (fgets(line, sizeof(line), stdin)) {
		char which[8];
		char *hex = strchr(line, ' ');
		if (!hex || sscanf(line, "%7s", which) != 1)
			continue;
		int len = hex2bin(hex + 1, in, MAX_PKT);
		LIBBPF_OPTS(bpf_test_run_opts, t,
			    .data_in = in, .data_size_in = len,
			    .data_out = out, .data_size_out = sizeof(out),
			    .repeat = getenv("REPEAT") ? atoi(getenv("REPEAT")) : 1);
		int fd = strcmp(which, "tc") == 0 ? tc_fd : xdp_fd;
		if (bpf_prog_test_run_opts(fd, &t)) {
			printf("%s err=%d\n", which, errno);
			continue;
		}
		if (getenv("REPEAT"))
			fprintf(stderr, "%s duration_ns=%u\n", which, t.duration);
		printf("%s ret=%u ", which, t.retval);
		for (__u32 i = 0; i < t.data_size_out; i++)
			printf("%02x", out[i]);
		printf("\n");
		fflush(stdout);
	}

	bpf_object__unpin_maps(tc, PIN_DIR);
	rmdir(PIN_DIR);
	return 0;
}
