// SPDX-License-Identifier: GPL-2.0
/*
 * blaster - multi-threaded UDP sender using sendmmsg, one pinned thread per CPU.
 *
 *   blaster -d <dst_ip> [-p 9000] -s <ip_len> -t <secs> -c <cpu,cpu,...>
 *           [-S <src_ip,src_ip,...>] [-D <dst_ip,dst_ip,...>] [-b 64] [-r <pps_per_thread>]
 *
 * ip_len is the IPv4 packet length before any authentication or tunnel
 * overhead (payload = ip_len - 28). Thread i binds to source port 20000+i and,
 * when -S is given, to source address S[i % n], so RSS and tunnel selectors
 * see distinct flows. With more sources than threads, thread i owns sources
 * i, i+T, i+2T, ... (one socket each, source port 20000+j) and sends one
 * batch on each in turn, so every source (an IPsec SA) is used by exactly one
 * thread and its sequence numbers stay in order. With -D, thread i sends to D[i % n] instead of -d (used
 * when the DUT is the sender and the flows go to several peers / tunnels). Goes through the normal socket path, so TC egress
 * (LiHA signing), WireGuard and xfrm all apply.
 *
 * Prints one JSON line: packets and bytes sent, per-thread and total pps.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_THREADS 64
#define MAX_BATCH 256

static struct {
	const char *dst; int port; int ip_len; double secs; int batch; long rate;
	int ncpu; int cpus[MAX_THREADS]; int nsrc; char *srcs[MAX_THREADS]; int ndst; char *dsts[MAX_THREADS];
} cfg = { .port = 9000, .batch = 64 };

static atomic_int stop;
static unsigned long sent[MAX_THREADS];
static unsigned long errs[MAX_THREADS];

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void *worker(void *arg)
{
	long id = (long)arg;
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cfg.cpus[id], &set);
	pthread_setaffinity_np(pthread_self(), sizeof(set), &set);

	int fds[MAX_THREADS], nfd = 0;
	for (int j = (int)id; j < (cfg.nsrc > cfg.ncpu ? cfg.nsrc : (int)id + 1); j += cfg.ncpu) {
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		struct sockaddr_in src = { .sin_family = AF_INET, .sin_port = htons(20000 + j) };
		if (cfg.nsrc)
			inet_pton(AF_INET, cfg.srcs[j % cfg.nsrc], &src.sin_addr);
		if (bind(fd, (void *)&src, sizeof(src))) {
			perror("bind");
			exit(1);
		}
		struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(cfg.port) };
		inet_pton(AF_INET, cfg.ndst ? cfg.dsts[id % cfg.ndst] : cfg.dst, &dst.sin_addr);
		if (connect(fd, (void *)&dst, sizeof(dst))) {
			perror("connect");
			exit(1);
		}
		int sndbuf = 64 << 20;
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
		fds[nfd++] = fd;
	}

	size_t len = cfg.ip_len - 28;
	char *buf = calloc(1, len);
	struct mmsghdr msgs[MAX_BATCH];
	struct iovec iov[MAX_BATCH];
	memset(msgs, 0, sizeof(msgs));
	for (int i = 0; i < cfg.batch; i++) {
		iov[i].iov_base = buf;
		iov[i].iov_len = len;
		msgs[i].msg_hdr.msg_iov = &iov[i];
		msgs[i].msg_hdr.msg_iovlen = 1;
	}

	double start = now();
	int turn = 0;
	while (!atomic_load_explicit(&stop, memory_order_relaxed)) {
		if (cfg.rate) {   /* simple pacing for the latency-under-load runs */
			double due = start + (double)sent[id] / cfg.rate;
			while (now() < due && !stop)
				;
		}
		int n = sendmmsg(fds[turn], msgs, cfg.batch, 0);
		turn = (turn + 1) % nfd;
		if (n > 0)
			sent[id] += n;
		else if (errno != EAGAIN && errno != ENOBUFS)
			errs[id]++;
	}
	for (int i = 0; i < nfd; i++)
		close(fds[i]);
	return NULL;
}

static void split(char *s, char **out, int *n)
{
	for (char *t = strtok(s, ","); t && *n < MAX_THREADS; t = strtok(NULL, ","))
		out[(*n)++] = t;
}

int main(int argc, char **argv)
{
	int opt;
	char *cpus = NULL;
	while ((opt = getopt(argc, argv, "d:p:s:t:c:S:D:b:r:")) != -1) {
		switch (opt) {
		case 'd': cfg.dst = optarg; break;
		case 'p': cfg.port = atoi(optarg); break;
		case 's': cfg.ip_len = atoi(optarg); break;
		case 't': cfg.secs = atof(optarg); break;
		case 'c': cpus = optarg; break;
		case 'S': split(optarg, cfg.srcs, &cfg.nsrc); break;
		case 'D': split(optarg, cfg.dsts, &cfg.ndst); break;
		case 'b': cfg.batch = atoi(optarg); break;
		case 'r': cfg.rate = atol(optarg); break;
		default: goto usage;
		}
	}
	if ((!cfg.dst && !cfg.ndst) || cfg.ip_len < 28 || cfg.secs <= 0 || !cpus || cfg.batch < 1 || cfg.batch > MAX_BATCH)
		goto usage;
	char *cp[MAX_THREADS];
	split(cpus, cp, &cfg.ncpu);
	for (int i = 0; i < cfg.ncpu; i++)
		cfg.cpus[i] = atoi(cp[i]);

	pthread_t th[MAX_THREADS];
	double t0 = now();
	for (long i = 0; i < cfg.ncpu; i++)
		pthread_create(&th[i], NULL, worker, (void *)i);
	usleep((useconds_t)(cfg.secs * 1e6));
	atomic_store(&stop, 1);
	for (int i = 0; i < cfg.ncpu; i++)
		pthread_join(th[i], NULL);
	double el = now() - t0;

	unsigned long tot = 0, terr = 0;
	printf("{\"ip_len\":%d,\"threads\":%d,\"secs\":%.3f,\"per_thread_pps\":[", cfg.ip_len, cfg.ncpu, el);
	for (int i = 0; i < cfg.ncpu; i++) {
		printf("%s%.0f", i ? "," : "", sent[i] / el);
		tot += sent[i];
		terr += errs[i];
	}
	printf("],\"packets\":%lu,\"pps\":%.0f,\"payload_gbps\":%.3f,\"errors\":%lu}\n",
	       tot, tot / el, tot * (cfg.ip_len - 28) * 8 / el / 1e9, terr);
	return 0;
usage:
	fprintf(stderr, "usage: %s -d dst -s ip_len -t secs -c cpus [-p port] [-S srcs] [-D dsts] [-b batch] [-r pps_per_thread]\n", argv[0]);
	return 2;
}
