/* vi: set sw=4 ts=4: */
/*
 * psitop - live Linux PSI & cgroup v2 contention / tail-latency monitor
 *
 * Single-file native BusyBox applet with zero external dependencies.
 * Reads system-wide /proc/pressure/{cpu,memory,io}, /proc/meminfo
 * (Dirty, Writeback, Slab/SUnreclaim), and recursively scans cgroup v2
 * (/sys/fs/cgroup tree) for cpu.pressure, memory.pressure, io.pressure,
 * cpu.stat, cpu.max, memory.{current,max,high,stat,events}, io.stat, and
 * cgroup.procs. Ranks containers/cgroups by stall score and classifies
 * WHY they stall: THROTTLED, RECLAIM, THRASH, OOM, IO-WAIT, CPU-QUEUE, SLAB.
 *
 * Licensed under GPLv2+ (matching BusyBox).
 */

//config:config PSITOP
//config:	bool "psitop (PSI & cgroup v2 stall/contention monitor)"
//config:	default y
//config:	help
//config:	Monitor Linux Pressure Stall Information (/proc/pressure/*) and
//config:	cgroup v2 contention (throttling, memory reclaim, workingset refault
//config:	thrashing, slab pressure, writeback congestion, OOM events, and I/O
//config:	stalls) to pinpoint silent tail-latency root causes per container.

//applet:IF_PSITOP(APPLET(psitop, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_PSITOP) += psitop.o

//usage:#define psitop_trivial_usage
//usage:       "[OPTIONS]"
//usage:#define psitop_full_usage "\n\n"
//usage:       "Live PSI and cgroup v2 stall/contention monitor\n"
//usage:     "\n	-1, --once		Print a single snapshot and exit"
//usage:     "\n	-d, --interval SEC	Refresh interval in seconds (default: 1.0)"
//usage:     "\n	-s, --sample SEC	In --once mode, measure deltas over SEC seconds"
//usage:     "\n	-n, --count N		Exit after N iterations"
//usage:     "\n	-k, --limit N		Show top N cgroups (default: 20)"
//usage:     "\n	    --sort FIELD	score|cpu|mem|io|throttle|oom|ram (default: score)"
//usage:     "\n	-f, --filter SUBSTR	Show only cgroups matching SUBSTR"
//usage:     "\n	-z, --nonzero		Hide idle cgroups with zero stall/events"
//usage:     "\n	    --root PATH		cgroup v2 mount path (default: /sys/fs/cgroup)"
//usage:     "\n	-a, --alert		Exit 2 if any stall exceeds --threshold"
//usage:     "\n	    --threshold PCT	Stall % threshold for --alert (default: 5.0)"
//usage:     "\n	-j, --json		Machine-readable JSON output"
//usage:     "\n	-b, --bytes		Show sizes in raw bytes"
//usage:     "\n	    --no-color		Disable ANSI colors"

#include "libbb.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PSITOP_PROC_PRESSURE  "/proc/pressure"
#define PSITOP_PROC_MEMINFO   "/proc/meminfo"
#define PSITOP_DEFAULT_CGROUP "/sys/fs/cgroup"
#define PSITOP_MAX_CGROUPS    1024
#define PSITOP_MAX_DEPTH      12
#define PSITOP_PATH_MAX       320

enum {
	SORT_SCORE = 0,
	SORT_CPU,
	SORT_MEM,
	SORT_IO,
	SORT_THROTTLE,
	SORT_OOM,
	SORT_RAM
};

struct psi_metric {
	double avg10;
	double avg60;
	double avg300;
	unsigned long long total_us;
	double delta_pct; /* computed over sample interval */
};

struct psi_pair {
	bool present;
	struct psi_metric some;
	struct psi_metric full;
};

struct host_meminfo {
	unsigned long long mem_total;
	unsigned long long mem_avail;
	unsigned long long slab;
	unsigned long long slab_reclaim;
	unsigned long long slab_unreclaim;
	unsigned long long dirty;
	unsigned long long writeback;
	unsigned long long swap_total;
	unsigned long long swap_free;
};

struct cg_sample {
	char path[PSITOP_PATH_MAX];
	char display[PSITOP_PATH_MAX];
	bool has_cpu_psi;
	bool has_mem_psi;
	bool has_io_psi;
	struct psi_pair cpu_psi;
	struct psi_pair mem_psi;
	struct psi_pair io_psi;

	/* cpu.stat & cpu.max */
	unsigned long long cpu_usage_us;
	unsigned long long nr_periods;
	unsigned long long nr_throttled;
	unsigned long long throttled_us;
	double cpu_quota_cores; /* 0 = unlimited */

	/* memory.{current,max,high,stat,events} */
	unsigned long long mem_current;
	unsigned long long mem_max;   /* 0 = max/unlimited */
	unsigned long long mem_high;  /* 0 = max/unlimited */
	unsigned long long mem_anon;
	unsigned long long mem_file;
	unsigned long long mem_slab;
	unsigned long long pgscan;
	unsigned long long refault;
	unsigned long long ev_low;
	unsigned long long ev_high;
	unsigned long long ev_max;
	unsigned long long ev_oom;
	unsigned long long ev_oom_kill;

	/* io.stat aggregate */
	unsigned long long io_rbytes;
	unsigned long long io_wbytes;

	/* cgroup.procs count */
	int nprocs;

	/* Computed deltas over sample interval */
	double cpu_pct;
	double thr_pct;
	unsigned long long d_nr_throttled;
	unsigned long long d_ev_high;
	unsigned long long d_ev_max;
	unsigned long long d_ev_oom;
	unsigned long long d_ev_oom_kill;
	unsigned long long d_pgscan;
	unsigned long long d_refault;
	unsigned long long d_io_rbytes;
	unsigned long long d_io_wbytes;

	/* Scoring & root-cause tags */
	double stall_score;
	double peak_stall_pct;
	char why[96];
};

struct psitop_opts {
	bool once;
	bool nonzero;
	bool alert;
	bool json;
	bool in_bytes;
	bool no_color;
	bool use_color;
	int count;
	int limit;
	int sort_by;
	double interval;
	double sample_sec;
	double threshold;
	const char *filter;
	const char *cg_root;
};

static volatile sig_atomic_t g_psitop_stop = 0;

static void psitop_sig_handler(int sig)
{
	(void)sig;
	g_psitop_stop = 1;
}

static unsigned long long psitop_now_us(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000000ULL + (unsigned long long)(ts.tv_nsec / 1000L);
}

static void psitop_sleep_sec(double sec)
{
	struct timespec req, rem;
	if (sec <= 0.0) return;
	req.tv_sec = (time_t)sec;
	req.tv_nsec = (long)((sec - (double)req.tv_sec) * 1e9);
	if (req.tv_nsec < 0) req.tv_nsec = 0;
	if (req.tv_nsec >= 1000000000L) { req.tv_sec++; req.tv_nsec -= 1000000000L; }
	while (nanosleep(&req, &rem) < 0 && errno == EINTR && !g_psitop_stop)
		req = rem;
}

static void psitop_json_str(const char *s)
{
	putchar('"');
	for (; s && *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c == '"' || c == '\\') { putchar('\\'); putchar((int)c); }
		else if (c == '\n') fputs("\\n", stdout);
		else if (c == '\r') fputs("\\r", stdout);
		else if (c == '\t') fputs("\\t", stdout);
		else if (c < 0x20) printf("\\u%04x", c);
		else putchar((int)c);
	}
	putchar('"');
}

static void psitop_fmt_size(char *out, size_t outsz, unsigned long long bytes, bool raw)
{
	static const char *const units[] = { "B", "K", "M", "G", "T", "P" };
	double v = (double)bytes;
	int u = 0;
	if (raw) {
		snprintf(out, outsz, "%llu", bytes);
		return;
	}
	while (v >= 1024.0 && u < 5) {
		v /= 1024.0;
		u++;
	}
	if (u == 0) snprintf(out, outsz, "%lluB", bytes);
	else if (v < 10.0) snprintf(out, outsz, "%.1f%s", v, units[u]);
	else snprintf(out, outsz, "%.0f%s", v, units[u]);
}

static bool psitop_read_file(const char *path, char *buf, size_t bufsz)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;
	if (fd < 0) return false;
	n = read(fd, buf, bufsz - 1);
	close(fd);
	if (n <= 0) return false;
	buf[n] = '\0';
	return true;
}

static void psitop_read_psi_file(const char *path, struct psi_pair *out)
{
	char buf[512], *line, *save = NULL;
	memset(out, 0, sizeof(*out));
	if (!psitop_read_file(path, buf, sizeof(buf)))
		return;
	out->present = true;
	for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		struct psi_metric *m = NULL;
		if (strncmp(line, "some ", 5) == 0) m = &out->some;
		else if (strncmp(line, "full ", 5) == 0) m = &out->full;
		if (!m) continue;
		(void)sscanf(line + 5, "avg10=%lf avg60=%lf avg300=%lf total=%llu",
			     &m->avg10, &m->avg60, &m->avg300, &m->total_us);
	}
}

static void psitop_read_meminfo(struct host_meminfo *mi)
{
	FILE *fp = fopen(PSITOP_PROC_MEMINFO, "r");
	char line[256];
	memset(mi, 0, sizeof(*mi));
	if (!fp) return;
	while (fgets(line, sizeof(line), fp)) {
		unsigned long long kb = 0;
		if (sscanf(line, "MemTotal: %llu kB", &kb) == 1) mi->mem_total = kb * 1024ULL;
		else if (sscanf(line, "MemAvailable: %llu kB", &kb) == 1) mi->mem_avail = kb * 1024ULL;
		else if (sscanf(line, "Slab: %llu kB", &kb) == 1) mi->slab = kb * 1024ULL;
		else if (sscanf(line, "SReclaimable: %llu kB", &kb) == 1) mi->slab_reclaim = kb * 1024ULL;
		else if (sscanf(line, "SUnreclaim: %llu kB", &kb) == 1) mi->slab_unreclaim = kb * 1024ULL;
		else if (sscanf(line, "Dirty: %llu kB", &kb) == 1) mi->dirty = kb * 1024ULL;
		else if (sscanf(line, "Writeback: %llu kB", &kb) == 1) mi->writeback = kb * 1024ULL;
		else if (sscanf(line, "SwapTotal: %llu kB", &kb) == 1) mi->swap_total = kb * 1024ULL;
		else if (sscanf(line, "SwapFree: %llu kB", &kb) == 1) mi->swap_free = kb * 1024ULL;
	}
	fclose(fp);
}

static void psitop_read_sys_psi(struct psi_pair *cpu, struct psi_pair *mem, struct psi_pair *io)
{
	psitop_read_psi_file(PSITOP_PROC_PRESSURE "/cpu", cpu);
	psitop_read_psi_file(PSITOP_PROC_PRESSURE "/memory", mem);
	psitop_read_psi_file(PSITOP_PROC_PRESSURE "/io", io);
}

static void psitop_calc_psi_delta(struct psi_metric *cur, const struct psi_metric *prev, double dt_us)
{
	if (dt_us > 0.0 && cur->total_us >= prev->total_us) {
		double pct = ((double)(cur->total_us - prev->total_us) / dt_us) * 100.0;
		if (pct > 100.0) pct = 100.0;
		cur->delta_pct = pct;
	} else {
		cur->delta_pct = cur->avg10;
	}
}

static void psitop_read_cg_limit(const char *path, unsigned long long *out)
{
	char buf[64];
	*out = 0;
	if (!psitop_read_file(path, buf, sizeof(buf))) return;
	if (strncmp(buf, "max", 3) == 0) return;
	*out = strtoull(buf, NULL, 10);
}

static int psitop_count_procs(const char *path)
{
	FILE *fp = fopen(path, "r");
	char line[64];
	int n = 0;
	if (!fp) return 0;
	while (fgets(line, sizeof(line), fp)) {
		if (isdigit((unsigned char)line[0])) n++;
	}
	fclose(fp);
	return n;
}

static void psitop_read_cgroup_dir(const char *dir, const char *root, struct cg_sample *cg)
{
	char fp[384], buf[4096];
	char *line, *save = NULL;
	size_t rlen = strlen(root);

	memset(cg, 0, sizeof(*cg));
	snprintf(cg->path, sizeof(cg->path), "%.*s", (int)(sizeof(cg->path) - 1), dir);
	if (strcmp(dir, root) == 0) {
		cg->display[0] = '/';
		cg->display[1] = '\0';
	} else if (strncmp(dir, root, rlen) == 0 && dir[rlen] == '/') {
		snprintf(cg->display, sizeof(cg->display), "%.*s", (int)(sizeof(cg->display) - 1), dir + rlen);
	} else {
		snprintf(cg->display, sizeof(cg->display), "%.*s", (int)(sizeof(cg->display) - 1), dir);
	}

	snprintf(fp, sizeof(fp), "%.*s/cpu.pressure", 340, dir);
	psitop_read_psi_file(fp, &cg->cpu_psi);
	cg->has_cpu_psi = cg->cpu_psi.present;

	snprintf(fp, sizeof(fp), "%.*s/memory.pressure", 340, dir);
	psitop_read_psi_file(fp, &cg->mem_psi);
	cg->has_mem_psi = cg->mem_psi.present;

	snprintf(fp, sizeof(fp), "%.*s/io.pressure", 340, dir);
	psitop_read_psi_file(fp, &cg->io_psi);
	cg->has_io_psi = cg->io_psi.present;

	snprintf(fp, sizeof(fp), "%.*s/cpu.stat", 340, dir);
	if (psitop_read_file(fp, buf, sizeof(buf))) {
		save = NULL;
		for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
			unsigned long long v = 0;
			if (sscanf(line, "usage_usec %llu", &v) == 1) cg->cpu_usage_us = v;
			else if (sscanf(line, "nr_periods %llu", &v) == 1) cg->nr_periods = v;
			else if (sscanf(line, "nr_throttled %llu", &v) == 1) cg->nr_throttled = v;
			else if (sscanf(line, "throttled_usec %llu", &v) == 1) cg->throttled_us = v;
		}
	}

	snprintf(fp, sizeof(fp), "%.*s/cpu.max", 340, dir);
	if (psitop_read_file(fp, buf, sizeof(buf)) && strncmp(buf, "max", 3) != 0) {
		unsigned long long quota = 0, period = 100000;
		if (sscanf(buf, "%llu %llu", &quota, &period) >= 1 && period > 0)
			cg->cpu_quota_cores = (double)quota / (double)period;
	}

	snprintf(fp, sizeof(fp), "%.*s/memory.current", 340, dir);
	psitop_read_cg_limit(fp, &cg->mem_current);
	snprintf(fp, sizeof(fp), "%.*s/memory.max", 340, dir);
	psitop_read_cg_limit(fp, &cg->mem_max);
	snprintf(fp, sizeof(fp), "%.*s/memory.high", 340, dir);
	psitop_read_cg_limit(fp, &cg->mem_high);

	snprintf(fp, sizeof(fp), "%.*s/memory.stat", 340, dir);
	if (psitop_read_file(fp, buf, sizeof(buf))) {
		save = NULL;
		for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
			unsigned long long v = 0;
			if (sscanf(line, "anon %llu", &v) == 1) cg->mem_anon = v;
			else if (sscanf(line, "file %llu", &v) == 1) cg->mem_file = v;
			else if (sscanf(line, "slab %llu", &v) == 1) cg->mem_slab = v;
			else if (sscanf(line, "pgscan %llu", &v) == 1) cg->pgscan = v;
			else if (sscanf(line, "workingset_refault_anon %llu", &v) == 1) cg->refault += v;
			else if (sscanf(line, "workingset_refault_file %llu", &v) == 1) cg->refault += v;
			else if (sscanf(line, "workingset_refault %llu", &v) == 1) cg->refault += v;
		}
	}

	snprintf(fp, sizeof(fp), "%.*s/memory.events", 340, dir);
	if (psitop_read_file(fp, buf, sizeof(buf))) {
		save = NULL;
		for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
			unsigned long long v = 0;
			if (sscanf(line, "low %llu", &v) == 1) cg->ev_low = v;
			else if (sscanf(line, "high %llu", &v) == 1) cg->ev_high = v;
			else if (sscanf(line, "max %llu", &v) == 1) cg->ev_max = v;
			else if (sscanf(line, "oom_kill %llu", &v) == 1) cg->ev_oom_kill = v;
			else if (sscanf(line, "oom %llu", &v) == 1) cg->ev_oom = v;
		}
	}

	snprintf(fp, sizeof(fp), "%.*s/io.stat", 340, dir);
	if (psitop_read_file(fp, buf, sizeof(buf))) {
		save = NULL;
		for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
			char *rb = strstr(line, "rbytes=");
			char *wb = strstr(line, "wbytes=");
			if (rb) cg->io_rbytes += strtoull(rb + 7, NULL, 10);
			if (wb) cg->io_wbytes += strtoull(wb + 7, NULL, 10);
		}
	}

	snprintf(fp, sizeof(fp), "%.*s/cgroup.procs", 340, dir);
	cg->nprocs = psitop_count_procs(fp);
}

static void psitop_walk_cgroups(const char *dir, const char *root, int depth,
				struct cg_sample *arr, size_t *count, size_t max_count,
				const char *filter)
{
	DIR *d;
	struct dirent *de;
	struct cg_sample tmp;

	if (depth > PSITOP_MAX_DEPTH || *count >= max_count)
		return;

	psitop_read_cgroup_dir(dir, root, &tmp);
	if (!filter || strstr(tmp.display, filter) != NULL) {
		if (tmp.has_cpu_psi || tmp.has_mem_psi || tmp.has_io_psi ||
		    tmp.mem_current > 0 || tmp.cpu_usage_us > 0 || tmp.nprocs > 0) {
			arr[(*count)++] = tmp;
		}
	}

	d = opendir(dir);
	if (!d) return;
	while ((de = readdir(d)) != NULL && *count < max_count) {
		char child[PSITOP_PATH_MAX];
		struct stat st;
		if (de->d_name[0] == '.') continue;
		if (snprintf(child, sizeof(child), "%s/%s", dir, de->d_name) >= (int)sizeof(child))
			continue;
		if (lstat(child, &st) != 0 || !S_ISDIR(st.st_mode))
			continue;
		psitop_walk_cgroups(child, root, depth + 1, arr, count, max_count, filter);
	}
	closedir(d);
}

static void psitop_append_why(char *buf, size_t bufsz, const char *tag)
{
	size_t len = strlen(buf);
	size_t tlen = strlen(tag);
	if (len > 0 && len + 1 < bufsz) {
		buf[len++] = ',';
		buf[len] = '\0';
	}
	if (len + tlen + 1 <= bufsz)
		memcpy(buf + len, tag, tlen + 1);
}

static const struct cg_sample *psitop_find_prev(const struct cg_sample *prev, size_t nprev,
						const char *path)
{
	size_t i;
	for (i = 0; i < nprev; i++) {
		if (strcmp(prev[i].path, path) == 0)
			return &prev[i];
	}
	return NULL;
}

static void psitop_compute_deltas_and_rank(struct cg_sample *cur, size_t ncur,
					   const struct cg_sample *prev, size_t nprev,
					   double dt_us, bool have_prev)
{
	size_t i;
	for (i = 0; i < ncur; i++) {
		struct cg_sample *c = &cur[i];
		const struct cg_sample *p = have_prev ? psitop_find_prev(prev, nprev, c->path) : NULL;
		double cpu_s, mem_s, mem_f, io_s, io_f;

		if (p && dt_us > 0.0) {
			psitop_calc_psi_delta(&c->cpu_psi.some, &p->cpu_psi.some, dt_us);
			psitop_calc_psi_delta(&c->cpu_psi.full, &p->cpu_psi.full, dt_us);
			psitop_calc_psi_delta(&c->mem_psi.some, &p->mem_psi.some, dt_us);
			psitop_calc_psi_delta(&c->mem_psi.full, &p->mem_psi.full, dt_us);
			psitop_calc_psi_delta(&c->io_psi.some,  &p->io_psi.some,  dt_us);
			psitop_calc_psi_delta(&c->io_psi.full,  &p->io_psi.full,  dt_us);
			if (c->cpu_usage_us >= p->cpu_usage_us)
				c->cpu_pct = ((double)(c->cpu_usage_us - p->cpu_usage_us) / dt_us) * 100.0;
			if (c->throttled_us >= p->throttled_us)
				c->thr_pct = ((double)(c->throttled_us - p->throttled_us) / dt_us) * 100.0;
			c->d_nr_throttled = (c->nr_throttled >= p->nr_throttled) ? (c->nr_throttled - p->nr_throttled) : 0;
			c->d_ev_high      = (c->ev_high >= p->ev_high) ? (c->ev_high - p->ev_high) : 0;
			c->d_ev_max       = (c->ev_max >= p->ev_max) ? (c->ev_max - p->ev_max) : 0;
			c->d_ev_oom       = (c->ev_oom >= p->ev_oom) ? (c->ev_oom - p->ev_oom) : 0;
			c->d_ev_oom_kill  = (c->ev_oom_kill >= p->ev_oom_kill) ? (c->ev_oom_kill - p->ev_oom_kill) : 0;
			c->d_pgscan       = (c->pgscan >= p->pgscan) ? (c->pgscan - p->pgscan) : 0;
			c->d_refault      = (c->refault >= p->refault) ? (c->refault - p->refault) : 0;
			c->d_io_rbytes    = (c->io_rbytes >= p->io_rbytes) ? (c->io_rbytes - p->io_rbytes) : 0;
			c->d_io_wbytes    = (c->io_wbytes >= p->io_wbytes) ? (c->io_wbytes - p->io_wbytes) : 0;
		} else {
			c->cpu_psi.some.delta_pct = c->cpu_psi.some.avg10;
			c->cpu_psi.full.delta_pct = c->cpu_psi.full.avg10;
			c->mem_psi.some.delta_pct = c->mem_psi.some.avg10;
			c->mem_psi.full.delta_pct = c->mem_psi.full.avg10;
			c->io_psi.some.delta_pct  = c->io_psi.some.avg10;
			c->io_psi.full.delta_pct  = c->io_psi.full.avg10;
		}

		cpu_s = c->cpu_psi.some.delta_pct;
		mem_s = c->mem_psi.some.delta_pct;
		mem_f = c->mem_psi.full.delta_pct;
		io_s  = c->io_psi.some.delta_pct;
		io_f  = c->io_psi.full.delta_pct;

		c->peak_stall_pct = cpu_s;
		if (mem_s > c->peak_stall_pct) c->peak_stall_pct = mem_s;
		if (mem_f > c->peak_stall_pct) c->peak_stall_pct = mem_f;
		if (io_s  > c->peak_stall_pct) c->peak_stall_pct = io_s;
		if (io_f  > c->peak_stall_pct) c->peak_stall_pct = io_f;
		if (c->thr_pct > c->peak_stall_pct) c->peak_stall_pct = c->thr_pct;

		/* Weighted tail-latency stall score: full stalls & OOMs hurt most. */
		c->stall_score = cpu_s * 1.0 + c->thr_pct * 1.5 +
				 mem_s * 1.5 + mem_f * 3.0 +
				 io_s * 1.2 + io_f * 2.5 +
				 (double)(c->d_ev_high > 0 ? 5 : 0) +
				 (double)(c->d_ev_max > 0 ? 15 : 0) +
				 (double)(c->d_ev_oom > 0 || c->d_ev_oom_kill > 0 ? 50 : 0) +
				 (double)(c->d_refault > 0 ? 8 : 0);

		/* Diagnose WHY this cgroup is stalling. */
		c->why[0] = '\0';
		if (c->d_ev_oom_kill > 0 || c->d_ev_oom > 0 ||
		    (!have_prev && (c->ev_oom_kill > 0 || c->ev_oom > 0)))
			psitop_append_why(c->why, sizeof(c->why), "OOM");
		if (c->thr_pct >= 1.0 || c->d_nr_throttled > 0 || (!have_prev && c->nr_throttled > 0 && c->cpu_quota_cores > 0))
			psitop_append_why(c->why, sizeof(c->why), "THROTTLED");
		if (c->d_refault > 0)
			psitop_append_why(c->why, sizeof(c->why), "THRASH");
		if (c->d_ev_high > 0 || c->d_ev_max > 0 || c->d_pgscan > 0 || mem_f >= 1.0 || mem_s >= 2.0)
			psitop_append_why(c->why, sizeof(c->why), "RECLAIM");
		if (c->mem_current > 0 && c->mem_slab * 100ULL >= c->mem_current * 35ULL &&
		    (mem_s >= 0.5 || mem_f >= 0.2 || c->d_ev_high > 0))
			psitop_append_why(c->why, sizeof(c->why), "SLAB");
		if (io_f >= 1.0 || io_s >= 2.0)
			psitop_append_why(c->why, sizeof(c->why), "IO-WAIT");
		if (cpu_s >= 2.0 && c->thr_pct < 1.0 && c->d_nr_throttled == 0)
			psitop_append_why(c->why, sizeof(c->why), "CPU-QUEUE");
		if (c->why[0] == '\0') {
			c->why[0] = 'O';
			c->why[1] = 'K';
			c->why[2] = '\0';
		}
	}
}

static int g_sort_mode = SORT_SCORE;

static int psitop_cmp_cg(const void *a, const void *b)
{
	const struct cg_sample *x = (const struct cg_sample *)a;
	const struct cg_sample *y = (const struct cg_sample *)b;
	double vx = 0.0, vy = 0.0;
	switch (g_sort_mode) {
	case SORT_CPU:      vx = x->cpu_psi.some.delta_pct; vy = y->cpu_psi.some.delta_pct; break;
	case SORT_MEM:      vx = x->mem_psi.full.delta_pct + x->mem_psi.some.delta_pct;
			    vy = y->mem_psi.full.delta_pct + y->mem_psi.some.delta_pct; break;
	case SORT_IO:       vx = x->io_psi.full.delta_pct + x->io_psi.some.delta_pct;
			    vy = y->io_psi.full.delta_pct + y->io_psi.some.delta_pct; break;
	case SORT_THROTTLE: vx = x->thr_pct + (double)x->d_nr_throttled * 0.01;
			    vy = y->thr_pct + (double)y->d_nr_throttled * 0.01; break;
	case SORT_OOM:      vx = (double)(x->ev_oom_kill * 1000 + x->ev_oom * 10 + x->ev_max + x->ev_high);
			    vy = (double)(y->ev_oom_kill * 1000 + y->ev_oom * 10 + y->ev_max + y->ev_high); break;
	case SORT_RAM:      vx = (double)x->mem_current; vy = (double)y->mem_current; break;
	default:            vx = x->stall_score; vy = y->stall_score; break;
	}
	if (vy > vx) return 1;
	if (vy < vx) return -1;
	return strcmp(x->display, y->display);
}

static const char *psitop_sev_color(double pct, bool use_color)
{
	if (!use_color) return "";
	if (pct >= 10.0) return "\033[1;31m";
	if (pct >= 2.0)  return "\033[1;33m";
	return "\033[32m";
}

static void psitop_render_json(const struct psi_pair *sys_cpu, const struct psi_pair *sys_mem,
			       const struct psi_pair *sys_io, const struct host_meminfo *mi,
			       const struct cg_sample *cgs, size_t ncg,
			       const struct psitop_opts *o)
{
	size_t i, shown = 0;
	fputs("{\n  \"system_psi\": {", stdout);
	printf("\"cpu\":{\"some\":{\"avg10\":%.2f,\"avg60\":%.2f,\"avg300\":%.2f,\"delta_pct\":%.2f,\"total_us\":%llu}}",
	       sys_cpu->some.avg10, sys_cpu->some.avg60, sys_cpu->some.avg300,
	       sys_cpu->some.delta_pct, sys_cpu->some.total_us);
	printf(",\"memory\":{\"some\":{\"avg10\":%.2f,\"avg60\":%.2f,\"avg300\":%.2f,\"delta_pct\":%.2f,\"total_us\":%llu},\"full\":{\"avg10\":%.2f,\"avg60\":%.2f,\"avg300\":%.2f,\"delta_pct\":%.2f,\"total_us\":%llu}}",
	       sys_mem->some.avg10, sys_mem->some.avg60, sys_mem->some.avg300,
	       sys_mem->some.delta_pct, sys_mem->some.total_us,
	       sys_mem->full.avg10, sys_mem->full.avg60, sys_mem->full.avg300,
	       sys_mem->full.delta_pct, sys_mem->full.total_us);
	printf(",\"io\":{\"some\":{\"avg10\":%.2f,\"avg60\":%.2f,\"avg300\":%.2f,\"delta_pct\":%.2f,\"total_us\":%llu},\"full\":{\"avg10\":%.2f,\"avg60\":%.2f,\"avg300\":%.2f,\"delta_pct\":%.2f,\"total_us\":%llu}}},\n",
	       sys_io->some.avg10, sys_io->some.avg60, sys_io->some.avg300,
	       sys_io->some.delta_pct, sys_io->some.total_us,
	       sys_io->full.avg10, sys_io->full.avg60, sys_io->full.avg300,
	       sys_io->full.delta_pct, sys_io->full.total_us);
	printf("  \"host_memory\": {\"mem_total\":%llu,\"mem_available\":%llu,\"slab\":%llu,\"slab_reclaimable\":%llu,\"slab_unreclaimable\":%llu,\"dirty\":%llu,\"writeback\":%llu,\"swap_total\":%llu,\"swap_free\":%llu},\n",
	       mi->mem_total, mi->mem_avail, mi->slab, mi->slab_reclaim,
	       mi->slab_unreclaim, mi->dirty, mi->writeback, mi->swap_total, mi->swap_free);
	fputs("  \"cgroups\": [\n", stdout);
	for (i = 0; i < ncg && (o->limit <= 0 || (int)shown < o->limit); i++) {
		const struct cg_sample *c = &cgs[i];
		if (o->nonzero && c->stall_score <= 0.0 && c->d_ev_high == 0 &&
		    c->d_ev_oom_kill == 0 && c->d_nr_throttled == 0)
			continue;
		if (shown > 0) fputs(",\n", stdout);
		shown++;
		fputs("    {\"path\":", stdout);
		psitop_json_str(c->display);
		printf(",\"score\":%.2f,\"why\":", c->stall_score);
		psitop_json_str(c->why);
		printf(",\"procs\":%d,\"cpu_pct\":%.2f,\"throttle_pct\":%.2f,\"nr_throttled\":%llu,\"d_nr_throttled\":%llu",
		       c->nprocs, c->cpu_pct, c->thr_pct, c->nr_throttled, c->d_nr_throttled);
		printf(",\"cpu_some\":%.2f,\"mem_some\":%.2f,\"mem_full\":%.2f,\"io_some\":%.2f,\"io_full\":%.2f",
		       c->cpu_psi.some.delta_pct, c->mem_psi.some.delta_pct, c->mem_psi.full.delta_pct,
		       c->io_psi.some.delta_pct, c->io_psi.full.delta_pct);
		printf(",\"mem_current\":%llu,\"mem_max\":%llu,\"mem_slab\":%llu,\"d_pgscan\":%llu,\"d_refault\":%llu",
		       c->mem_current, c->mem_max, c->mem_slab, c->d_pgscan, c->d_refault);
		printf(",\"events\":{\"high\":%llu,\"max\":%llu,\"oom\":%llu,\"oom_kill\":%llu,\"d_high\":%llu,\"d_max\":%llu,\"d_oom_kill\":%llu}",
		       c->ev_high, c->ev_max, c->ev_oom, c->ev_oom_kill,
		       c->d_ev_high, c->d_ev_max, c->d_ev_oom_kill);
		printf(",\"io_d_read\":%llu,\"io_d_write\":%llu}",
		       c->d_io_rbytes, c->d_io_wbytes);
	}
	fputs("\n  ]\n}\n", stdout);
	fflush(stdout);
}

static void psitop_render_table(const struct psi_pair *sys_cpu, const struct psi_pair *sys_mem,
				const struct psi_pair *sys_io, const struct host_meminfo *mi,
				const struct cg_sample *cgs, size_t ncg,
				const struct psitop_opts *o, bool have_prev)
{
	char b_avail[24], b_tot[24], b_slab[24], b_unrec[24], b_dirty[24], b_wb[24];
	const char *rst = o->use_color ? "\033[0m" : "";
	const char *bold = o->use_color ? "\033[1m" : "";
	size_t i, shown = 0;

	if (o->use_color && !o->once)
		fputs("\033[H\033[2J", stdout);

	psitop_fmt_size(b_avail, sizeof(b_avail), mi->mem_avail, o->in_bytes);
	psitop_fmt_size(b_tot,   sizeof(b_tot),   mi->mem_total, o->in_bytes);
	psitop_fmt_size(b_slab,  sizeof(b_slab),  mi->slab, o->in_bytes);
	psitop_fmt_size(b_unrec, sizeof(b_unrec), mi->slab_unreclaim, o->in_bytes);
	psitop_fmt_size(b_dirty, sizeof(b_dirty), mi->dirty, o->in_bytes);
	psitop_fmt_size(b_wb,    sizeof(b_wb),    mi->writeback, o->in_bytes);

	printf("%spsitop%s (%s) | host RAM avail %s/%s | slab %s (unrec %s) | dirty %s wb %s\n",
	       bold, rst, have_prev ? "live delta" : "avg10 snapshot",
	       b_avail, b_tot, b_slab, b_unrec, b_dirty, b_wb);
	printf("  SYS PSI  cpu some=%s%5.1f%%%s (avg10=%.2f) | mem some=%s%5.1f%%%s full=%s%5.1f%%%s | io some=%s%5.1f%%%s full=%s%5.1f%%%s\n",
	       psitop_sev_color(sys_cpu->some.delta_pct, o->use_color), sys_cpu->some.delta_pct, rst, sys_cpu->some.avg10,
	       psitop_sev_color(sys_mem->some.delta_pct, o->use_color), sys_mem->some.delta_pct, rst,
	       psitop_sev_color(sys_mem->full.delta_pct, o->use_color), sys_mem->full.delta_pct, rst,
	       psitop_sev_color(sys_io->some.delta_pct, o->use_color),  sys_io->some.delta_pct, rst,
	       psitop_sev_color(sys_io->full.delta_pct, o->use_color),  sys_io->full.delta_pct, rst);

	printf("\n%-28s %6s %6s %6s %6s %6s %6s %7s %7s  %s\n",
	       "CGROUP", "CPU-S%", "THR%", "MEM-S%", "MEM-F%", "IO-S%", "IO-F%", "RAM", "OOM/HI", "WHY");
	for (i = 0; i < ncg && (o->limit <= 0 || (int)shown < o->limit); i++) {
		const struct cg_sample *c = &cgs[i];
		char b_ram[20], b_ev[20], shortname[29];
		size_t dl;
		if (o->nonzero && c->stall_score <= 0.0 && c->d_ev_high == 0 &&
		    c->d_ev_oom_kill == 0 && c->d_nr_throttled == 0)
			continue;
		shown++;
		dl = strlen(c->display);
		if (dl > 28) snprintf(shortname, sizeof(shortname), "...%s", c->display + dl - 25);
		else snprintf(shortname, sizeof(shortname), "%s", c->display);

		psitop_fmt_size(b_ram, sizeof(b_ram), c->mem_current, o->in_bytes);
		snprintf(b_ev, sizeof(b_ev), "%llu/%llu",
			 have_prev ? c->d_ev_oom_kill : c->ev_oom_kill,
			 have_prev ? c->d_ev_high : c->ev_high);

		printf("%-28s %s%5.1f%%%s %s%5.1f%%%s %s%5.1f%%%s %s%5.1f%%%s %s%5.1f%%%s %s%5.1f%%%s %7s %7s  %s%s%s\n",
		       shortname,
		       psitop_sev_color(c->cpu_psi.some.delta_pct, o->use_color), c->cpu_psi.some.delta_pct, rst,
		       psitop_sev_color(c->thr_pct, o->use_color), c->thr_pct, rst,
		       psitop_sev_color(c->mem_psi.some.delta_pct, o->use_color), c->mem_psi.some.delta_pct, rst,
		       psitop_sev_color(c->mem_psi.full.delta_pct, o->use_color), c->mem_psi.full.delta_pct, rst,
		       psitop_sev_color(c->io_psi.some.delta_pct, o->use_color),  c->io_psi.some.delta_pct, rst,
		       psitop_sev_color(c->io_psi.full.delta_pct, o->use_color),  c->io_psi.full.delta_pct, rst,
		       b_ram, b_ev,
		       psitop_sev_color(c->peak_stall_pct, o->use_color), c->why, rst);
	}
	if (shown == 0)
		printf("  (no matching active cgroups under %s)\n", o->cg_root);
	fflush(stdout);
}

int psitop_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int psitop_main(int argc, char **argv)
{
	enum {
		OPT_SORT = 256,
		OPT_ROOT,
		OPT_THRESHOLD,
		OPT_NO_COLOR,
	};
	static const struct option longopts[] = {
		{ "once",      no_argument,       NULL, '1' },
		{ "interval",  required_argument, NULL, 'd' },
		{ "sample",    required_argument, NULL, 's' },
		{ "count",     required_argument, NULL, 'n' },
		{ "limit",     required_argument, NULL, 'k' },
		{ "sort",      required_argument, NULL, OPT_SORT },
		{ "filter",    required_argument, NULL, 'f' },
		{ "nonzero",   no_argument,       NULL, 'z' },
		{ "root",      required_argument, NULL, OPT_ROOT },
		{ "alert",     no_argument,       NULL, 'a' },
		{ "threshold", required_argument, NULL, OPT_THRESHOLD },
		{ "json",      no_argument,       NULL, 'j' },
		{ "bytes",     no_argument,       NULL, 'b' },
		{ "no-color",  no_argument,       NULL, OPT_NO_COLOR },
		{ "help",      no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct psitop_opts o;
	struct cg_sample *cur = NULL, *prev = NULL;
	size_t ncur = 0, nprev = 0;
	struct psi_pair sys_cpu, sys_mem, sys_io;
	struct psi_pair prev_cpu, prev_mem, prev_io;
	unsigned long long prev_ts = 0;
	bool have_prev = false;
	int opt, iter = 0, ret = 0;

	memset(&o, 0, sizeof(o));
	memset(&prev_cpu, 0, sizeof(prev_cpu));
	memset(&prev_mem, 0, sizeof(prev_mem));
	memset(&prev_io, 0, sizeof(prev_io));
	o.interval = 1.0;
	o.limit = 20;
	o.threshold = 5.0;
	o.cg_root = PSITOP_DEFAULT_CGROUP;
	o.once = !isatty(STDOUT_FILENO);

	optind = 1;
	while ((opt = getopt_long(argc, argv, "1d:s:n:k:f:zajbh", longopts, NULL)) != -1) {
		switch (opt) {
		case '1': o.once = true; break;
		case 'd':
			o.interval = strtod(optarg, NULL);
			if (o.interval < 0.1) o.interval = 0.1;
			o.once = false;
			break;
		case 's':
			o.sample_sec = strtod(optarg, NULL);
			if (o.sample_sec < 0.0) o.sample_sec = 0.0;
			break;
		case 'n':
			o.count = atoi(optarg);
			if (o.count < 1) o.count = 1;
			o.once = false;
			break;
		case 'k':
			o.limit = atoi(optarg);
			break;
		case OPT_SORT:
			if (strcmp(optarg, "score") == 0) o.sort_by = SORT_SCORE;
			else if (strcmp(optarg, "cpu") == 0) o.sort_by = SORT_CPU;
			else if (strcmp(optarg, "mem") == 0) o.sort_by = SORT_MEM;
			else if (strcmp(optarg, "io") == 0) o.sort_by = SORT_IO;
			else if (strcmp(optarg, "throttle") == 0) o.sort_by = SORT_THROTTLE;
			else if (strcmp(optarg, "oom") == 0) o.sort_by = SORT_OOM;
			else if (strcmp(optarg, "ram") == 0) o.sort_by = SORT_RAM;
			else { fprintf(stderr, "psitop: invalid --sort: %s\n", optarg); return 1; }
			break;
		case 'f': o.filter = optarg; break;
		case 'z': o.nonzero = true; break;
		case OPT_ROOT: o.cg_root = optarg; break;
		case 'a': o.alert = true; break;
		case OPT_THRESHOLD: o.threshold = strtod(optarg, NULL); break;
		case 'j': o.json = true; break;
		case 'b': o.in_bytes = true; break;
		case OPT_NO_COLOR: o.no_color = true; break;
		case 'h':
		default:
			bb_show_usage();
		}
	}

	o.use_color = (!o.no_color && !o.json && isatty(STDOUT_FILENO));
	g_sort_mode = o.sort_by;
	signal(SIGINT, psitop_sig_handler);
	signal(SIGTERM, psitop_sig_handler);

	cur = (struct cg_sample *)xmalloc(PSITOP_MAX_CGROUPS * sizeof(*cur));
	prev = (struct cg_sample *)xmalloc(PSITOP_MAX_CGROUPS * sizeof(*prev));

	/* If --once with --sample SEC, capture baseline first to report real deltas. */
	if (o.once && o.sample_sec > 0.0) {
		psitop_read_sys_psi(&prev_cpu, &prev_mem, &prev_io);
		nprev = 0;
		psitop_walk_cgroups(o.cg_root, o.cg_root, 0, prev, &nprev, PSITOP_MAX_CGROUPS, o.filter);
		prev_ts = psitop_now_us();
		have_prev = true;
		psitop_sleep_sec(o.sample_sec);
	}

	while (!g_psitop_stop) {
		struct host_meminfo mi;
		unsigned long long now_ts = psitop_now_us();
		double dt_us = (have_prev && now_ts > prev_ts) ? (double)(now_ts - prev_ts) : 0.0;
		struct cg_sample *swap_tmp;

		psitop_read_sys_psi(&sys_cpu, &sys_mem, &sys_io);
		psitop_read_meminfo(&mi);
		ncur = 0;
		psitop_walk_cgroups(o.cg_root, o.cg_root, 0, cur, &ncur, PSITOP_MAX_CGROUPS, o.filter);

		if (have_prev && dt_us > 0.0) {
			psitop_calc_psi_delta(&sys_cpu.some, &prev_cpu.some, dt_us);
			psitop_calc_psi_delta(&sys_cpu.full, &prev_cpu.full, dt_us);
			psitop_calc_psi_delta(&sys_mem.some, &prev_mem.some, dt_us);
			psitop_calc_psi_delta(&sys_mem.full, &prev_mem.full, dt_us);
			psitop_calc_psi_delta(&sys_io.some,  &prev_io.some,  dt_us);
			psitop_calc_psi_delta(&sys_io.full,  &prev_io.full,  dt_us);
		} else {
			sys_cpu.some.delta_pct = sys_cpu.some.avg10;
			sys_cpu.full.delta_pct = sys_cpu.full.avg10;
			sys_mem.some.delta_pct = sys_mem.some.avg10;
			sys_mem.full.delta_pct = sys_mem.full.avg10;
			sys_io.some.delta_pct  = sys_io.some.avg10;
			sys_io.full.delta_pct  = sys_io.full.avg10;
		}

		psitop_compute_deltas_and_rank(cur, ncur, prev, nprev, dt_us, have_prev);
		if (ncur > 1)
			qsort(cur, ncur, sizeof(*cur), psitop_cmp_cg);

		if (o.json)
			psitop_render_json(&sys_cpu, &sys_mem, &sys_io, &mi, cur, ncur, &o);
		else
			psitop_render_table(&sys_cpu, &sys_mem, &sys_io, &mi, cur, ncur, &o, have_prev);

		if (o.alert) {
			size_t i;
			if (sys_cpu.some.delta_pct >= o.threshold ||
			    sys_mem.some.delta_pct >= o.threshold ||
			    sys_mem.full.delta_pct >= o.threshold ||
			    sys_io.some.delta_pct  >= o.threshold ||
			    sys_io.full.delta_pct  >= o.threshold) {
				ret = 2;
			}
			for (i = 0; i < ncur; i++) {
				if (cur[i].peak_stall_pct >= o.threshold || cur[i].d_ev_oom_kill > 0)
					ret = 2;
			}
		}

		iter++;
		if (o.once || (o.count > 0 && iter >= o.count))
			break;

		/* Swap current snapshot into previous buffer for next delta. */
		swap_tmp = prev; prev = cur; cur = swap_tmp;
		nprev = ncur;
		prev_cpu = sys_cpu; prev_mem = sys_mem; prev_io = sys_io;
		prev_ts = now_ts;
		have_prev = true;

		psitop_sleep_sec(o.interval);
	}

	free(cur);
	free(prev);
	return ret;
}
