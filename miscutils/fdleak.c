/* vi: set sw=4 ts=4: */
/*
 * fdleak - hunt invisible storage exhaustion (deleted open FDs, OverlayFS, inodes)
 *
 * Single-file native BusyBox applet with zero external dependencies.
 * Answers "why does df say 100% full when du looks empty?" by:
 *   1. Scanning /proc/<pid>/fd for deleted-but-still-open files (plus optional
 *      --all-fds), reading real allocated blocks (st_blocks * 512) and logical
 *      st_size, deduplicating (st_dev, st_ino) for true reclaimable bytes,
 *      summing per PID, and printing safe : > /proc/PID/fd/FD reclaim hints.
 *   2. Parsing /proc/mounts for OverlayFS upperdir paths and ranking writable
 *      container layer usage and largest file per layer.
 *   3. Scanning directory inode counts (--inodes) to catch ENOSPC caused by
 *      millions of tiny files or stuck temp/session directories.
 *   4. Comparing statvfs() used bytes vs unique deleted-open bytes (--mount/--path).
 *
 * Licensed under GPLv2+ (matching BusyBox).
 */

//config:config FDLEAK
//config:	bool "fdleak (deleted open FDs, OverlayFS upperdir & inode hog hunter)"
//config:	default y
//config:	help
//config:	Find invisible disk exhaustion where df and du disagree: deleted-but-
//config:	still-open file descriptors summed per PID (deduplicated by dev+ino),
//config:	OverlayFS upperdir layer usage from /proc/mounts, and directory inode
//config:	hogs. Supports JSON output, mount/PID filtering, and alert thresholds.

//applet:IF_FDLEAK(APPLET(fdleak, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_FDLEAK) += fdleak.o

//usage:#define fdleak_trivial_usage
//usage:       "[OPTIONS]"
//usage:#define fdleak_full_usage "\n\n"
//usage:       "Find deleted open FDs, OverlayFS upperdir bloat, and inode hogs\n"
//usage:     "\n	-m, --min-size SIZE	Ignore entries smaller than SIZE (e.g. 10M)"
//usage:     "\n	-k, --limit N		Show top N results per section (default: 20)"
//usage:     "\n	-p, --pid PID		Inspect only a single PID"
//usage:     "\n	    --mount PATH	Only count deleted FDs on PATH's filesystem"
//usage:     "\n	    --proc PATH		Override /proc path (default: /proc)"
//usage:     "\n	    --mounts FILE	Override mounts file (default: /proc/mounts)"
//usage:     "\n	-a, --all-fds		Include largest non-deleted open files"
//usage:     "\n	    --overlay		Include OverlayFS upperdir scan (default: on)"
//usage:     "\n	    --overlay-only	Only scan OverlayFS upperdirs"
//usage:     "\n	    --no-overlay	Skip OverlayFS upperdir scan"
//usage:     "\n	    --inodes [DIR]	Find top inode-consuming directories (default: /)"
//usage:     "\n	    --no-hints		Do not print reclaim command hints"
//usage:     "\n	    --alert		Exit 2 if unique deleted-open bytes >= --threshold"
//usage:     "\n	    --threshold SIZE	Alert threshold (default: 100M)"
//usage:     "\n	-b, --bytes		Show sizes in raw bytes"
//usage:     "\n	-j, --json		Machine-readable JSON output"

#include "libbb.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>

#define FDLEAK_MAX_FILES     4096
#define FDLEAK_MAX_PIDS      2048
#define FDLEAK_MAX_OVERLAYS  256
#define FDLEAK_MAX_INODEDIRS 4096
#define FDLEAK_MAX_DEPTH     12
#define FDLEAK_MAX_WALK      150000
#define FDLEAK_PATH_MAX      320

struct fd_entry {
	pid_t pid;
	int fd;
	dev_t dev;
	ino_t ino;
	unsigned long long alloc_bytes;
	unsigned long long size_bytes;
	bool deleted;
	bool unique_counted;
	char comm[32];
	char path[FDLEAK_PATH_MAX];
};

struct pid_summary {
	pid_t pid;
	char comm[32];
	int fd_count;
	int best_fd;
	unsigned long long total_alloc;
	unsigned long long best_alloc;
	unsigned long long total_size;
	char best_path[FDLEAK_PATH_MAX];
};

struct overlay_entry {
	char upperdir[FDLEAK_PATH_MAX];
	char mountpoint[FDLEAK_PATH_MAX];
	unsigned long long alloc_bytes;
	unsigned long long inodes;
	unsigned long long largest_bytes;
	char largest_file[FDLEAK_PATH_MAX];
	bool accessible;
};

struct inode_dir {
	char path[FDLEAK_PATH_MAX];
	unsigned long long direct_entries;
	unsigned long long total_inodes;
	unsigned long long alloc_bytes;
};

struct fdleak_opts {
	unsigned long long min_size;
	unsigned long long threshold;
	int limit;
	pid_t filter_pid;
	const char *mount_filter;
	const char *proc_root;
	const char *mounts_file;
	const char *inodes_dir;
	bool all_fds;
	bool do_overlay;
	bool overlay_only;
	bool do_inodes;
	bool no_hints;
	bool alert;
	bool in_bytes;
	bool json;
	bool has_dev_filter;
	dev_t filter_dev;
};

static void fdleak_json_str(const char *s)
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

static void fdleak_fmt_size(char *out, size_t outsz, unsigned long long bytes, bool raw)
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

static bool fdleak_parse_size(const char *s, unsigned long long *out)
{
	char *end = NULL;
	double v;
	unsigned long long mult = 1ULL;
	if (!s || !*s) return false;
	v = strtod(s, &end);
	if (end == s || v < 0.0) return false;
	while (end && isspace((unsigned char)*end)) end++;
	if (end && *end) {
		char c = (char)toupper((unsigned char)*end);
		if (c == 'K') mult = 1024ULL;
		else if (c == 'M') mult = 1024ULL * 1024ULL;
		else if (c == 'G') mult = 1024ULL * 1024ULL * 1024ULL;
		else if (c == 'T') mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
		else if (c != 'B') return false;
	}
	*out = (unsigned long long)(v * (double)mult);
	return true;
}

static void fdleak_read_comm(const char *proc_root, pid_t pid, char *out, size_t outsz)
{
	char path[320];
	int fd;
	ssize_t n;
	out[0] = '\0';
	snprintf(path, sizeof(path), "%.*s/%d/comm", 160, proc_root, (int)pid);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		snprintf(out, outsz, "?");
		return;
	}
	n = read(fd, out, outsz - 1);
	close(fd);
	if (n <= 0) {
		snprintf(out, outsz, "?");
		return;
	}
	out[n] = '\0';
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'))
		out[--n] = '\0';
}

static bool fdleak_is_deleted_link(const char *target)
{
	static const char suffix[] = " (deleted)";
	size_t tl = strlen(target);
	size_t sl = sizeof(suffix) - 1;
	if (tl >= sl && strcmp(target + tl - sl, suffix) == 0)
		return true;
	return (strstr(target, " (deleted)") != NULL);
}

static bool fdleak_is_pseudo_target(const char *target)
{
	return (strncmp(target, "pipe:", 5) == 0 ||
		strncmp(target, "socket:", 7) == 0 ||
		strncmp(target, "anon_inode:", 11) == 0 ||
		strncmp(target, "/memfd:", 7) == 0);
}

static bool fdleak_seen_dev_ino(const struct fd_entry *entries, size_t n, dev_t dev, ino_t ino)
{
	size_t i;
	if (ino == 0) return false;
	for (i = 0; i < n; i++) {
		if (entries[i].unique_counted && entries[i].dev == dev && entries[i].ino == ino)
			return true;
	}
	return false;
}

static size_t fdleak_scan_proc(const struct fdleak_opts *o, struct fd_entry *entries, size_t max_entries,
			       struct pid_summary *pids, size_t *npids, size_t max_pids,
			       unsigned long long *unique_deleted_alloc,
			       unsigned long long *unique_deleted_size,
			       int *unique_deleted_count)
{
	DIR *pdir;
	struct dirent *pde;
	size_t nent = 0;

	*npids = 0;
	*unique_deleted_alloc = 0;
	*unique_deleted_size = 0;
	*unique_deleted_count = 0;

	pdir = opendir(o->proc_root);
	if (!pdir)
		return 0;

	while ((pde = readdir(pdir)) != NULL && nent < max_entries) {
		pid_t pid;
		char fddir_path[320], comm[32];
		DIR *fdir;
		struct dirent *fde;
		struct pid_summary ps;
		bool pid_has_match = false;

		if (!isdigit((unsigned char)pde->d_name[0]))
			continue;
		pid = (pid_t)atoi(pde->d_name);
		if (pid <= 0) continue;
		if (o->filter_pid > 0 && pid != o->filter_pid) continue;

		snprintf(fddir_path, sizeof(fddir_path), "%.*s/%d/fd", 160, o->proc_root, (int)pid);
		fdir = opendir(fddir_path);
		if (!fdir) continue;

		fdleak_read_comm(o->proc_root, pid, comm, sizeof(comm));
		memset(&ps, 0, sizeof(ps));
		ps.pid = pid;
		snprintf(ps.comm, sizeof(ps.comm), "%.*s", (int)(sizeof(ps.comm) - 1), comm);

		while ((fde = readdir(fdir)) != NULL && nent < max_entries) {
			char fdpath[384], target[FDLEAK_PATH_MAX];
			struct stat st;
			ssize_t rl;
			bool deleted;
			unsigned long long alloc, sz;
			struct fd_entry *e;

			if (!isdigit((unsigned char)fde->d_name[0]))
				continue;
			snprintf(fdpath, sizeof(fdpath), "%.*s/%.*s", 220, fddir_path, 64, fde->d_name);
			rl = readlink(fdpath, target, sizeof(target) - 1);
			if (rl <= 0) continue;
			target[rl] = '\0';

			if (fdleak_is_pseudo_target(target))
				continue;
			deleted = fdleak_is_deleted_link(target);
			if (!deleted && !o->all_fds)
				continue;

			if (stat(fdpath, &st) != 0)
				continue;
			if (!S_ISREG(st.st_mode))
				continue;
			if (o->has_dev_filter && st.st_dev != o->filter_dev) {
				size_t ml = o->mount_filter ? strlen(o->mount_filter) : 0;
				bool prefix_ok = false;
				if (ml > 0 && strncmp(target, o->mount_filter, ml) == 0 &&
				    (o->mount_filter[ml - 1] == '/' || target[ml] == '/' ||
				     target[ml] == ' ' || target[ml] == '\0'))
					prefix_ok = true;
				if (!prefix_ok)
					continue;
			}

			alloc = (unsigned long long)st.st_blocks * 512ULL;
			sz = (unsigned long long)st.st_size;
			if (alloc == 0 && sz > 0 && deleted)
				alloc = sz; /* fallback on filesystems reporting 0 blocks */
			if (alloc < o->min_size && sz < o->min_size)
				continue;

			e = &entries[nent];
			memset(e, 0, sizeof(*e));
			e->pid = pid;
			e->fd = atoi(fde->d_name);
			e->dev = st.st_dev;
			e->ino = st.st_ino;
			e->alloc_bytes = alloc;
			e->size_bytes = sz;
			e->deleted = deleted;
			snprintf(e->comm, sizeof(e->comm), "%.*s", (int)(sizeof(e->comm) - 1), comm);
			snprintf(e->path, sizeof(e->path), "%.*s", (int)(sizeof(e->path) - 1), target);

			if (deleted && !fdleak_seen_dev_ino(entries, nent, st.st_dev, st.st_ino)) {
				e->unique_counted = true;
				*unique_deleted_alloc += alloc;
				*unique_deleted_size += sz;
				(*unique_deleted_count)++;
			}

			ps.fd_count++;
			ps.total_alloc += alloc;
			ps.total_size += sz;
			if (alloc >= ps.best_alloc) {
				ps.best_alloc = alloc;
				ps.best_fd = e->fd;
				snprintf(ps.best_path, sizeof(ps.best_path), "%.*s",
					 (int)(sizeof(ps.best_path) - 1), target);
			}
			pid_has_match = true;
			nent++;
		}
		closedir(fdir);

		if (pid_has_match && *npids < max_pids)
			pids[(*npids)++] = ps;
	}
	closedir(pdir);
	return nent;
}

static int fdleak_cmp_pid(const void *a, const void *b)
{
	const struct pid_summary *x = (const struct pid_summary *)a;
	const struct pid_summary *y = (const struct pid_summary *)b;
	if (y->total_alloc > x->total_alloc) return 1;
	if (y->total_alloc < x->total_alloc) return -1;
	return (x->pid - y->pid);
}

static int fdleak_cmp_fd(const void *a, const void *b)
{
	const struct fd_entry *x = (const struct fd_entry *)a;
	const struct fd_entry *y = (const struct fd_entry *)b;
	if (y->alloc_bytes > x->alloc_bytes) return 1;
	if (y->alloc_bytes < x->alloc_bytes) return -1;
	return (x->pid - y->pid);
}

/* ---- OverlayFS upperdir scanning ---- */

static void fdleak_walk_overlay_dir(const char *dir, dev_t root_dev, int depth,
				    struct overlay_entry *oe, unsigned long long *walked)
{
	DIR *d;
	struct dirent *de;

	if (depth > FDLEAK_MAX_DEPTH || *walked >= FDLEAK_MAX_WALK)
		return;
	d = opendir(dir);
	if (!d)
		return;
	while ((de = readdir(d)) != NULL && *walked < FDLEAK_MAX_WALK) {
		char child[FDLEAK_PATH_MAX];
		struct stat st;
		if (de->d_name[0] == '.' && (de->d_name[1] == '\0' ||
		    (de->d_name[1] == '.' && de->d_name[2] == '\0')))
			continue;
		if (snprintf(child, sizeof(child), "%s/%s", dir, de->d_name) >= (int)sizeof(child))
			continue;
		if (lstat(child, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode) && st.st_dev != root_dev)
			continue;
		(*walked)++;
		oe->inodes++;
		if (S_ISDIR(st.st_mode)) {
			fdleak_walk_overlay_dir(child, root_dev, depth + 1, oe, walked);
		} else if (S_ISREG(st.st_mode)) {
			unsigned long long ab = (unsigned long long)st.st_blocks * 512ULL;
			oe->alloc_bytes += ab;
			if (ab > oe->largest_bytes) {
				oe->largest_bytes = ab;
				snprintf(oe->largest_file, sizeof(oe->largest_file), "%.*s",
					 (int)(sizeof(oe->largest_file) - 1), child);
			}
		}
	}
	closedir(d);
}

static bool fdleak_extract_opt(const char *opts, const char *key, char *out, size_t outsz)
{
	size_t kl = strlen(key);
	const char *p = opts;
	while ((p = strstr(p, key)) != NULL) {
		if ((p == opts || p[-1] == ',') && p[kl] == '=') {
			const char *val = p + kl + 1;
			const char *comma = strchr(val, ',');
			size_t vl = comma ? (size_t)(comma - val) : strlen(val);
			if (vl >= outsz) vl = outsz - 1;
			memcpy(out, val, vl);
			out[vl] = '\0';
			return (vl > 0);
		}
		p += kl;
	}
	return false;
}

static size_t fdleak_scan_overlays(const struct fdleak_opts *o, struct overlay_entry *out, size_t max_out)
{
	FILE *fp = fopen(o->mounts_file, "r");
	char line[2048];
	size_t n = 0;

	if (!fp)
		return 0;

	while (fgets(line, sizeof(line), fp) && n < max_out) {
		char dev[256], mnt[FDLEAK_PATH_MAX], fstype[64], opts[1024];
		char upper[FDLEAK_PATH_MAX];
		struct stat st;
		size_t j;
		bool dup = false;
		unsigned long long walked = 0;

		if (sscanf(line, "%255s %319s %63s %1023s", dev, mnt, fstype, opts) != 4)
			continue;
		if (strcmp(fstype, "overlay") != 0)
			continue;
		if (!fdleak_extract_opt(opts, "upperdir", upper, sizeof(upper)))
			continue;
		for (j = 0; j < n; j++) {
			if (strcmp(out[j].upperdir, upper) == 0) { dup = true; break; }
		}
		if (dup) continue;

		memset(&out[n], 0, sizeof(out[n]));
		snprintf(out[n].upperdir, sizeof(out[n].upperdir), "%.*s", (int)(sizeof(out[n].upperdir) - 1), upper);
		snprintf(out[n].mountpoint, sizeof(out[n].mountpoint), "%.*s", (int)(sizeof(out[n].mountpoint) - 1), mnt);
		if (stat(upper, &st) == 0 && S_ISDIR(st.st_mode)) {
			if (!o->has_dev_filter || st.st_dev == o->filter_dev) {
				out[n].accessible = true;
				fdleak_walk_overlay_dir(upper, st.st_dev, 0, &out[n], &walked);
			} else {
				continue;
			}
		}
		if (out[n].accessible && out[n].alloc_bytes < o->min_size && o->min_size > 0)
			continue;
		n++;
	}
	fclose(fp);
	return n;
}

static int fdleak_cmp_overlay(const void *a, const void *b)
{
	const struct overlay_entry *x = (const struct overlay_entry *)a;
	const struct overlay_entry *y = (const struct overlay_entry *)b;
	if (y->alloc_bytes > x->alloc_bytes) return 1;
	if (y->alloc_bytes < x->alloc_bytes) return -1;
	return strcmp(x->upperdir, y->upperdir);
}

/* ---- Inode hog directory scanner ---- */

static unsigned long long fdleak_walk_inodes(const char *dir, dev_t root_dev, int depth,
					     struct inode_dir *out, size_t *nout, size_t max_out,
					     unsigned long long *walked, unsigned long long *out_bytes)
{
	DIR *d;
	struct dirent *de;
	unsigned long long direct = 0, total = 0, bytes = 0;

	if (depth > FDLEAK_MAX_DEPTH || *walked >= FDLEAK_MAX_WALK)
		return 0;
	d = opendir(dir);
	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL && *walked < FDLEAK_MAX_WALK) {
		char child[FDLEAK_PATH_MAX];
		struct stat st;
		if (de->d_name[0] == '.' && (de->d_name[1] == '\0' ||
		    (de->d_name[1] == '.' && de->d_name[2] == '\0')))
			continue;
		direct++;
		total++;
		(*walked)++;
		if (snprintf(child, sizeof(child), "%s/%s", dir, de->d_name) >= (int)sizeof(child))
			continue;
		if (lstat(child, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			unsigned long long sub_bytes = 0;
			if (st.st_dev != root_dev)
				continue;
			total += fdleak_walk_inodes(child, root_dev, depth + 1, out, nout, max_out, walked, &sub_bytes);
			bytes += sub_bytes;
		} else if (S_ISREG(st.st_mode)) {
			bytes += (unsigned long long)st.st_blocks * 512ULL;
		}
	}
	closedir(d);

	if (*nout < max_out && direct >= 1) {
		struct inode_dir *id = &out[(*nout)++];
		snprintf(id->path, sizeof(id->path), "%.*s", (int)(sizeof(id->path) - 1), dir);
		id->direct_entries = direct;
		id->total_inodes = total;
		id->alloc_bytes = bytes;
	}
	if (out_bytes) *out_bytes = bytes;
	return total;
}

static int fdleak_cmp_inode(const void *a, const void *b)
{
	const struct inode_dir *x = (const struct inode_dir *)a;
	const struct inode_dir *y = (const struct inode_dir *)b;
	if (y->direct_entries > x->direct_entries) return 1;
	if (y->direct_entries < x->direct_entries) return -1;
	if (y->total_inodes > x->total_inodes) return 1;
	if (y->total_inodes < x->total_inodes) return -1;
	return strcmp(x->path, y->path);
}

static void fdleak_render_json(const struct fdleak_opts *o,
			       unsigned long long uniq_alloc, unsigned long long uniq_size, int uniq_cnt,
			       bool have_vfs, unsigned long long vfs_total, unsigned long long vfs_used,
			       const struct pid_summary *pids, size_t npids,
			       const struct fd_entry *entries, size_t nent,
			       const struct overlay_entry *ovs, size_t nov,
			       const struct inode_dir *idirs, size_t nid)
{
	size_t i, lim;
	fputs("{\n", stdout);
	printf("  \"summary\": {\"unique_deleted_bytes\":%llu,\"unique_deleted_logical\":%llu,\"unique_deleted_files\":%d",
	       uniq_alloc, uniq_size, uniq_cnt);
	if (have_vfs)
		printf(",\"fs_total_bytes\":%llu,\"fs_used_bytes\":%llu,\"deleted_pct_of_used\":%.2f",
		       vfs_total, vfs_used, vfs_used > 0 ? ((double)uniq_alloc * 100.0 / (double)vfs_used) : 0.0);
	fputs("},\n", stdout);

	fputs("  \"by_pid\": [\n", stdout);
	lim = (o->limit > 0 && (size_t)o->limit < npids) ? (size_t)o->limit : npids;
	for (i = 0; i < lim; i++) {
		fputs("    {\"pid\":", stdout);
		printf("%d,\"comm\":", (int)pids[i].pid);
		fdleak_json_str(pids[i].comm);
		printf(",\"fds\":%d,\"alloc_bytes\":%llu,\"logical_bytes\":%llu,\"top_fd\":%d,\"top_path\":",
		       pids[i].fd_count, pids[i].total_alloc, pids[i].total_size, pids[i].best_fd);
		fdleak_json_str(pids[i].best_path);
		printf("}%s\n", (i + 1 < lim) ? "," : "");
	}
	fputs("  ],\n  \"files\": [\n", stdout);
	lim = (o->limit > 0 && (size_t)o->limit < nent) ? (size_t)o->limit : nent;
	for (i = 0; i < lim; i++) {
		printf("    {\"pid\":%d,\"fd\":%d,\"comm\":", (int)entries[i].pid, entries[i].fd);
		fdleak_json_str(entries[i].comm);
		printf(",\"deleted\":%s,\"unique\":%s,\"alloc_bytes\":%llu,\"size_bytes\":%llu,\"ino\":%llu,\"path\":",
		       entries[i].deleted ? "true" : "false",
		       entries[i].unique_counted ? "true" : "false",
		       entries[i].alloc_bytes, entries[i].size_bytes,
		       (unsigned long long)entries[i].ino);
		fdleak_json_str(entries[i].path);
		printf("}%s\n", (i + 1 < lim) ? "," : "");
	}
	fputs("  ],\n  \"overlays\": [\n", stdout);
	lim = (o->limit > 0 && (size_t)o->limit < nov) ? (size_t)o->limit : nov;
	for (i = 0; i < lim; i++) {
		fputs("    {\"upperdir\":", stdout);
		fdleak_json_str(ovs[i].upperdir);
		fputs(",\"mountpoint\":", stdout);
		fdleak_json_str(ovs[i].mountpoint);
		printf(",\"accessible\":%s,\"alloc_bytes\":%llu,\"inodes\":%llu,\"largest_bytes\":%llu,\"largest_file\":",
		       ovs[i].accessible ? "true" : "false",
		       ovs[i].alloc_bytes, ovs[i].inodes, ovs[i].largest_bytes);
		fdleak_json_str(ovs[i].largest_file);
		printf("}%s\n", (i + 1 < lim) ? "," : "");
	}
	fputs("  ],\n  \"inode_dirs\": [\n", stdout);
	lim = (o->limit > 0 && (size_t)o->limit < nid) ? (size_t)o->limit : nid;
	for (i = 0; i < lim; i++) {
		fputs("    {\"path\":", stdout);
		fdleak_json_str(idirs[i].path);
		printf(",\"direct_entries\":%llu,\"total_inodes\":%llu,\"alloc_bytes\":%llu}%s\n",
		       idirs[i].direct_entries, idirs[i].total_inodes, idirs[i].alloc_bytes,
		       (i + 1 < lim) ? "," : "");
	}
	fputs("  ]\n}\n", stdout);
}

int fdleak_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int fdleak_main(int argc, char **argv)
{
	enum {
		OPT_MOUNT = 256,
		OPT_PROC,
		OPT_MOUNTS,
		OPT_OVERLAY,
		OPT_OVERLAY_ONLY,
		OPT_NO_OVERLAY,
		OPT_INODES,
		OPT_NO_HINTS,
		OPT_ALERT,
		OPT_THRESHOLD,
	};
	static const struct option longopts[] = {
		{ "min-size",     required_argument, NULL, 'm' },
		{ "limit",        required_argument, NULL, 'k' },
		{ "pid",          required_argument, NULL, 'p' },
		{ "mount",        required_argument, NULL, OPT_MOUNT },
		{ "proc",         required_argument, NULL, OPT_PROC },
		{ "mounts",       required_argument, NULL, OPT_MOUNTS },
		{ "all-fds",      no_argument,       NULL, 'a' },
		{ "overlay",      no_argument,       NULL, OPT_OVERLAY },
		{ "overlay-only", no_argument,       NULL, OPT_OVERLAY_ONLY },
		{ "no-overlay",   no_argument,       NULL, OPT_NO_OVERLAY },
		{ "inodes",       optional_argument, NULL, OPT_INODES },
		{ "no-hints",     no_argument,       NULL, OPT_NO_HINTS },
		{ "alert",        no_argument,       NULL, OPT_ALERT },
		{ "threshold",    required_argument, NULL, OPT_THRESHOLD },
		{ "bytes",        no_argument,       NULL, 'b' },
		{ "json",         no_argument,       NULL, 'j' },
		{ "help",         no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct fdleak_opts o;
	struct fd_entry *entries = NULL;
	struct pid_summary *pids = NULL;
	struct overlay_entry *ovs = NULL;
	struct inode_dir *idirs = NULL;
	size_t nent = 0, npids = 0, nov = 0, nid = 0, i, lim;
	unsigned long long uniq_alloc = 0, uniq_size = 0;
	int uniq_cnt = 0;
	bool have_vfs = false;
	unsigned long long vfs_total = 0, vfs_used = 0;
	int opt, ret = 0;

	memset(&o, 0, sizeof(o));
	o.limit = 20;
	o.threshold = 100ULL * 1024ULL * 1024ULL;
	o.proc_root = "/proc";
	o.mounts_file = "/proc/mounts";
	o.do_overlay = true;

	optind = 1;
	while ((opt = getopt_long(argc, argv, "m:k:p:abjh", longopts, NULL)) != -1) {
		switch (opt) {
		case 'm':
			if (!fdleak_parse_size(optarg, &o.min_size)) {
				fprintf(stderr, "fdleak: invalid --min-size: %s\n", optarg);
				return 1;
			}
			break;
		case 'k': o.limit = atoi(optarg); break;
		case 'p': o.filter_pid = (pid_t)atoi(optarg); break;
		case OPT_MOUNT: o.mount_filter = optarg; break;
		case OPT_PROC: o.proc_root = optarg; break;
		case OPT_MOUNTS: o.mounts_file = optarg; break;
		case 'a': o.all_fds = true; break;
		case OPT_OVERLAY: o.do_overlay = true; break;
		case OPT_OVERLAY_ONLY: o.overlay_only = true; o.do_overlay = true; break;
		case OPT_NO_OVERLAY: o.do_overlay = false; break;
		case OPT_INODES:
			o.do_inodes = true;
			o.inodes_dir = optarg ? optarg : "/";
			break;
		case OPT_NO_HINTS: o.no_hints = true; break;
		case OPT_ALERT: o.alert = true; break;
		case OPT_THRESHOLD:
			if (!fdleak_parse_size(optarg, &o.threshold)) {
				fprintf(stderr, "fdleak: invalid --threshold: %s\n", optarg);
				return 1;
			}
			break;
		case 'b': o.in_bytes = true; break;
		case 'j': o.json = true; break;
		case 'h':
		default:
			bb_show_usage();
		}
	}

	/* Handle --inodes /path as separate positional argument if getopt skipped it. */
	if (o.do_inodes && argc > optind && strcmp(o.inodes_dir, "/") == 0)
		o.inodes_dir = argv[optind];

	if (o.mount_filter) {
		struct stat st;
		struct statvfs sv;
		if (stat(o.mount_filter, &st) != 0) {
			fprintf(stderr, "fdleak: cannot stat %s: %s\n", o.mount_filter, strerror(errno));
			return 1;
		}
		o.has_dev_filter = true;
		o.filter_dev = st.st_dev;
		if (statvfs(o.mount_filter, &sv) == 0) {
			have_vfs = true;
			vfs_total = (unsigned long long)sv.f_blocks * (unsigned long long)sv.f_frsize;
			vfs_used = (unsigned long long)(sv.f_blocks - sv.f_bfree) * (unsigned long long)sv.f_frsize;
		}
	} else {
		struct statvfs sv;
		if (statvfs("/", &sv) == 0) {
			have_vfs = true;
			vfs_total = (unsigned long long)sv.f_blocks * (unsigned long long)sv.f_frsize;
			vfs_used = (unsigned long long)(sv.f_blocks - sv.f_bfree) * (unsigned long long)sv.f_frsize;
		}
	}

	entries = (struct fd_entry *)xmalloc(FDLEAK_MAX_FILES * sizeof(*entries));
	pids    = (struct pid_summary *)xmalloc(FDLEAK_MAX_PIDS * sizeof(*pids));
	ovs     = (struct overlay_entry *)xmalloc(FDLEAK_MAX_OVERLAYS * sizeof(*ovs));
	idirs   = (struct inode_dir *)xmalloc(FDLEAK_MAX_INODEDIRS * sizeof(*idirs));

	if (!o.overlay_only) {
		nent = fdleak_scan_proc(&o, entries, FDLEAK_MAX_FILES, pids, &npids, FDLEAK_MAX_PIDS,
					&uniq_alloc, &uniq_size, &uniq_cnt);
		if (npids > 1) qsort(pids, npids, sizeof(*pids), fdleak_cmp_pid);
		if (nent > 1) qsort(entries, nent, sizeof(*entries), fdleak_cmp_fd);
	}

	if (o.do_overlay) {
		nov = fdleak_scan_overlays(&o, ovs, FDLEAK_MAX_OVERLAYS);
		if (nov > 1) qsort(ovs, nov, sizeof(*ovs), fdleak_cmp_overlay);
	}

	if (o.do_inodes) {
		struct stat st;
		if (stat(o.inodes_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
			unsigned long long walked = 0, dummy = 0;
			(void)fdleak_walk_inodes(o.inodes_dir, st.st_dev, 0, idirs, &nid, FDLEAK_MAX_INODEDIRS, &walked, &dummy);
			if (nid > 1) qsort(idirs, nid, sizeof(*idirs), fdleak_cmp_inode);
		}
	}

	if (o.alert && uniq_alloc >= o.threshold)
		ret = 2;

	if (o.json) {
		fdleak_render_json(&o, uniq_alloc, uniq_size, uniq_cnt,
				   have_vfs, vfs_total, vfs_used,
				   pids, npids, entries, nent, ovs, nov, idirs, nid);
		goto done;
	}

	if (!o.overlay_only) {
		char bu[24], bl[24], bvu[24], bvt[24];
		fdleak_fmt_size(bu, sizeof(bu), uniq_alloc, o.in_bytes);
		fdleak_fmt_size(bl, sizeof(bl), uniq_size, o.in_bytes);
		printf("Deleted-but-open unique space: %s allocated (%s logical) across %d file(s)",
		       bu, bl, uniq_cnt);
		if (have_vfs && vfs_total > 0) {
			fdleak_fmt_size(bvu, sizeof(bvu), vfs_used, o.in_bytes);
			fdleak_fmt_size(bvt, sizeof(bvt), vfs_total, o.in_bytes);
			printf("  [fs used %s / %s]", bvu, bvt);
		}
		putchar('\n');

		printf("\n%-7s %-16s %4s %9s %9s  %s\n", "PID", "COMM", "FDS", "ALLOC", "LOGICAL", "LARGEST FILE");
		lim = (o.limit > 0 && (size_t)o.limit < npids) ? (size_t)o.limit : npids;
		for (i = 0; i < lim; i++) {
			char ba[24], bs[24];
			fdleak_fmt_size(ba, sizeof(ba), pids[i].total_alloc, o.in_bytes);
			fdleak_fmt_size(bs, sizeof(bs), pids[i].total_size, o.in_bytes);
			printf("%-7d %-16.16s %4d %9s %9s  %s\n",
			       (int)pids[i].pid, pids[i].comm, pids[i].fd_count, ba, bs, pids[i].best_path);
		}
		if (npids == 0)
			printf("  (no %sopen regular files found)\n", o.all_fds ? "" : "deleted ");

		if (!o.no_hints && npids > 0) {
			printf("\nReclaim hints (truncating drops bytes without killing PID):\n");
			lim = (npids < 3) ? npids : 3;
			for (i = 0; i < lim; i++) {
				printf("  : > %s/%d/fd/%d   # %s (%s)\n",
				       o.proc_root, (int)pids[i].pid, pids[i].best_fd,
				       pids[i].comm, pids[i].best_path);
			}
		}
	}

	if (o.do_overlay) {
		printf("\nOverlayFS upperdir layers (%zu found):\n", nov);
		if (nov > 0) {
			printf("%-9s %8s  %-24s %s\n", "ALLOC", "INODES", "MOUNTPOINT", "UPPERDIR");
			lim = (o.limit > 0 && (size_t)o.limit < nov) ? (size_t)o.limit : nov;
			for (i = 0; i < lim; i++) {
				char ba[24];
				if (!ovs[i].accessible) {
					printf("%-9s %8s  %-24.24s %s\n", "unavail", "-", ovs[i].mountpoint, ovs[i].upperdir);
					continue;
				}
				fdleak_fmt_size(ba, sizeof(ba), ovs[i].alloc_bytes, o.in_bytes);
				printf("%-9s %8llu  %-24.24s %s\n", ba, ovs[i].inodes, ovs[i].mountpoint, ovs[i].upperdir);
			}
		} else {
			printf("  (no overlay mounts with upperdir in %s)\n", o.mounts_file);
		}
	}

	if (o.do_inodes) {
		printf("\nTop inode-consuming directories under %s:\n", o.inodes_dir);
		printf("%9s %9s %9s  %s\n", "DIRECT", "TOTAL", "ALLOC", "DIRECTORY");
		lim = (o.limit > 0 && (size_t)o.limit < nid) ? (size_t)o.limit : nid;
		for (i = 0; i < lim; i++) {
			char ba[24];
			fdleak_fmt_size(ba, sizeof(ba), idirs[i].alloc_bytes, o.in_bytes);
			printf("%9llu %9llu %9s  %s\n",
			       idirs[i].direct_entries, idirs[i].total_inodes, ba, idirs[i].path);
		}
	}

done:
	free(entries);
	free(pids);
	free(ovs);
	free(idirs);
	return ret;
}
