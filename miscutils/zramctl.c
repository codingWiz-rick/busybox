/* vi: set sw=4 ts=4: */
/*
 * zramctl - full lifecycle control and tuning for Linux zram devices.
 *
 * Single-file native BusyBox applet modeled on util-linux zramctl plus
 * Linux kernel zram sysfs ABI (hot_add/hot_remove, comp_algorithm,
 * algorithm_params, recomp_algorithm, recompress, backing_dev, writeback,
 * writeback_limit, compact, idle, mem_limit, mm_stat/io_stat/bd_stat),
 * swap activation (mkswap header + swapon/swapoff), and direct /proc/sys/
 * VM sysctl tuning with built-in presets.
 *
 * Licensed under GPLv2+ (matching BusyBox / util-linux zramctl).
 */

//config:config ZRAMCTL
//config:	bool "zramctl (full zram device & sysctl control)"
//config:	default y
//config:	help
//config:	Create, configure, tune, monitor, reset, and remove Linux zram devices
//config:	via sysfs (/sys/block/zramN and /sys/class/zram-control). Supports
//config:	compression algorithms/params, streams, mem_limit, backing_dev,
//config:	writeback, recompression, compaction, idle marking, swap setup with
//config:	priority, detailed mm/io/bd stats, and direct /proc/sys VM tuning.

//applet:IF_ZRAMCTL(APPLET(zramctl, BB_DIR_USR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_ZRAMCTL) += zramctl.o

//usage:#define zramctl_trivial_usage
//usage:       "[OPTIONS] [DEVICE]"
//usage:#define zramctl_full_usage "\n\n"
//usage:       "Set up and control zram devices and VM sysctl parameters\n"
//usage:     "\nDevice lifecycle:"
//usage:     "\n	-f, --find		Find free zram device (hot_add if needed)"
//usage:     "\n	    --add		Create new zram device via hot_add"
//usage:     "\n	-r, --reset		Reset device(s) (frees memory and settings)"
//usage:     "\n	    --remove [DEV|ID]	Reset and remove zram device via hot_remove"
//usage:     "\n	    --swap		Format swap header and enable swap on device"
//usage:     "\n	    --priority PRIO	Swap priority for --swap (default 100)"
//usage:     "\n	    --swapoff		Disable swap on device before reset/remove"
//usage:     "\n\nConfiguration:"
//usage:     "\n	-s, --size SIZE		Disk size (K/M/G/T or N% of MemTotal)"
//usage:     "\n	-a, --algorithm ALGO	Compression algorithm (lz4, zstd, lzo-rle, ...)"
//usage:     "\n	-p, --algorithm-params P Algorithm parameters string"
//usage:     "\n	-t, --streams NUM	Max concurrent compression streams"
//usage:     "\n	    --mem-limit SIZE	Compressed memory limit (0 = unlimited)"
//usage:     "\n	    --reset-mem-used	Reset peak mem_used_max counter"
//usage:     "\n	    --backing-dev PATH	Backing block device for writeback"
//usage:     "\n	    --recomp-algo SPEC	Recompression algorithm spec"
//usage:     "\n	    --wb-limit SIZE	Writeback limit (4K pages, or bytes/suffix)"
//usage:     "\n	    --wb-limit-enable B	Enable (1) or disable (0) writeback limit"
//usage:     "\n\nRuntime control:"
//usage:     "\n	    --compact		Trigger memory compaction"
//usage:     "\n	    --idle SPEC		Mark pages idle ('all' or age in seconds)"
//usage:     "\n	    --writeback TYPE	Trigger writeback (idle|huge|huge_idle|all)"
//usage:     "\n	    --recompress SPEC	Trigger recompression (e.g. type=idle)"
//usage:     "\n\nSysctl VM tuning (/proc/sys):"
//usage:     "\n	    --sysctl KEY=VAL	Set sysctl parameter (repeatable)"
//usage:     "\n	    --show-sysctl	Show current zram-related VM sysctls"
//usage:     "\n	    --preset NAME	Apply preset: android|balanced|performance|lowmem"
//usage:     "\n\nOutput:"
//usage:     "\n	-b, --bytes		Print sizes in bytes"
//usage:     "\n	-n, --noheadings	Do not print header line"
//usage:     "\n	    --raw		Raw unaligned output"
//usage:     "\n	-o, --output LIST	Comma-separated column list"
//usage:     "\n	    --output-all	Output all available columns"
//usage:     "\n	    --list-algos	List available compression algorithms"
//usage:     "\n	    --stats		Show detailed mm_stat/io_stat/bd_stat"
//usage:     "\n	    --watch [SEC]	Live monitor (compression, RAM, swap/wb deltas)"
//usage:     "\n	    --json		Machine-readable JSON dump (devices + sysctls)"
//usage:     "\n	    --config FILE	Apply declarative boot profile from FILE"
//usage:     "\n	    --check		Report available kernel zram features"
//usage:     "\n	    --count N		Create/configure N devices split across SIZE"

#include "libbb.h"
#include <dirent.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <time.h>

#define ZRAM_SYSFS_ROOT   "/sys/block"
#define ZRAM_CONTROL_DIR  "/sys/class/zram-control"
#define ZRAM_DEV_PREFIX   "/dev/zram"
#define ZRAM_PROC_SYS     "/proc/sys"
#define ZRAM_MAX_SYSCTLS  64
#define ZRAM_MAX_COLS     24

enum {
	COL_NAME = 0,
	COL_DISKSIZE,
	COL_DATA,
	COL_COMPR,
	COL_ALGORITHM,
	COL_STREAMS,
	COL_ZEROPAGES,
	COL_TOTAL,
	COL_MEMLIMIT,
	COL_MEMUSED,
	COL_MIGRATED,
	COL_COMPRATIO,
	COL_MOUNTPOINT,
	COL_BACKINGDEV,
	COL_WBLIMIT,
	COL_WBUSED,
	COL_COUNT
};

struct zram_colinfo {
	const char *name;
	bool right_align;
};

static const struct zram_colinfo g_cols[COL_COUNT] = {
	[COL_NAME]       = { "NAME",        false },
	[COL_DISKSIZE]   = { "DISKSIZE",    true  },
	[COL_DATA]       = { "DATA",        true  },
	[COL_COMPR]      = { "COMPR",       true  },
	[COL_ALGORITHM]  = { "ALGORITHM",   false },
	[COL_STREAMS]    = { "STREAMS",     true  },
	[COL_ZEROPAGES]  = { "ZERO-PAGES",  true  },
	[COL_TOTAL]      = { "TOTAL",       true  },
	[COL_MEMLIMIT]   = { "MEM-LIMIT",   true  },
	[COL_MEMUSED]    = { "MEM-USED",    true  },
	[COL_MIGRATED]   = { "MIGRATED",    true  },
	[COL_COMPRATIO]  = { "COMP-RATIO",  true  },
	[COL_MOUNTPOINT] = { "MOUNTPOINT",  false },
	[COL_BACKINGDEV] = { "BACKING-DEV", false },
	[COL_WBLIMIT]    = { "WB-LIMIT",    true  },
	[COL_WBUSED]     = { "WB-USED",     true  },
};

static const int g_default_cols[] = {
	COL_NAME, COL_ALGORITHM, COL_DISKSIZE, COL_DATA,
	COL_COMPR, COL_TOTAL, COL_STREAMS, COL_MOUNTPOINT
};
#define ZRAM_NUM_DEFAULT_COLS (sizeof(g_default_cols) / sizeof(g_default_cols[0]))

struct zram_sysctl_kv {
	const char *key;
	const char *val;
};

static const char *const g_vm_sysctls[] = {
	"vm.swappiness",
	"vm.page-cluster",
	"vm.vfs_cache_pressure",
	"vm.watermark_scale_factor",
	"vm.watermark_boost_factor",
	"vm.dirty_background_ratio",
	"vm.dirty_ratio",
	"vm.extfrag_threshold",
	NULL
};

static const struct zram_sysctl_kv g_preset_android[] = {
	{ "vm.swappiness",              "180" },
	{ "vm.page-cluster",            "0"   },
	{ "vm.vfs_cache_pressure",      "100" },
	{ "vm.watermark_scale_factor",  "125" },
	{ "vm.watermark_boost_factor",  "0"   },
	{ "vm.dirty_background_ratio",  "5"   },
	{ "vm.dirty_ratio",             "15"  },
	{ NULL, NULL }
};

static const struct zram_sysctl_kv g_preset_balanced[] = {
	{ "vm.swappiness",              "100" },
	{ "vm.page-cluster",            "0"   },
	{ "vm.vfs_cache_pressure",      "100" },
	{ "vm.watermark_scale_factor",  "50"  },
	{ "vm.watermark_boost_factor",  "0"   },
	{ NULL, NULL }
};

static const struct zram_sysctl_kv g_preset_performance[] = {
	{ "vm.swappiness",              "60"  },
	{ "vm.page-cluster",            "0"   },
	{ "vm.vfs_cache_pressure",      "50"  },
	{ "vm.watermark_scale_factor",  "10"  },
	{ "vm.watermark_boost_factor",  "0"   },
	{ NULL, NULL }
};

static const struct zram_sysctl_kv g_preset_lowmem[] = {
	{ "vm.swappiness",              "200" },
	{ "vm.page-cluster",            "0"   },
	{ "vm.vfs_cache_pressure",      "150" },
	{ "vm.watermark_scale_factor",  "200" },
	{ "vm.watermark_boost_factor",  "0"   },
	{ NULL, NULL }
};

struct zram_mm_stat {
	unsigned long long orig_data_size;
	unsigned long long compr_data_size;
	unsigned long long mem_used_total;
	unsigned long long mem_limit;
	unsigned long long mem_used_max;
	unsigned long long same_pages;
	unsigned long long pages_compacted;
	unsigned long long huge_pages;
	unsigned long long huge_pages_since;
};

struct zram_opts {
	bool find_free;
	bool add_dev;
	bool reset;
	bool remove_dev;
	bool do_swap;
	bool do_swapoff;
	bool reset_mem_used;
	bool compact;
	bool show_sysctl;
	bool in_bytes;
	bool no_headings;
	bool raw;
	bool output_all;
	bool list_algos;
	bool stats;
	bool watch;
	bool json;
	bool check;
	bool has_size;
	bool has_mem_limit;
	bool has_wb_limit;
	bool has_wb_enable;
	int count;
	int swap_prio;
	int streams;
	int wb_enable;
	double watch_sec;
	unsigned long long disksize;
	unsigned long long mem_limit;
	unsigned long long wb_limit;
	const char *size_str;
	const char *algorithm;
	const char *algo_params;
	const char *backing_dev;
	const char *recomp_algo;
	const char *idle_spec;
	const char *wb_type;
	const char *recompress_spec;
	const char *preset;
	const char *output_list;
	const char *config_file;
	const char *config_dev;
	char *sysctls[ZRAM_MAX_SYSCTLS];
	size_t nsysctls;
};

static volatile sig_atomic_t g_zram_stop;

static void zram_sig_handler(int sig)
{
	(void)sig;
	g_zram_stop = 1;
}

static int zram_parse_dev_id(const char *arg)
{
	const char *p = arg;
	char *end = NULL;
	long id;

	if (!arg || !*arg)
		return -1;
	if (strncmp(p, "/dev/zram", 9) == 0)
		p += 9;
	else if (strncmp(p, "zram", 4) == 0)
		p += 4;
	if (*p < '0' || *p > '9')
		return -1;
	id = strtol(p, &end, 10);
	if (!end || *end != '\0' || id < 0 || id > 65535)
		return -1;
	return (int)id;
}

static bool zram_read_file(const char *path, char *buf, size_t bufsz)
{
	int fd;
	ssize_t n;

	buf[0] = '\0';
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	n = read(fd, buf, bufsz - 1);
	close(fd);
	if (n < 0)
		return false;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
		buf[--n] = '\0';
	return true;
}

static int zram_write_file(const char *path, const char *val)
{
	int fd;
	size_t len = strlen(val);
	ssize_t n;

	fd = open(path, O_WRONLY);
	if (fd < 0) {
		bb_perror_msg("%s", path);
		return -1;
	}
	n = write(fd, val, len);
	if (n < 0) {
		bb_perror_msg("write %s <- %s", path, val);
		close(fd);
		return -1;
	}
	if (close(fd) != 0) {
		bb_perror_msg("close %s", path);
		return -1;
	}
	return 0;
}

static bool zram_read_sysfs(int id, const char *attr, char *buf, size_t bufsz)
{
	char path[256];
	snprintf(path, sizeof(path), "%s/zram%d/%s", ZRAM_SYSFS_ROOT, id, attr);
	return zram_read_file(path, buf, bufsz);
}

static int zram_write_sysfs(int id, const char *attr, const char *val)
{
	char path[256];
	snprintf(path, sizeof(path), "%s/zram%d/%s", ZRAM_SYSFS_ROOT, id, attr);
	return zram_write_file(path, val);
}

static unsigned long long zram_get_memtotal_bytes(void)
{
	FILE *fp = fopen("/proc/meminfo", "r");
	char line[256];
	unsigned long long kb = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		if (sscanf(line, "MemTotal: %llu kB", &kb) == 1)
			break;
	}
	fclose(fp);
	return kb * 1024ULL;
}

/* Largest finite double with headroom below ULLONG_MAX for +/-0.5 rounding. */
#define ZRAM_SIZE_D_MAX 18446744073709549568.0

/* Parse byte size with K/M/G/T/P suffixes or percentage (e.g. "50%") of MemTotal. */
static int zram_parse_size(const char *s, unsigned long long *out)
{
	char *end = NULL;
	double val;
	double mult = 1.0;
	double bytes;

	if (!s || !*s)
		return -1;
	errno = 0;
	val = strtod(s, &end);
	/* Also rejects NaN/inf: comparisons with NaN are false. */
	if (errno != 0 || end == s || !(val >= 0.0) || val >= ZRAM_SIZE_D_MAX)
		return -1;
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end == '%') {
		unsigned long long mem = zram_get_memtotal_bytes();
		end++;
		while (*end == ' ' || *end == '\t')
			end++;
		if (*end != '\0')
			return -1;
		if (mem == 0) {
			bb_error_msg("cannot read MemTotal from /proc/meminfo");
			return -1;
		}
		bytes = (double)mem * (val / 100.0);
		if (!(bytes >= 0.0) || bytes >= ZRAM_SIZE_D_MAX)
			return -1;
		*out = (unsigned long long)bytes;
		/* Page-align down to 4096 bytes. */
		*out &= ~4095ULL;
		return 0;
	}
	switch (*end) {
	case '\0': case 'b': case 'B': mult = 1.0; break;
	case 'k':  case 'K': mult = 1024.0; break;
	case 'm':  case 'M': mult = 1024.0 * 1024.0; break;
	case 'g':  case 'G': mult = 1024.0 * 1024.0 * 1024.0; break;
	case 't':  case 'T': mult = 1024.0 * 1024.0 * 1024.0 * 1024.0; break;
	case 'p':  case 'P': mult = 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0; break;
	default: return -1;
	}
	end++;
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end != '\0')
		return -1;
	bytes = val * mult;
	if (!(bytes >= 0.0) || bytes >= ZRAM_SIZE_D_MAX)
		return -1;
	*out = (unsigned long long)(bytes + 0.5);
	return 0;
}

/*
 * Parse --wb-limit.  The kernel writeback_limit sysfs attribute is expressed
 * in 4KB page units (see Documentation/admin-guide/blockdev/zram.rst).  A
 * bare integer means that many 4KB pages; a value with a suffix (or B/%)
 * means bytes and is rounded down to 4096-byte pages.  The result is kept in
 * bytes so --count can split it evenly and configure divides by 4096.
 */
static int zram_parse_wb_limit(const char *s, unsigned long long *bytes_out)
{
	char *end = NULL;
	unsigned long long pages;
	double val;

	if (!s || !*s)
		return -1;
	errno = 0;
	val = strtod(s, &end);
	if (errno != 0 || end == s || !(val >= 0.0) || val >= ZRAM_SIZE_D_MAX)
		return -1;
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end == '\0') {
		/* Bare page count: must be a non-negative integer. */
		end = NULL;
		errno = 0;
		pages = strtoull(s, &end, 10);
		if (errno != 0 || end == s || pages > (~0ULL) / 4096ULL)
			return -1;
		while (*end == ' ' || *end == '\t')
			end++;
		if (*end != '\0')
			return -1;
		*bytes_out = pages * 4096ULL;
		return 0;
	}
	if (zram_parse_size(s, bytes_out) != 0)
		return -1;
	*bytes_out &= ~4095ULL;
	if (val > 0.0 && *bytes_out == 0)
		return -1; /* nonzero byte size rounded down to zero pages */
	return 0;
}

static int zram_parse_watch_sec(const char *s, double *out)
{
	char *end = NULL;
	double v;

	if (!s || !*s)
		return -1;
	errno = 0;
	v = strtod(s, &end);
	/* Reject NaN/inf and non-positive values. */
	if (errno != 0 || end == s || !(v > 0.0) || v > 86400.0)
		return -1;
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end != '\0')
		return -1;
	if (v < 0.1)
		v = 0.1;
	*out = v;
	return 0;
}

static void zram_fmt_size(char *buf, size_t bufsz, unsigned long long bytes, bool in_bytes)
{
	static const char units[] = "BKMGTPE";
	double v = (double)bytes;
	int i = 0;

	if (in_bytes) {
		snprintf(buf, bufsz, "%llu", bytes);
		return;
	}
	if (bytes == 0) {
		snprintf(buf, bufsz, "0B");
		return;
	}
	while (v >= 1024.0 && i < 6) {
		v /= 1024.0;
		i++;
	}
	if (i == 0)
		snprintf(buf, bufsz, "%lluB", bytes);
	else if (v < 10.0)
		snprintf(buf, bufsz, "%.1f%c", v, units[i]);
	else
		snprintf(buf, bufsz, "%.0f%c", v, units[i]);
}

static int zram_hot_add(void)
{
	char buf[64];
	int id;

	if (!zram_read_file(ZRAM_CONTROL_DIR "/hot_add", buf, sizeof(buf))) {
		bb_perror_msg("cannot hot_add zram device (%s/hot_add)", ZRAM_CONTROL_DIR);
		return -1;
	}
	id = atoi(buf);
	if (id < 0)
		return -1;
	return id;
}

static int zram_hot_remove(int id)
{
	char idbuf[32];
	snprintf(idbuf, sizeof(idbuf), "%d", id);
	return zram_write_file(ZRAM_CONTROL_DIR "/hot_remove", idbuf);
}

static bool zram_read_mm_stat(int id, struct zram_mm_stat *st)
{
	char buf[512];
	memset(st, 0, sizeof(*st));
	if (!zram_read_sysfs(id, "mm_stat", buf, sizeof(buf)))
		return false;
	sscanf(buf, "%llu %llu %llu %llu %llu %llu %llu %llu %llu",
	       &st->orig_data_size, &st->compr_data_size, &st->mem_used_total,
	       &st->mem_limit, &st->mem_used_max, &st->same_pages,
	       &st->pages_compacted, &st->huge_pages, &st->huge_pages_since);
	return true;
}

static void zram_get_active_algo(int id, char *out, size_t outsz)
{
	char buf[512];
	char *lb, *rb;

	out[0] = '\0';
	if (!zram_read_sysfs(id, "comp_algorithm", buf, sizeof(buf))) {
		snprintf(out, outsz, "-");
		return;
	}
	lb = strchr(buf, '[');
	rb = lb ? strchr(lb + 1, ']') : NULL;
	if (lb && rb && rb > lb + 1) {
		size_t n = (size_t)(rb - lb - 1);
		if (n >= outsz) n = outsz - 1;
		memcpy(out, lb + 1, n);
		out[n] = '\0';
	} else {
		snprintf(out, outsz, "%.*s", (int)(outsz - 1), buf);
	}
}

static void zram_get_mountpoint(int id, char *out, size_t outsz)
{
	char dev[64], line[512], path[256];
	FILE *fp;

	snprintf(dev, sizeof(dev), "%s%d", ZRAM_DEV_PREFIX, id);
	out[0] = '\0';

	fp = fopen("/proc/swaps", "r");
	if (fp) {
		if (fgets(line, sizeof(line), fp)) { /* skip header */ }
		while (fgets(line, sizeof(line), fp)) {
			if (sscanf(line, "%255s", path) == 1 && strcmp(path, dev) == 0) {
				snprintf(out, outsz, "[SWAP]");
				fclose(fp);
				return;
			}
		}
		fclose(fp);
	}

	fp = fopen("/proc/mounts", "r");
	if (fp) {
		char mnt[256];
		while (fgets(line, sizeof(line), fp)) {
			if (sscanf(line, "%255s %255s", path, mnt) == 2 && strcmp(path, dev) == 0) {
				snprintf(out, outsz, "%.*s", (int)(outsz - 1), mnt);
				fclose(fp);
				return;
			}
		}
		fclose(fp);
	}
}

static int zram_cmp_int(const void *a, const void *b)
{
	return (*(const int *)a) - (*(const int *)b);
}

static size_t zram_list_devices(int *ids, size_t max_ids)
{
	DIR *dir = opendir(ZRAM_SYSFS_ROOT);
	struct dirent *ent;
	size_t n = 0;

	if (!dir)
		return 0;
	while ((ent = readdir(dir)) != NULL && n < max_ids) {
		if (strncmp(ent->d_name, "zram", 4) == 0) {
			int id = zram_parse_dev_id(ent->d_name);
			if (id >= 0)
				ids[n++] = id;
		}
	}
	closedir(dir);
	if (n > 1)
		qsort(ids, n, sizeof(int), zram_cmp_int);
	return n;
}

static int zram_find_free_device(void)
{
	int ids[256];
	size_t n = zram_list_devices(ids, 256);
	size_t i;

	for (i = 0; i < n; i++) {
		char buf[64];
		if (zram_read_sysfs(ids[i], "disksize", buf, sizeof(buf))) {
			if (strtoull(buf, NULL, 10) == 0)
				return ids[i];
		}
	}
	return zram_hot_add();
}

static void zram_sysctl_to_path(const char *key, char *out, size_t outsz)
{
	size_t i, pos = 0;
	pos = (size_t)snprintf(out, outsz, "%s/", ZRAM_PROC_SYS);
	for (i = 0; key[i] && pos < outsz - 1; i++)
		out[pos++] = (key[i] == '.') ? '/' : key[i];
	out[pos] = '\0';
}

static int zram_set_sysctl(const char *key, const char *val)
{
	char path[256];
	zram_sysctl_to_path(key, path, sizeof(path));
	return zram_write_file(path, val);
}

static void zram_show_sysctls(void)
{
	int i;
	for (i = 0; g_vm_sysctls[i]; i++) {
		char path[256], val[128];
		zram_sysctl_to_path(g_vm_sysctls[i], path, sizeof(path));
		if (zram_read_file(path, val, sizeof(val)))
			printf("%s = %s\n", g_vm_sysctls[i], val);
		else
			printf("%s = <unavailable>\n", g_vm_sysctls[i]);
	}
}

static int zram_apply_preset(const char *name)
{
	const struct zram_sysctl_kv *tbl = NULL;
	int i, ret = 0;

	if (strcmp(name, "android") == 0) tbl = g_preset_android;
	else if (strcmp(name, "balanced") == 0) tbl = g_preset_balanced;
	else if (strcmp(name, "performance") == 0) tbl = g_preset_performance;
	else if (strcmp(name, "lowmem") == 0) tbl = g_preset_lowmem;
	else {
		bb_error_msg("unknown preset '%s' (use android, balanced, performance, lowmem)", name);
		return -1;
	}
	for (i = 0; tbl[i].key; i++) {
		if (zram_set_sysctl(tbl[i].key, tbl[i].val) != 0)
			ret = -1;
	}
	return ret;
}

/* Write a minimal Linux swap v1 header and call swapon(). */
static int zram_mkswap_and_on(int id, int prio)
{
	char dev[64];
	long pagesize = sysconf(_SC_PAGESIZE);
	unsigned char *hdr;
	unsigned long long dev_bytes = 0;
	char buf[64];
	uint32_t *u32;
	int fd, flags = 0;

	if (pagesize < 4096)
		pagesize = 4096;
	snprintf(dev, sizeof(dev), "%s%d", ZRAM_DEV_PREFIX, id);
	if (!zram_read_sysfs(id, "disksize", buf, sizeof(buf))) {
		bb_error_msg("cannot read disksize for %s", dev);
		return -1;
	}
	dev_bytes = strtoull(buf, NULL, 10);
	if (dev_bytes < (unsigned long long)pagesize * 10ULL) {
		bb_error_msg("%s too small for swap (%llu bytes)", dev, dev_bytes);
		return -1;
	}

	fd = open(dev, O_RDWR);
	if (fd < 0) {
		bb_perror_msg("%s", dev);
		return -1;
	}
	hdr = xzalloc((size_t)pagesize);
	u32 = (uint32_t *)(hdr + 1024);
	u32[0] = 1; /* version */
	u32[1] = (uint32_t)((dev_bytes / (unsigned long long)pagesize) - 1ULL); /* last_page */
	u32[2] = 0; /* nr_badpages */
	memcpy(hdr + pagesize - 10, "SWAPSPACE2", 10);

	if (write(fd, hdr, (size_t)pagesize) != pagesize) {
		bb_perror_msg("mkswap write %s", dev);
		free(hdr);
		close(fd);
		return -1;
	}
	free(hdr);
	close(fd);

#ifdef SWAP_FLAG_PREFER
	flags = SWAP_FLAG_PREFER | ((prio & SWAP_FLAG_PRIO_MASK) << SWAP_FLAG_PRIO_SHIFT);
#else
	(void)prio;
#endif
	if (swapon(dev, flags) != 0) {
		bb_perror_msg("swapon %s", dev);
		return -1;
	}
	return 0;
}

static int zram_do_swapoff(int id)
{
	char dev[64];
	snprintf(dev, sizeof(dev), "%s%d", ZRAM_DEV_PREFIX, id);
	if (swapoff(dev) != 0 && errno != EINVAL) {
		bb_perror_msg("swapoff %s", dev);
		return -1;
	}
	return 0;
}

static void zram_get_cell(int id, int col, bool in_bytes, char *out, size_t outsz)
{
	char buf[256];
	struct zram_mm_stat mm;
	unsigned long long disksize = 0;

	out[0] = '\0';
	switch (col) {
	case COL_NAME:
		snprintf(out, outsz, "%s%d", ZRAM_DEV_PREFIX, id);
		break;
	case COL_DISKSIZE:
		if (zram_read_sysfs(id, "disksize", buf, sizeof(buf)))
			disksize = strtoull(buf, NULL, 10);
		zram_fmt_size(out, outsz, disksize, in_bytes);
		break;
	case COL_DATA:
		zram_read_mm_stat(id, &mm);
		zram_fmt_size(out, outsz, mm.orig_data_size, in_bytes);
		break;
	case COL_COMPR:
		zram_read_mm_stat(id, &mm);
		zram_fmt_size(out, outsz, mm.compr_data_size, in_bytes);
		break;
	case COL_ALGORITHM:
		zram_get_active_algo(id, out, outsz);
		break;
	case COL_STREAMS:
		if (zram_read_sysfs(id, "max_comp_streams", buf, sizeof(buf)))
			snprintf(out, outsz, "%.*s", (int)(outsz - 1), buf);
		else
			snprintf(out, outsz, "-");
		break;
	case COL_ZEROPAGES:
		zram_read_mm_stat(id, &mm);
		snprintf(out, outsz, "%llu", mm.same_pages);
		break;
	case COL_TOTAL:
		zram_read_mm_stat(id, &mm);
		zram_fmt_size(out, outsz, mm.mem_used_total, in_bytes);
		break;
	case COL_MEMLIMIT:
		zram_read_mm_stat(id, &mm);
		zram_fmt_size(out, outsz, mm.mem_limit, in_bytes);
		break;
	case COL_MEMUSED:
		zram_read_mm_stat(id, &mm);
		zram_fmt_size(out, outsz, mm.mem_used_max, in_bytes);
		break;
	case COL_MIGRATED:
		zram_read_mm_stat(id, &mm);
		snprintf(out, outsz, "%llu", mm.pages_compacted);
		break;
	case COL_COMPRATIO:
		zram_read_mm_stat(id, &mm);
		if (mm.mem_used_total > 0)
			snprintf(out, outsz, "%.4f", (double)mm.orig_data_size / (double)mm.mem_used_total);
		else
			snprintf(out, outsz, "-");
		break;
	case COL_MOUNTPOINT:
		zram_get_mountpoint(id, out, outsz);
		break;
	case COL_BACKINGDEV:
		if (zram_read_sysfs(id, "backing_dev", buf, sizeof(buf)) && strcmp(buf, "none") != 0)
			snprintf(out, outsz, "%.*s", (int)(outsz - 1), buf);
		else
			snprintf(out, outsz, "-");
		break;
	case COL_WBLIMIT:
		if (zram_read_sysfs(id, "writeback_limit", buf, sizeof(buf))) {
			unsigned long long pages = strtoull(buf, NULL, 10);
			zram_fmt_size(out, outsz, pages * 4096ULL, in_bytes);
		} else {
			snprintf(out, outsz, "-");
		}
		break;
	case COL_WBUSED: {
		unsigned long long wb_read = 0, wb_write = 0, bd_count = 0;
		if (zram_read_sysfs(id, "bd_stat", buf, sizeof(buf)) &&
		    sscanf(buf, "%llu %llu %llu", &bd_count, &wb_read, &wb_write) >= 1) {
			zram_fmt_size(out, outsz, bd_count * 4096ULL, in_bytes);
		} else {
			snprintf(out, outsz, "-");
		}
		break;
	}
	}
}

static int zram_parse_columns(const struct zram_opts *o, int *cols, size_t *ncols)
{
	if (o->output_all) {
		size_t i;
		for (i = 0; i < COL_COUNT; i++)
			cols[i] = (int)i;
		*ncols = COL_COUNT;
		return 0;
	}
	if (!o->output_list) {
		memcpy(cols, g_default_cols, sizeof(g_default_cols));
		*ncols = ZRAM_NUM_DEFAULT_COLS;
		return 0;
	}
	{
		char *copy = strdup(o->output_list);
		char *p = copy;
		size_t n = 0;
		if (!copy) abort();
		while (*p && n < ZRAM_MAX_COLS) {
			char *comma = strchr(p, ',');
			size_t i;
			int found = -1;
			if (comma) *comma = '\0';
			for (i = 0; i < COL_COUNT; i++) {
				if (strcasecmp(p, g_cols[i].name) == 0) {
					found = (int)i;
					break;
				}
			}
			if (found < 0) {
				bb_error_msg("unknown column: %s", p);
				free(copy);
				return -1;
			}
			cols[n++] = found;
			if (!comma) break;
			p = comma + 1;
		}
		free(copy);
		*ncols = n;
		return 0;
	}
}

static void zram_print_table(const struct zram_opts *o, const int *ids, size_t nids)
{
	int cols[ZRAM_MAX_COLS];
	size_t ncols = 0, i, c;
	size_t widths[ZRAM_MAX_COLS];
	char cell[128];

	if (zram_parse_columns(o, cols, &ncols) != 0)
		return;
	if (nids == 0)
		return;

	memset(widths, 0, sizeof(widths));
	for (c = 0; c < ncols; c++)
		widths[c] = strlen(g_cols[cols[c]].name);

	for (i = 0; i < nids; i++) {
		for (c = 0; c < ncols; c++) {
			size_t len;
			zram_get_cell(ids[i], cols[c], o->in_bytes, cell, sizeof(cell));
			len = strlen(cell);
			if (len > widths[c])
				widths[c] = len;
		}
	}

	if (!o->no_headings) {
		for (c = 0; c < ncols; c++) {
			const char *hdr = g_cols[cols[c]].name;
			if (o->raw)
				printf("%s%s", c ? " " : "", hdr);
			else if (c + 1 == ncols && !g_cols[cols[c]].right_align)
				printf("%s%s", c ? " " : "", hdr);
			else if (g_cols[cols[c]].right_align)
				printf("%s%*s", c ? " " : "", (int)widths[c], hdr);
			else
				printf("%s%-*s", c ? " " : "", (int)widths[c], hdr);
		}
		fputc('\n', stdout);
	}

	for (i = 0; i < nids; i++) {
		for (c = 0; c < ncols; c++) {
			zram_get_cell(ids[i], cols[c], o->in_bytes, cell, sizeof(cell));
			if (o->raw)
				printf("%s%s", c ? " " : "", cell);
			else if (c + 1 == ncols && !g_cols[cols[c]].right_align)
				printf("%s%s", c ? " " : "", cell);
			else if (g_cols[cols[c]].right_align)
				printf("%s%*s", c ? " " : "", (int)widths[c], cell);
			else
				printf("%s%-*s", c ? " " : "", (int)widths[c], cell);
		}
		fputc('\n', stdout);
	}
}

static void zram_print_stats(int id, bool in_bytes)
{
	struct zram_mm_stat mm;
	char buf[512], b1[64], b2[64], b3[64], b4[64], b5[64];
	char algo[64], mnt[128];

	zram_read_mm_stat(id, &mm);
	zram_get_active_algo(id, algo, sizeof(algo));
	zram_get_mountpoint(id, mnt, sizeof(mnt));
	zram_fmt_size(b1, sizeof(b1), mm.orig_data_size, in_bytes);
	zram_fmt_size(b2, sizeof(b2), mm.compr_data_size, in_bytes);
	zram_fmt_size(b3, sizeof(b3), mm.mem_used_total, in_bytes);
	zram_fmt_size(b4, sizeof(b4), mm.mem_limit, in_bytes);
	zram_fmt_size(b5, sizeof(b5), mm.mem_used_max, in_bytes);

	printf("%s%d (algorithm: %s%s%s)\n", ZRAM_DEV_PREFIX, id, algo,
	       mnt[0] ? ", " : "", mnt);
	printf("  orig_data_size:   %s\n", b1);
	printf("  compr_data_size:  %s\n", b2);
	printf("  mem_used_total:   %s\n", b3);
	printf("  mem_limit:        %s\n", b4);
	printf("  mem_used_max:     %s\n", b5);
	printf("  same_pages:       %llu\n", mm.same_pages);
	printf("  pages_compacted:  %llu\n", mm.pages_compacted);
	printf("  huge_pages:       %llu\n", mm.huge_pages);
	printf("  huge_pages_since: %llu\n", mm.huge_pages_since);
	if (mm.mem_used_total > 0)
		printf("  comp_ratio:       %.4f\n",
		       (double)mm.orig_data_size / (double)mm.mem_used_total);
	if (zram_read_sysfs(id, "io_stat", buf, sizeof(buf)))
		printf("  io_stat:          %s\n", buf);
	if (zram_read_sysfs(id, "bd_stat", buf, sizeof(buf)))
		printf("  bd_stat:          %s\n", buf);
}

static int zram_configure_device(int id, const struct zram_opts *o)
{
	char numbuf[64];
	int ret = 0;

	/* Kernel requires reset-state attributes (streams, algo, params, backing_dev)
	 * to be configured before setting disksize. */
	if (o->streams > 0) {
		snprintf(numbuf, sizeof(numbuf), "%d", o->streams);
		if (zram_write_sysfs(id, "max_comp_streams", numbuf) != 0)
			ret = -1;
	}
	if (o->algorithm) {
		if (zram_write_sysfs(id, "comp_algorithm", o->algorithm) != 0)
			ret = -1;
	}
	if (o->algo_params) {
		if (zram_write_sysfs(id, "algorithm_params", o->algo_params) != 0)
			ret = -1;
	}
	if (o->recomp_algo) {
		if (zram_write_sysfs(id, "recomp_algorithm", o->recomp_algo) != 0)
			ret = -1;
	}
	if (o->backing_dev) {
		if (zram_write_sysfs(id, "backing_dev", o->backing_dev) != 0)
			ret = -1;
	}
	if (o->has_size) {
		snprintf(numbuf, sizeof(numbuf), "%llu", o->disksize);
		if (zram_write_sysfs(id, "disksize", numbuf) != 0)
			return -1;
	}
	if (o->has_mem_limit) {
		snprintf(numbuf, sizeof(numbuf), "%llu", o->mem_limit);
		if (zram_write_sysfs(id, "mem_limit", numbuf) != 0)
			ret = -1;
	}
	if (o->reset_mem_used) {
		if (zram_write_sysfs(id, "mem_used_max", "0") != 0)
			ret = -1;
	}
	if (o->has_wb_limit) {
		/* Kernel attribute is in 4KB units; stored value is bytes. */
		snprintf(numbuf, sizeof(numbuf), "%llu", o->wb_limit / 4096ULL);
		if (zram_write_sysfs(id, "writeback_limit", numbuf) != 0)
			ret = -1;
		if (zram_write_sysfs(id, "writeback_limit_enable", "1") != 0)
			ret = -1;
	}
	if (o->has_wb_enable) {
		if (zram_write_sysfs(id, "writeback_limit_enable", o->wb_enable ? "1" : "0") != 0)
			ret = -1;
	}
	if (o->idle_spec) {
		if (zram_write_sysfs(id, "idle", o->idle_spec) != 0)
			ret = -1;
	}
	if (o->wb_type) {
		if (zram_write_sysfs(id, "writeback", o->wb_type) != 0)
			ret = -1;
	}
	if (o->recompress_spec) {
		if (zram_write_sysfs(id, "recompress", o->recompress_spec) != 0)
			ret = -1;
	}
	if (o->compact) {
		if (zram_write_sysfs(id, "compact", "1") != 0)
			ret = -1;
	}
	if (o->do_swap) {
		if (zram_mkswap_and_on(id, o->swap_prio) != 0)
			ret = -1;
	}
	return ret;
}

/* ---- Helpers for --json, --check, --watch, --config, and --count ---- */

static void zram_json_escape(const char *s)
{
	fputc('"', stdout);
	for (; s && *s; s++) {
		unsigned char c = (unsigned char)*s;
		switch (c) {
		case '"':  fputs("\\\"", stdout); break;
		case '\\': fputs("\\\\", stdout); break;
		case '\n': fputs("\\n", stdout); break;
		case '\r': fputs("\\r", stdout); break;
		case '\t': fputs("\\t", stdout); break;
		default:
			if (c < 0x20)
				printf("\\u%04x", c);
			else
				fputc(c, stdout);
		}
	}
	fputc('"', stdout);
}

static bool zram_path_exists(const char *path)
{
	struct stat sb;
	return stat(path, &sb) == 0;
}

static bool zram_attr_exists(int id, const char *attr)
{
	char path[256];
	snprintf(path, sizeof(path), "%s/zram%d/%s", ZRAM_SYSFS_ROOT, id, attr);
	return zram_path_exists(path);
}

static bool zram_algo_supported(const char *algos, const char *target)
{
	char copy[512];
	char *tok = copy;
	if (!algos || !*algos)
		return false;
	snprintf(copy, sizeof(copy), "%.*s", (int)(sizeof(copy) - 1), algos);
	while (*tok) {
		char *sp;
		while (*tok == ' ' || *tok == '\t') tok++;
		if (!*tok) break;
		sp = tok;
		while (*sp && *sp != ' ' && *sp != '\t') sp++;
		if (*sp) *sp++ = '\0';
		if (*tok == '[') {
			size_t len = strlen(tok + 1);
			if (len > 0 && tok[len] == ']')
				tok[len] = '\0';
			tok++;
		}
		if (strcmp(tok, target) == 0)
			return true;
		tok = sp;
	}
	return false;
}

static void zram_print_check(bool as_json)
{
	static const char *const attrs[] = {
		"disksize", "comp_algorithm", "algorithm_params",
		"max_comp_streams", "mem_limit", "mem_used_max",
		"backing_dev", "writeback", "writeback_limit",
		"writeback_limit_enable", "recomp_algorithm", "recompress",
		"compact", "idle", "mm_stat", "io_stat", "bd_stat", "reset", NULL
	};
	static const char *const check_algos[] = {
		"lz4", "zstd", "lzo-rle", "lzo", "deflate", "842", NULL
	};
	int ids[64];
	size_t n = zram_list_devices(ids, 64);
	int tid = (n > 0) ? ids[0] : -1;
	bool has_hot_add = zram_path_exists(ZRAM_CONTROL_DIR "/hot_add");
	bool has_hot_rm  = zram_path_exists(ZRAM_CONTROL_DIR "/hot_remove");
	char algos_buf[512];
	int i;

	algos_buf[0] = '\0';
	if (tid >= 0)
		zram_read_sysfs(tid, "comp_algorithm", algos_buf, sizeof(algos_buf));

	if (as_json) {
		printf("{\n  \"devices_present\": %zu,\n", n);
		printf("  \"probe_device\": ");
		if (tid >= 0) {
			char dev[64];
			snprintf(dev, sizeof(dev), "%s%d", ZRAM_DEV_PREFIX, tid);
			zram_json_escape(dev);
		} else {
			fputs("null", stdout);
		}
		printf(",\n  \"hot_add\": %s,\n  \"hot_remove\": %s,\n",
		       has_hot_add ? "true" : "false", has_hot_rm ? "true" : "false");
		fputs("  \"sysfs_attrs\": {", stdout);
		for (i = 0; attrs[i]; i++)
			printf("%s\"%s\": %s", i ? ", " : "", attrs[i],
			       (tid >= 0 && zram_attr_exists(tid, attrs[i])) ? "true" : "false");
		fputs("},\n  \"algorithms\": {", stdout);
		for (i = 0; check_algos[i]; i++)
			printf("%s\"%s\": %s", i ? ", " : "", check_algos[i],
			       zram_algo_supported(algos_buf, check_algos[i]) ? "true" : "false");
		fputs("},\n  \"raw_comp_algorithm\": ", stdout);
		zram_json_escape(algos_buf);
		fputs("\n}\n", stdout);
		return;
	}

	printf("Kernel zram feature check\n");
	printf("  devices_present:  %zu", n);
	if (tid >= 0)
		printf(" (probing %s%d)", ZRAM_DEV_PREFIX, tid);
	fputc('\n', stdout);
	printf("  hot_add:          %s\n", has_hot_add ? "yes" : "no");
	printf("  hot_remove:       %s\n", has_hot_rm ? "yes" : "no");
	if (tid >= 0) {
		printf("  sysfs attributes:\n");
		for (i = 0; attrs[i]; i++)
			printf("    %-24s %s\n", attrs[i],
			       zram_attr_exists(tid, attrs[i]) ? "yes" : "no");
		printf("  algorithms:\n");
		for (i = 0; check_algos[i]; i++)
			printf("    %-12s %s\n", check_algos[i],
			       zram_algo_supported(algos_buf, check_algos[i]) ? "yes" : "no");
		if (algos_buf[0])
			printf("  raw comp_algorithm: %s\n", algos_buf);
	}
	printf("  sysctls:\n");
	for (i = 0; g_vm_sysctls[i]; i++) {
		char p[256], v[64];
		zram_sysctl_to_path(g_vm_sysctls[i], p, sizeof(p));
		printf("    %-28s %s\n", g_vm_sysctls[i],
		       zram_read_file(p, v, sizeof(v)) ? v : "<unavailable>");
	}
}

static void zram_print_json(const int *ids, size_t nids)
{
	size_t i;
	int k;

	fputs("{\n  \"devices\": [\n", stdout);
	for (i = 0; i < nids; i++) {
		int id = ids[i];
		struct zram_mm_stat mm;
		char buf[256], algo[64], mnt[128], bdev[128], dev[64];
		unsigned long long disksize = 0, wb_lim = 0, wb_en = 0;
		unsigned long long io_fail_r = 0, io_fail_w = 0, io_inval = 0, io_notify = 0;
		unsigned long long bd_cnt = 0, bd_rd = 0, bd_wr = 0;
		int streams = 0;
		double ratio = 0.0;

		snprintf(dev, sizeof(dev), "%s%d", ZRAM_DEV_PREFIX, id);
		if (zram_read_sysfs(id, "disksize", buf, sizeof(buf)))
			disksize = strtoull(buf, NULL, 10);
		if (zram_read_sysfs(id, "max_comp_streams", buf, sizeof(buf)))
			streams = atoi(buf);
		zram_get_active_algo(id, algo, sizeof(algo));
		zram_get_mountpoint(id, mnt, sizeof(mnt));
		if (!zram_read_sysfs(id, "backing_dev", bdev, sizeof(bdev)))
			memcpy(bdev, "none", 5);
		if (zram_read_sysfs(id, "writeback_limit", buf, sizeof(buf)))
			wb_lim = strtoull(buf, NULL, 10) * 4096ULL;
		if (zram_read_sysfs(id, "writeback_limit_enable", buf, sizeof(buf)))
			wb_en = strtoull(buf, NULL, 10);
		zram_read_mm_stat(id, &mm);
		if (mm.mem_used_total > 0)
			ratio = (double)mm.orig_data_size / (double)mm.mem_used_total;
		if (zram_read_sysfs(id, "io_stat", buf, sizeof(buf)))
			sscanf(buf, "%llu %llu %llu %llu", &io_fail_r, &io_fail_w, &io_inval, &io_notify);
		if (zram_read_sysfs(id, "bd_stat", buf, sizeof(buf)))
			sscanf(buf, "%llu %llu %llu", &bd_cnt, &bd_rd, &bd_wr);

		fputs("    {\n      \"name\": ", stdout);
		zram_json_escape(dev);
		printf(",\n      \"id\": %d", id);
		printf(",\n      \"disksize\": %llu", disksize);
		fputs(",\n      \"algorithm\": ", stdout);
		zram_json_escape(algo);
		printf(",\n      \"streams\": %d", streams);
		fputs(",\n      \"mountpoint\": ", stdout);
		zram_json_escape(mnt);
		fputs(",\n      \"backing_dev\": ", stdout);
		zram_json_escape(bdev);
		printf(",\n      \"comp_ratio\": %.4f", ratio);
		printf(",\n      \"writeback_limit\": %llu", wb_lim);
		printf(",\n      \"writeback_limit_enable\": %s", wb_en ? "true" : "false");
		printf(",\n      \"mm_stat\": {\"orig_data_size\": %llu, \"compr_data_size\": %llu, \"mem_used_total\": %llu, \"mem_limit\": %llu, \"mem_used_max\": %llu, \"same_pages\": %llu, \"pages_compacted\": %llu, \"huge_pages\": %llu, \"huge_pages_since\": %llu}",
		       mm.orig_data_size, mm.compr_data_size, mm.mem_used_total,
		       mm.mem_limit, mm.mem_used_max, mm.same_pages,
		       mm.pages_compacted, mm.huge_pages, mm.huge_pages_since);
		printf(",\n      \"io_stat\": {\"failed_reads\": %llu, \"failed_writes\": %llu, \"invalid_io\": %llu, \"notify_free\": %llu}",
		       io_fail_r, io_fail_w, io_inval, io_notify);
		printf(",\n      \"bd_stat\": {\"bd_count\": %llu, \"bd_reads\": %llu, \"bd_writes\": %llu}",
		       bd_cnt, bd_rd, bd_wr);
		printf("\n    }%s\n", (i + 1 < nids) ? "," : "");
	}
	fputs("  ],\n  \"sysctls\": {\n", stdout);
	for (k = 0; g_vm_sysctls[k]; k++) {
		char path[256], val[128];
		zram_sysctl_to_path(g_vm_sysctls[k], path, sizeof(path));
		printf("    \"%s\": ", g_vm_sysctls[k]);
		if (zram_read_file(path, val, sizeof(val)))
			zram_json_escape(val);
		else
			fputs("null", stdout);
		printf("%s\n", g_vm_sysctls[k + 1] ? "," : "");
	}
	fputs("  }\n}\n", stdout);
}

static void zram_read_vmstat_swap(unsigned long long *pswpin, unsigned long long *pswpout)
{
	FILE *fp = fopen("/proc/vmstat", "r");
	char line[256];
	*pswpin = 0;
	*pswpout = 0;
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		if (sscanf(line, "pswpin %llu", pswpin) == 1) continue;
		if (sscanf(line, "pswpout %llu", pswpout) == 1) continue;
	}
	fclose(fp);
}

static void zram_sleep_sec(double sec)
{
	struct timespec req, rem;
	if (sec <= 0.0)
		return;
	req.tv_sec = (time_t)sec;
	req.tv_nsec = (long)((sec - (double)req.tv_sec) * 1e9);
	if (req.tv_nsec < 0) req.tv_nsec = 0;
	if (req.tv_nsec >= 1000000000L) {
		req.tv_sec++;
		req.tv_nsec -= 1000000000L;
	}
	while (nanosleep(&req, &rem) < 0 && errno == EINTR && !g_zram_stop)
		req = rem;
}

struct zram_watch_prev {
	int id;
	unsigned long long bd_rd;
	unsigned long long bd_wr;
	unsigned long long notify_free;
	unsigned long long orig;
};

static void zram_run_watch(const struct zram_opts *o, const int *filter_ids, size_t nfilter)
{
	struct zram_watch_prev prev[64];
	size_t nprev = 0;
	unsigned long long prev_in = 0, prev_out = 0;
	bool first = true;
	double interval = (o->watch_sec >= 0.1) ? o->watch_sec : 1.0;

	g_zram_stop = 0;
	signal(SIGINT, zram_sig_handler);
	signal(SIGTERM, zram_sig_handler);

	while (!g_zram_stop) {
		int ids[64];
		size_t n, i, j;
		unsigned long long cur_in = 0, cur_out = 0;
		unsigned long long d_in = 0, d_out = 0;

		if (nfilter > 0) {
			n = (nfilter < 64) ? nfilter : 64;
			memcpy(ids, filter_ids, n * sizeof(int));
		} else {
			n = zram_list_devices(ids, 64);
		}
		zram_read_vmstat_swap(&cur_in, &cur_out);
		if (!first) {
			d_in  = (cur_in  >= prev_in)  ? (cur_in  - prev_in)  : 0;
			d_out = (cur_out >= prev_out) ? (cur_out - prev_out) : 0;
		}
		prev_in = cur_in;
		prev_out = cur_out;

		if (isatty(STDOUT_FILENO))
			fputs("\033[H\033[2J", stdout);
		printf("zram watch (every %.1fs) | swap I/O delta: in=%llu pg  out=%llu pg\n",
		       interval, d_in, d_out);
		printf("%-10s %-8s %8s %8s %8s %7s %9s %9s %9s\n",
		       "NAME", "ALGO", "DATA", "COMPR", "TOTAL", "RATIO",
		       "dDATA", "dWB-RD", "dWB-WR");

		for (i = 0; i < n; i++) {
			int id = ids[i];
			struct zram_mm_stat mm;
			char buf[256], algo[32], b_data[24], b_cmp[24], b_tot[24];
			unsigned long long bd_cnt = 0, bd_rd = 0, bd_wr = 0;
			unsigned long long f1 = 0, f2 = 0, f3 = 0, nf = 0;
			long long d_data = 0;
			unsigned long long d_rd = 0, d_wr = 0;
			double ratio = 0.0;
			size_t pi = nprev;

			zram_read_mm_stat(id, &mm);
			zram_get_active_algo(id, algo, sizeof(algo));
			if (zram_read_sysfs(id, "bd_stat", buf, sizeof(buf)))
				sscanf(buf, "%llu %llu %llu", &bd_cnt, &bd_rd, &bd_wr);
			if (zram_read_sysfs(id, "io_stat", buf, sizeof(buf)))
				sscanf(buf, "%llu %llu %llu %llu", &f1, &f2, &f3, &nf);

			for (j = 0; j < nprev; j++) {
				if (prev[j].id == id) { pi = j; break; }
			}
			if (pi < nprev && !first) {
				d_data = (long long)mm.orig_data_size - (long long)prev[pi].orig;
				d_rd   = (bd_rd >= prev[pi].bd_rd) ? (bd_rd - prev[pi].bd_rd) : 0;
				d_wr   = (bd_wr >= prev[pi].bd_wr) ? (bd_wr - prev[pi].bd_wr) : 0;
			}
			if (pi == nprev && nprev < 64) {
				prev[nprev].id = id;
				nprev++;
			}
			if (pi < 64) {
				prev[pi].bd_rd = bd_rd;
				prev[pi].bd_wr = bd_wr;
				prev[pi].notify_free = nf;
				prev[pi].orig = mm.orig_data_size;
			}
			if (mm.mem_used_total > 0)
				ratio = (double)mm.orig_data_size / (double)mm.mem_used_total;

			zram_fmt_size(b_data, sizeof(b_data), mm.orig_data_size, o->in_bytes);
			zram_fmt_size(b_cmp,  sizeof(b_cmp),  mm.compr_data_size, o->in_bytes);
			zram_fmt_size(b_tot,  sizeof(b_tot),  mm.mem_used_total, o->in_bytes);
			printf("/dev/zram%-1d %-8.8s %8s %8s %8s %6.2fx %+8lldK %8lluP %8lluP\n",
			       id, algo, b_data, b_cmp, b_tot, ratio,
			       d_data / 1024LL, d_rd, d_wr);
		}
		fflush(stdout);
		first = false;
		if (g_zram_stop)
			break;
		zram_sleep_sec(interval);
	}
}

static char *zram_trim(char *s)
{
	size_t n;
	while (*s == ' ' || *s == '\t') s++;
	n = strlen(s);
	while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t'))
		s[--n] = '\0';
	return s;
}

/* Load declarative profile file (key=value, # comments, optional [sysctl] section). */
static int zram_load_config(const char *path, struct zram_opts *o, bool *has_action,
			    char **owned_bufs, size_t *nowned, size_t max_owned)
{
	FILE *fp = fopen(path, "r");
	char line[512];
	bool in_sysctl = false;
	int lineno = 0;

	if (!fp) {
		bb_perror_msg("%s", path);
		return -1;
	}
	while (fgets(line, sizeof(line), fp)) {
		char *s, *eq, *key, *val, *vdup;
		lineno++;
		s = zram_trim(line);
		if (*s == '\0' || *s == '#' || *s == ';')
			continue;
		if (*s == '[') {
			in_sysctl = (strncasecmp(s, "[sysctl]", 8) == 0);
			continue;
		}
		eq = strchr(s, '=');
		if (!eq) {
			bb_error_msg("%s:%d: expected key=value", path, lineno);
			fclose(fp);
			return -1;
		}
		*eq = '\0';
		key = zram_trim(s);
		val = zram_trim(eq + 1);
		if (*nowned >= max_owned) {
			bb_error_msg("%s: too many config entries", path);
			fclose(fp);
			return -1;
		}
		vdup = strdup(val);
		if (!vdup) abort();
		owned_bufs[(*nowned)++] = vdup;

		if (in_sysctl || strncmp(key, "sysctl.", 7) == 0 || strncmp(key, "vm.", 3) == 0) {
			const char *sk = (strncmp(key, "sysctl.", 7) == 0) ? (key + 7) : key;
			size_t kvlen = strlen(sk) + 1 + strlen(vdup) + 1;
			if (*nowned < max_owned && o->nsysctls < ZRAM_MAX_SYSCTLS) {
				char *kv = calloc(1, kvlen);
				if (!kv) abort();
				snprintf(kv, kvlen, "%s=%s", sk, vdup);
				owned_bufs[(*nowned)++] = kv;
				o->sysctls[o->nsysctls++] = kv;
			}
		} else if (strcmp(key, "size") == 0 || strcmp(key, "disksize") == 0) {
			if (zram_parse_size(vdup, &o->disksize) != 0) {
				bb_error_msg("%s:%d: invalid size '%s'", path, lineno, vdup);
				fclose(fp);
				return -1;
			}
			o->has_size = true;
			*has_action = true;
		} else if (strcmp(key, "algorithm") == 0 || strcmp(key, "algo") == 0) {
			o->algorithm = vdup; *has_action = true;
		} else if (strcmp(key, "algorithm_params") == 0) {
			o->algo_params = vdup; *has_action = true;
		} else if (strcmp(key, "streams") == 0) {
			o->streams = atoi(vdup); *has_action = true;
		} else if (strcmp(key, "mem_limit") == 0) {
			if (zram_parse_size(vdup, &o->mem_limit) != 0) {
				bb_error_msg("%s:%d: invalid mem_limit '%s'", path, lineno, vdup);
				fclose(fp);
				return -1;
			}
			o->has_mem_limit = true; *has_action = true;
		} else if (strcmp(key, "backing_dev") == 0) {
			o->backing_dev = vdup; *has_action = true;
		} else if (strcmp(key, "recomp_algo") == 0 || strcmp(key, "recomp_algorithm") == 0) {
			o->recomp_algo = vdup; *has_action = true;
		} else if (strcmp(key, "wb_limit") == 0 || strcmp(key, "writeback_limit") == 0) {
			if (zram_parse_wb_limit(vdup, &o->wb_limit) != 0) {
				bb_error_msg("%s:%d: invalid wb_limit '%s'", path, lineno, vdup);
				fclose(fp);
				return -1;
			}
			o->has_wb_limit = true; *has_action = true;
		} else if (strcmp(key, "wb_limit_enable") == 0) {
			o->wb_enable = atoi(vdup) ? 1 : 0;
			o->has_wb_enable = true; *has_action = true;
		} else if (strcmp(key, "swap") == 0) {
			o->do_swap = (strcmp(vdup, "1") == 0 || strcasecmp(vdup, "true") == 0 ||
				      strcasecmp(vdup, "yes") == 0);
			if (o->do_swap) *has_action = true;
		} else if (strcmp(key, "priority") == 0) {
			o->swap_prio = atoi(vdup);
		} else if (strcmp(key, "preset") == 0) {
			o->preset = vdup;
		} else if (strcmp(key, "count") == 0) {
			o->count = atoi(vdup);
			if (o->count > 0) *has_action = true;
		} else if (strcmp(key, "device") == 0) {
			o->config_dev = vdup; *has_action = true;
		} else if (strcmp(key, "compact") == 0) {
			o->compact = (strcmp(vdup, "1") == 0 || strcasecmp(vdup, "true") == 0);
			if (o->compact) *has_action = true;
		} else if (strcmp(key, "idle") == 0) {
			o->idle_spec = vdup; *has_action = true;
		} else if (strcmp(key, "writeback") == 0) {
			o->wb_type = vdup; *has_action = true;
		} else if (strcmp(key, "recompress") == 0) {
			o->recompress_spec = vdup; *has_action = true;
		}
	}
	fclose(fp);
	return 0;
}

int zramctl_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int zramctl_main(int argc, char **argv)
{
	enum {
		OPT_ADD = 256,
		OPT_REMOVE,
		OPT_SWAP,
		OPT_PRIORITY,
		OPT_SWAPOFF,
		OPT_MEM_LIMIT,
		OPT_RESET_MEM_USED,
		OPT_BACKING_DEV,
		OPT_RECOMP_ALGO,
		OPT_WB_LIMIT,
		OPT_WB_LIMIT_EN,
		OPT_COMPACT,
		OPT_IDLE,
		OPT_WRITEBACK,
		OPT_RECOMPRESS,
		OPT_SYSCTL,
		OPT_SHOW_SYSCTL,
		OPT_PRESET,
		OPT_RAW,
		OPT_OUTPUT_ALL,
		OPT_LIST_ALGOS,
		OPT_STATS,
		OPT_WATCH,
		OPT_JSON,
		OPT_CHECK,
		OPT_CONFIG,
		OPT_COUNT,
	};
	static const struct option longopts[] = {
		{ "find",                 no_argument,       NULL, 'f' },
		{ "add",                  no_argument,       NULL, OPT_ADD },
		{ "reset",                no_argument,       NULL, 'r' },
		{ "remove",               no_argument,       NULL, OPT_REMOVE },
		{ "swap",                 no_argument,       NULL, OPT_SWAP },
		{ "priority",             required_argument, NULL, OPT_PRIORITY },
		{ "swapoff",              no_argument,       NULL, OPT_SWAPOFF },
		{ "size",                 required_argument, NULL, 's' },
		{ "algorithm",            required_argument, NULL, 'a' },
		{ "algorithm-params",     required_argument, NULL, 'p' },
		{ "streams",              required_argument, NULL, 't' },
		{ "mem-limit",            required_argument, NULL, OPT_MEM_LIMIT },
		{ "reset-mem-used",       no_argument,       NULL, OPT_RESET_MEM_USED },
		{ "backing-dev",          required_argument, NULL, OPT_BACKING_DEV },
		{ "recomp-algo",          required_argument, NULL, OPT_RECOMP_ALGO },
		{ "wb-limit",             required_argument, NULL, OPT_WB_LIMIT },
		{ "wb-limit-enable",      required_argument, NULL, OPT_WB_LIMIT_EN },
		{ "compact",              no_argument,       NULL, OPT_COMPACT },
		{ "idle",                 required_argument, NULL, OPT_IDLE },
		{ "writeback",            required_argument, NULL, OPT_WRITEBACK },
		{ "recompress",           required_argument, NULL, OPT_RECOMPRESS },
		{ "sysctl",               required_argument, NULL, OPT_SYSCTL },
		{ "show-sysctl",          no_argument,       NULL, OPT_SHOW_SYSCTL },
		{ "preset",               required_argument, NULL, OPT_PRESET },
		{ "bytes",                no_argument,       NULL, 'b' },
		{ "noheadings",           no_argument,       NULL, 'n' },
		{ "raw",                  no_argument,       NULL, OPT_RAW },
		{ "output",               required_argument, NULL, 'o' },
		{ "output-all",           no_argument,       NULL, OPT_OUTPUT_ALL },
		{ "list-algos",           no_argument,       NULL, OPT_LIST_ALGOS },
		{ "stats",                no_argument,       NULL, OPT_STATS },
		{ "watch",                optional_argument, NULL, OPT_WATCH },
		{ "json",                 no_argument,       NULL, OPT_JSON },
		{ "check",                no_argument,       NULL, OPT_CHECK },
		{ "config",               required_argument, NULL, OPT_CONFIG },
		{ "count",                required_argument, NULL, OPT_COUNT },
		{ "help",                 no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct zram_opts o;
	int opt, ret = 0, id = -1;
	bool has_action = false;
	char *owned_bufs[128];
	size_t nowned = 0;
	size_t i;

	memset(&o, 0, sizeof(o));
	o.swap_prio = 100;
	o.watch_sec = 1.0;

	optind = 1;
	while ((opt = getopt_long(argc, argv, "frs:a:p:t:bno:h", longopts, NULL)) != -1) {
		switch (opt) {
		case 'f': o.find_free = true; has_action = true; break;
		case OPT_ADD: o.add_dev = true; has_action = true; break;
		case 'r': o.reset = true; has_action = true; break;
		case OPT_REMOVE: o.remove_dev = true; has_action = true; break;
		case OPT_SWAP: o.do_swap = true; has_action = true; break;
		case OPT_PRIORITY: o.swap_prio = atoi(optarg); break;
		case OPT_SWAPOFF: o.do_swapoff = true; has_action = true; break;
		case 's':
			o.size_str = optarg;
			if (zram_parse_size(optarg, &o.disksize) != 0) {
				bb_error_msg("invalid size: %s", optarg);
				return 1;
			}
			o.has_size = true;
			has_action = true;
			break;
		case 'a': o.algorithm = optarg; has_action = true; break;
		case 'p': o.algo_params = optarg; has_action = true; break;
		case 't': o.streams = atoi(optarg); has_action = true; break;
		case OPT_MEM_LIMIT:
			if (zram_parse_size(optarg, &o.mem_limit) != 0) {
				bb_error_msg("invalid mem-limit: %s", optarg);
				return 1;
			}
			o.has_mem_limit = true;
			has_action = true;
			break;
		case OPT_RESET_MEM_USED: o.reset_mem_used = true; has_action = true; break;
		case OPT_BACKING_DEV: o.backing_dev = optarg; has_action = true; break;
		case OPT_RECOMP_ALGO: o.recomp_algo = optarg; has_action = true; break;
		case OPT_WB_LIMIT:
			if (zram_parse_wb_limit(optarg, &o.wb_limit) != 0) {
				bb_error_msg("invalid wb-limit: %s", optarg);
				return 1;
			}
			o.has_wb_limit = true;
			has_action = true;
			break;
		case OPT_WB_LIMIT_EN:
			o.wb_enable = atoi(optarg) ? 1 : 0;
			o.has_wb_enable = true;
			has_action = true;
			break;
		case OPT_COMPACT: o.compact = true; has_action = true; break;
		case OPT_IDLE: o.idle_spec = optarg; has_action = true; break;
		case OPT_WRITEBACK: o.wb_type = optarg; has_action = true; break;
		case OPT_RECOMPRESS: o.recompress_spec = optarg; has_action = true; break;
		case OPT_SYSCTL:
			if (o.nsysctls < ZRAM_MAX_SYSCTLS)
				o.sysctls[o.nsysctls++] = optarg;
			break;
		case OPT_SHOW_SYSCTL: o.show_sysctl = true; break;
		case OPT_PRESET: o.preset = optarg; break;
		case 'b': o.in_bytes = true; break;
		case 'n': o.no_headings = true; break;
		case OPT_RAW: o.raw = true; break;
		case 'o': o.output_list = optarg; break;
		case OPT_OUTPUT_ALL: o.output_all = true; break;
		case OPT_LIST_ALGOS: o.list_algos = true; break;
		case OPT_STATS: o.stats = true; break;
		case OPT_WATCH:
			o.watch = true;
			if (optarg) {
				if (zram_parse_watch_sec(optarg, &o.watch_sec) != 0) {
					bb_error_msg("invalid --watch interval: %s", optarg);
					return 1;
				}
			}
			break;
		case OPT_JSON: o.json = true; break;
		case OPT_CHECK: o.check = true; break;
		case OPT_CONFIG: o.config_file = optarg; break;
		case OPT_COUNT:
			o.count = atoi(optarg);
			if (o.count < 1) {
				bb_error_msg("invalid --count: %s", optarg);
				return 1;
			}
			has_action = true;
			break;
		case 'h':
		default:
			bb_show_usage();
		}
	}

	argc -= optind;
	argv += optind;

	/* Load declarative boot profile before applying sysctls/actions. */
	if (o.config_file) {
		if (zram_load_config(o.config_file, &o, &has_action, owned_bufs, &nowned, 128) != 0) {
			ret = 1;
			goto done;
		}
	}

	/* Optional --watch argument does not consume a following positional on
	 * getopt_long(optional_argument), so accept "zramctl --watch 2 zram0".
	 * Numeric-leading positionals are the interval; use zramN/DEV for a
	 * bare device id when both forms could apply. */
	if (o.watch && argc >= 1 && argv[0][0] >= '0' && argv[0][0] <= '9') {
		if (zram_parse_watch_sec(argv[0], &o.watch_sec) != 0) {
			bb_error_msg("invalid --watch interval: %s", argv[0]);
			return 1;
		}
		argc--;
		argv++;
	}

	/* Kernel feature check mode. */
	if (o.check) {
		zram_print_check(o.json);
		goto done;
	}

	/* Apply preset and explicit --sysctl parameters first. */
	if (o.preset && zram_apply_preset(o.preset) != 0)
		ret = 1;
	for (i = 0; i < o.nsysctls; i++) {
		char *eq = strchr(o.sysctls[i], '=');
		if (!eq) {
			bb_error_msg("invalid sysctl syntax (expected KEY=VAL): %s", o.sysctls[i]);
			ret = 1;
			continue;
		}
		*eq = '\0';
		if (zram_set_sysctl(o.sysctls[i], eq + 1) != 0)
			ret = 1;
		*eq = '=';
	}
	if (o.show_sysctl) {
		zram_show_sysctls();
		if (!has_action && !o.list_algos && !o.stats && !o.json && !o.watch && argc == 0 && !o.output_list && !o.output_all)
			goto done;
	}

	/* List available compression algorithms. */
	if (o.list_algos) {
		int ids[64];
		char buf[512];
		int tid = (argc > 0) ? zram_parse_dev_id(argv[0]) : -1;
		if (tid < 0) {
			size_t n = zram_list_devices(ids, 64);
			tid = (n > 0) ? ids[0] : 0;
		}
		if (zram_read_sysfs(tid, "comp_algorithm", buf, sizeof(buf))) {
			printf("%s\n", buf);
			goto done;
		}
		bb_error_msg("cannot read comp_algorithm for zram%d", tid);
		ret = 1;
		goto done;
	}

	/* Reset and/or remove device(s). */
	if (o.reset || o.remove_dev) {
		if (argc < 1) {
			bb_error_msg("specify zram device(s) to %s", o.remove_dev ? "remove" : "reset");
			ret = 1;
			goto done;
		}
		for (i = 0; i < (size_t)argc; i++) {
			id = zram_parse_dev_id(argv[i]);
			if (id < 0) {
				bb_error_msg("invalid zram device: %s", argv[i]);
				ret = 1;
				continue;
			}
			if (o.do_swapoff && zram_do_swapoff(id) != 0)
				ret = 1;
			if (zram_write_sysfs(id, "reset", "1") != 0) {
				ret = 1;
				continue;
			}
			if (o.remove_dev && zram_hot_remove(id) != 0)
				ret = 1;
		}
		goto done;
	}

	/* Multi-device creation/configuration (--count N, splits size across N devices). */
	if (o.count > 0) {
		struct zram_opts per = o;
		int k;
		if (per.has_size)
			per.disksize = (o.disksize / (unsigned long long)o.count) & ~4095ULL;
		if (per.has_mem_limit && o.mem_limit > 0)
			per.mem_limit = (o.mem_limit / (unsigned long long)o.count) & ~4095ULL;
		if (per.has_wb_limit && o.wb_limit > 0)
			per.wb_limit = (o.wb_limit / (unsigned long long)o.count) & ~4095ULL;
		for (k = 0; k < o.count; k++) {
			id = o.add_dev ? zram_hot_add() : zram_find_free_device();
			if (id < 0) {
				ret = 1;
				goto done;
			}
			if (zram_configure_device(id, &per) != 0)
				ret = 1;
			printf("%s%d\n", ZRAM_DEV_PREFIX, id);
		}
		goto done;
	}

	/* Standalone --add or --find (optionally with configuration). */
	if (o.add_dev || o.find_free) {
		id = o.add_dev ? zram_hot_add() : zram_find_free_device();
		if (id < 0) {
			ret = 1;
			goto done;
		}
		if (has_action && (o.has_size || o.algorithm || o.algo_params || o.streams > 0 ||
				   o.has_mem_limit || o.backing_dev || o.recomp_algo ||
				   o.has_wb_limit || o.has_wb_enable || o.idle_spec ||
				   o.wb_type || o.recompress_spec || o.compact || o.do_swap ||
				   o.reset_mem_used)) {
			if (zram_configure_device(id, &o) != 0)
				ret = 1;
		}
		printf("%s%d\n", ZRAM_DEV_PREFIX, id);
		goto done;
	}

	/* Explicit device argument (or config device) with configuration/runtime control. */
	if (has_action) {
		const char *target = (argc >= 1) ? argv[0] : o.config_dev;
		if (!target) {
			bb_error_msg("no zram device specified (use -f/--find, --add, or --count)");
			ret = 1;
			goto done;
		}
		id = zram_parse_dev_id(target);
		if (id < 0) {
			bb_error_msg("invalid zram device: %s", target);
			ret = 1;
			goto done;
		}
		if (o.do_swapoff && zram_do_swapoff(id) != 0)
			ret = 1;
		if (zram_configure_device(id, &o) != 0)
			ret = 1;
		goto done;
	}

	/* Only sysctl/preset given, no listing requested. */
	if ((o.preset || o.nsysctls > 0) && argc == 0 && !o.stats && !o.json && !o.watch && !o.output_list && !o.output_all)
		goto done;

	/* Inspect / list / watch / json devices. */
	{
		int ids[256];
		size_t n = 0;

		if (argc > 0) {
			for (i = 0; i < (size_t)argc && n < 256; i++) {
				int did = zram_parse_dev_id(argv[i]);
				if (did < 0) {
					bb_error_msg("invalid zram device: %s", argv[i]);
					ret = 1;
				} else {
					ids[n++] = did;
				}
			}
		} else {
			n = zram_list_devices(ids, 256);
		}

		if (o.watch) {
			zram_run_watch(&o, argc > 0 ? ids : NULL, argc > 0 ? n : 0);
		} else if (o.json) {
			zram_print_json(ids, n);
		} else if (o.stats) {
			for (i = 0; i < n; i++)
				zram_print_stats(ids[i], o.in_bytes);
		} else {
			zram_print_table(&o, ids, n);
		}
	}

done:
	for (i = 0; i < nowned; i++)
		free(owned_bufs[i]);
	return ret;
}

