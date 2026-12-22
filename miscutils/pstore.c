/* vi: set sw=4 ts=4: */
/*
 * pstore - human-readable parser for pstore, ramoops, and last_kmsg crash logs
 *
 * Single-file native BusyBox applet with zero external dependencies.
 * Auto-discovers /sys/fs/pstore (dmesg-ramoops-*, console-ramoops-*),
 * /proc/last_kmsg, and /cache/recovery/last_kmsg (or parses explicit FILE/DIR
 * or stdin '-') and turns raw kernel oops/panic dumps into plain English:
 *   - Plain-language crash diagnosis & culprit detection
 *   - Kernel metadata, KASLR unslid pc/lr & taint-flag decoder
 *   - Integrated timestamped timeline with +delta intervals
 *   - Cascade detection (primary trigger -> secondary oops/stall -> final panic)
 *   - Visual ASCII call graph with frame roles & [LIKELY CULPRIT] highlight
 *   - ARM64 / ARM32 / x86_64 register, instruction (Code:), ESR/pstate/CPSR/
 *     EFLAGS/CR0-CR4/FSR/PF error decoders, memory region & poison/ERR_PTR analysis
 *   - Machine-readable JSON output (--json) with structured diagnostic fields
 *
 * Licensed under GPLv2+ (matching BusyBox).
 */

//config:config PSTORE
//config:	bool "pstore (human-readable pstore/ramoops/last_kmsg crash parser)"
//config:	default y
//config:	help
//config:	Parse Linux/Android pstore, ramoops, and last_kmsg dumps into plain
//config:	English: crash classification, culprit frame, ASCII cascade call
//config:	graph, timestamped event timeline, ARM64/ARM32/x86_64 register &
//config:	faulting instruction decoders, region classifier, KASLR offset,
//config:	taint decoder, and structured JSON export.

//applet:IF_PSTORE(APPLET(pstore, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_PSTORE) += pstore.o

//usage:#define pstore_trivial_usage
//usage:       "[OPTIONS] [FILE|DIR|-]"
//usage:#define pstore_full_usage "\n\n"
//usage:       "Parse pstore/ramoops/last_kmsg into human-readable crash analysis\n"
//usage:     "\n	-l, --list		List discovered pstore/ramoops/last_kmsg files"
//usage:     "\n	-a, --all		Show every captured oops/bug/panic block"
//usage:     "\n	-g, --graph		Show only the visual cascade call graph"
//usage:     "\n	-t, --timeline		Show only the timestamped event timeline"
//usage:     "\n	-r, --regs		Always include full register table"
//usage:     "\n	-w, --warnings		Include pre-crash err/fail lines in timeline"
//usage:     "\n	-j, --json		Machine-readable JSON output"
//usage:     "\n	    --no-color		Disable ANSI colors"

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
#include <time.h>
#include <unistd.h>

#define PSTORE_MAX_FRAMES    64
#define PSTORE_MAX_REGS      64
#define PSTORE_MAX_EVENTS    16
#define PSTORE_MAX_TIMELINE  48
#define PSTORE_MAX_FILES     64
#define PSTORE_MAX_RANGES    16

/* Bounded copy for fixed-size diagnostic fields (never unbounded strcpy). */
static void ps_set(char *dst, size_t dstsz, const char *src)
{
	size_t n;

	if (!dstsz)
		return;
	n = strlen(src);
	if (n >= dstsz)
		n = dstsz - 1;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

enum {
	ARCH_UNKNOWN = 0,
	ARCH_ARM64,
	ARCH_ARM32,
	ARCH_X86_64
};

enum {
	EV_WARN = 1,
	EV_SOFTLOCK,
	EV_RCU_STALL,
	EV_BUG,
	EV_SERROR,
	EV_OOM,
	EV_OOPS,
	EV_PANIC
};

enum {
	TL_PREWARN = 0,
	TL_PRIMARY,
	TL_CASCADE,
	TL_PANIC
};

struct ps_file {
	char path[320];
	off_t size;
	time_t mtime;
};

struct ps_mem_range {
	uint64_t start;
	uint64_t end;
	char name[24];
};

struct ps_frame {
	char func[128];
	char offset[48];
	char module[64];
	char addr[32];
	char role[24];
	bool uncertain; /* x86 '?' frame */
	bool is_culprit;
};

struct ps_reg {
	char name[16];
	uint64_t val;
	char note[192];
	char role[40];
	char region[24];
	char err_name[24];
	bool interesting;
};

struct ps_event {
	int kind;
	int arch;
	bool has_ts;
	double ts;
	int line_idx;
	char header[220];
	char detail[240];
	char cpu[16];
	char pid[16];
	char comm[64];
	char taint[48];
	char pc_sym[160];
	char lr_sym[160];
	bool has_pc_addr;
	uint64_t pc_addr;
	bool has_lr_addr;
	uint64_t lr_addr;
	bool has_sp;
	uint64_t sp_val;
	bool has_fault_addr;
	uint64_t fault_addr;
	char fault_access[32];
	char fault_region[24];
	char fault_errno[24];
	char fault_base_reg[16];
	bool has_fault_off;
	uint64_t fault_off;
	char source_loc[128];
	/* Raw oops/PF/ESR/PSR state (decoded post-parse once arch is known) */
	bool has_oops_code;
	uint64_t oops_code;
	bool has_esr;
	uint64_t esr_val;
	int esr_ec;          /* -1 if unset */
	int esr_fsc;         /* -1 if unset */
	int esr_wnr;         /* -1 unset, 0 READ, 1 WRITE */
	bool has_pf_err;
	uint64_t pf_err;
	bool has_pstate;
	uint64_t pstate_val;
	bool has_cpsr;
	uint64_t cpsr_val;
	bool has_eflags;
	uint64_t eflags_val;
	bool has_cs;
	uint64_t cs_val;
	bool has_cr0;
	uint64_t cr0_val;
	bool has_cr3;
	uint64_t cr3_val;
	bool has_cr4;
	uint64_t cr4_val;
	bool has_kaslr;
	uint64_t kaslr_offset;
	/* Faulting instruction from Code: */
	char insn_str[128];
	char insn_base_reg[16];
	char insn_dest_reg[16];
	bool insn_has_off;
	int64_t insn_off;
	int insn_size;
	int insn_is_write;   /* -1 unknown, 0 load, 1 store */
	/* ARM32 extra lines */
	char arm32_flags[160];
	char arm32_control[128];
	char arm32_table[128];
	/* High-level inferences */
	bool pan_violation;
	bool smap_violation;
	bool bad_func_ptr;
	bool uaf_poison;
	bool el1t_sp0;
	struct ps_frame frames[PSTORE_MAX_FRAMES];
	int nframes;
	int culprit_idx;
	struct ps_reg regs[PSTORE_MAX_REGS];
	int nregs;
};

struct ps_tl_item {
	bool has_ts;
	double ts;
	int severity; /* TL_PREWARN..TL_PANIC */
	char tag[20];
	char text[180];
};

struct ps_report {
	char source[320];
	int arch;
	char kernel_ver[200];
	char hardware[160];
	char crash_class[64];
	char plain_summary[384];
	char fault_hint[256];
	char taint_decoded[256];
	char pstore_header[128];
	bool has_kaslr;
	uint64_t kaslr_offset;
	uint64_t kaslr_base;
	struct ps_mem_range ranges[PSTORE_MAX_RANGES];
	int nranges;
	struct ps_event events[PSTORE_MAX_EVENTS];
	int nevents;
	int primary_idx;
	int panic_idx;
	struct ps_tl_item timeline[PSTORE_MAX_TIMELINE];
	int ntimeline;
};

struct ps_opts {
	bool list_only;
	bool show_all;
	bool graph_only;
	bool timeline_only;
	bool show_regs;
	bool include_warnings;
	bool json;
	bool no_color;
	bool use_color;
};

static const char *ps_ev_kind_str(int k)
{
	switch (k) {
	case EV_PANIC:     return "PANIC";
	case EV_OOPS:      return "OOPS";
	case EV_SERROR:    return "SERROR";
	case EV_BUG:       return "BUG";
	case EV_OOM:       return "OOM";
	case EV_SOFTLOCK:  return "LOCKUP";
	case EV_RCU_STALL: return "RCU-STALL";
	default:           return "WARNING";
	}
}

static const char *ps_arch_str(int a)
{
	switch (a) {
	case ARCH_ARM64:  return "arm64";
	case ARCH_ARM32:  return "arm32";
	case ARCH_X86_64: return "x86_64";
	default:          return "unknown";
	}
}

static void ps_json_str(const char *s)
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

static char *ps_trim(char *s)
{
	size_t n;
	while (*s == ' ' || *s == '\t') s++;
	n = strlen(s);
	while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t'))
		s[--n] = '\0';
	return s;
}

static const char *ps_errno_name(int e)
{
	switch (e) {
	case 1:   return "EPERM";
	case 2:   return "ENOENT";
	case 3:   return "ESRCH";
	case 4:   return "EINTR";
	case 5:   return "EIO";
	case 6:   return "ENXIO";
	case 7:   return "E2BIG";
	case 8:   return "ENOEXEC";
	case 9:   return "EBADF";
	case 10:  return "ECHILD";
	case 11:  return "EAGAIN";
	case 12:  return "ENOMEM";
	case 13:  return "EACCES";
	case 14:  return "EFAULT";
	case 15:  return "ENOTBLK";
	case 16:  return "EBUSY";
	case 17:  return "EEXIST";
	case 18:  return "EXDEV";
	case 19:  return "ENODEV";
	case 20:  return "ENOTDIR";
	case 21:  return "EISDIR";
	case 22:  return "EINVAL";
	case 23:  return "ENFILE";
	case 24:  return "EMFILE";
	case 25:  return "ENOTTY";
	case 26:  return "ETXTBSY";
	case 27:  return "EFBIG";
	case 28:  return "ENOSPC";
	case 29:  return "ESPIPE";
	case 30:  return "EROFS";
	case 31:  return "EMLINK";
	case 32:  return "EPIPE";
	case 33:  return "EDOM";
	case 34:  return "ERANGE";
	case 35:  return "EDEADLK";
	case 36:  return "ENAMETOOLONG";
	case 37:  return "ENOLCK";
	case 38:  return "ENOSYS";
	case 39:  return "ENOTEMPTY";
	case 40:  return "ELOOP";
	case 42:  return "ENOMSG";
	case 61:  return "ENODATA";
	case 62:  return "ETIME";
	case 71:  return "EPROTO";
	case 74:  return "EBADMSG";
	case 75:  return "EOVERFLOW";
	case 84:  return "EILSEQ";
	case 95:  return "EOPNOTSUPP";
	case 98:  return "EADDRINUSE";
	case 99:  return "EADDRNOTAVAIL";
	case 100: return "ENETDOWN";
	case 101: return "ENETUNREACH";
	case 103: return "ECONNABORTED";
	case 104: return "ECONNRESET";
	case 105: return "ENOBUFS";
	case 107: return "ENOTCONN";
	case 108: return "ESHUTDOWN";
	case 110: return "ETIMEDOUT";
	case 111: return "ECONNREFUSED";
	case 113: return "EHOSTUNREACH";
	case 114: return "EALREADY";
	case 115: return "EINPROGRESS";
	case 116: return "ESTALE";
	case 121: return "EREMOTEIO";
	case 125: return "ECANCELED";
	case 126: return "ENOKEY";
	case 129: return "EKEYREVOKED";
	case 131: return "ENOTRECOVERABLE";
	case 132: return "ERFKILL";
	case 512: return "ERESTARTSYS";
	case 513: return "ERESTARTNOINTR";
	case 514: return "ERESTARTNOHAND";
	case 515: return "ENOIOCTLCMD";
	case 517: return "EPROBE_DEFER";
	default:  return NULL;
	}
}

/* Strip Linux syslog priority prefix <N> and optional [  ts.usec] kernel timestamp. */
static const char *ps_strip_prefix(const char *line, bool *has_ts, double *ts_out)
{
	const char *p = line;
	*has_ts = false;
	*ts_out = 0.0;

	if (p[0] == '<' && isdigit((unsigned char)p[1])) {
		const char *gt = strchr(p, '>');
		if (gt && (gt - p) <= 4)
			p = gt + 1;
	}
	while (*p == ' ' || *p == '\t') p++;

	if (*p == '[') {
		const char *q = p + 1;
		char *end = NULL;
		double v;
		while (*q == ' ') q++;
		if (isdigit((unsigned char)*q)) {
			v = strtod(q, &end);
			if (end && end > q) {
				while (*end == ' ') end++;
				if (*end == ']') {
					*has_ts = true;
					*ts_out = v;
					p = end + 1;
					while (*p == ' ' || *p == '\t') p++;
				}
			}
		}
	}
	if (p[0] == '[' && (p[1] == ' ' || p[1] == 'T' || p[1] == 'C' || p[1] == 'c')) {
		const char *rb = strchr(p, ']');
		if (rb && (rb - p) <= 12) {
			p = rb + 1;
			while (*p == ' ' || *p == '\t') p++;
		}
	}
	return p;
}

static bool ps_is_arm64_tbi_user(uint64_t val)
{
	uint64_t top = (val >> 56) & 0xffULL;
	uint64_t mid = (val >> 48) & 0xffULL;
	return (top != 0 && top != 0xff && mid == 0 && (val & 0x0000ffffffffffffULL) >= 0x1000ULL);
}

static bool ps_is_repeated_byte(uint64_t val, int arch, uint8_t *byte_out)
{
	int width = (arch == ARCH_ARM32) ? 4 : 8;
	uint8_t b0 = (uint8_t)(val & 0xffU);
	int i;
	if (b0 == 0 || b0 == 0xff)
		return false;
	for (i = 1; i < width; i++) {
		if (((val >> (i * 8)) & 0xffU) != b0)
			return false;
	}
	*byte_out = b0;
	return true;
}

static bool ps_is_printable_ascii(uint64_t val, int arch, char *ascii_out, size_t outsz)
{
	int width = (arch == ARCH_ARM32) ? 4 : 8;
	int i;
	if (outsz < (size_t)(width + 1))
		return false;
	for (i = 0; i < width; i++) {
		unsigned char c = (unsigned char)((val >> (i * 8)) & 0xffU);
		if (c < 0x20 || c > 0x7e)
			return false;
		ascii_out[i] = (char)c;
	}
	ascii_out[width] = '\0';
	return true;
}

static bool ps_check_err_ptr(uint64_t val, int arch, int *errno_out, const char **ename_out)
{
	int e = 0;
	if (arch == ARCH_ARM32) {
		uint32_t v32 = (uint32_t)val;
		if (v32 >= 0xfffff001U && v32 <= 0xffffffffU)
			e = (int)(-(int32_t)v32);
	} else {
		if (val >= 0xfffffffffffff001ULL)
			e = (int)(-(int64_t)val);
	}
	if (e >= 1 && e <= 4095) {
		if (errno_out) *errno_out = e;
		if (ename_out) *ename_out = ps_errno_name(e);
		return true;
	}
	return false;
}

static bool ps_is_uaf_poison(uint64_t val)
{
	return (val == 0x6b6b6b6b6b6b6b6bULL || (val & 0xffffffffULL) == 0x6b6b6b6bULL ||
		val == 0xa5a5a5a5a5a5a5a5ULL || (val & 0xffffffffULL) == 0xa5a5a5a5ULL ||
		val == 0xdead000000000100ULL || val == 0xdead000000000122ULL ||
		val == 0x00100100ULL || val == 0x00200200ULL ||
		(val >> 48) == 0xdeadULL);
}

static const char *ps_classify_region(uint64_t val, int arch,
				      const struct ps_report *rep,
				      const struct ps_event *ev,
				      bool is_la57)
{
	int i;
	if (val == 0 || val < 0x1000ULL)
		return "";

	/* Stack heuristic overrides generic vmalloc/linear if close to SP */
	if (ev && ev->has_sp && ev->sp_val >= 0x10000ULL) {
		uint64_t sp_base = ev->sp_val & ~0x3fffULL;
		if (val >= sp_base && val < sp_base + 0x4000ULL)
			return "stack";
	}

	/* Parsed ARM64 "Virtual kernel memory layout" ranges take priority */
	if (rep && rep->nranges > 0) {
		uint64_t unmasked = (arch == ARCH_ARM64 && ps_is_arm64_tbi_user(val)) ?
				    (val & 0x0000ffffffffffffULL) : val;
		for (i = 0; i < rep->nranges; i++) {
			if (unmasked >= rep->ranges[i].start && unmasked < rep->ranges[i].end)
				return rep->ranges[i].name;
		}
	}

	if (arch == ARCH_ARM64) {
		if (ps_is_arm64_tbi_user(val) || val < 0x0001000000000000ULL)
			return "user";
		if (val >= 0xffff000000000000ULL && val < 0xffff800000000000ULL)
			return "linear";
		if (val >= 0xffff800000000000ULL && val < 0xffff800010000000ULL)
			return "module";
		if (val >= 0xffff800010000000ULL && val < 0xffff800080000000ULL)
			return "text";
		if (val >= 0xffff800080000000ULL && val < 0xfffffc0000000000ULL)
			return "vmalloc";
		if (val >= 0xfffffc0000000000ULL && val < 0xfffffe0000000000ULL)
			return "vmemmap";
		if (val >= 0xffff000000000000ULL)
			return "vmalloc";
	} else if (arch == ARCH_X86_64) {
		uint64_t user_max = is_la57 ? 0x00ffffffffffffffULL : 0x00007fffffffffffULL;
		if (val <= user_max)
			return "user";
		if (val >= 0xffff888000000000ULL && val <= 0xffffc87fffffffffULL)
			return "linear";
		if (val >= 0xffffc90000000000ULL && val <= 0xffffe8ffffffffffULL)
			return "vmalloc";
		if (val >= 0xffffea0000000000ULL && val <= 0xffffeaffffffffffULL)
			return "vmemmap";
		if (val >= 0xffffffff80000000ULL && val <= 0xffffffff9fffffffULL)
			return "text";
		if (val >= 0xffffffffa0000000ULL && val <= 0xfffffffffeffffffULL)
			return "module";
	} else if (arch == ARCH_ARM32) {
		uint32_t v32 = (uint32_t)val;
		if (v32 >= 0xbf000000U && v32 < 0xc0000000U)
			return "module";
		if (v32 < 0xc0000000U)
			return "user";
		if (v32 >= 0xc0000000U && v32 < 0xf0000000U)
			return "linear";
		return "vmalloc";
	}
	return "";
}

static bool ps_annotate_ptr(uint64_t val, int arch, bool is_la57,
			    char *out, size_t outsz, char *err_out, size_t errsz)
{
	int errn = 0;
	const char *ename = NULL;
	uint8_t repb = 0;
	char ascii[16];

	out[0] = '\0';
	if (err_out && errsz > 0) err_out[0] = '\0';

	if (val == 0) {
		snprintf(out, outsz, "NULL pointer");
		return true;
	}
	if (val < 0x1000ULL) {
		snprintf(out, outsz, "NULL + 0x%llx (struct field offset +%llu on NULL ptr)",
			 (unsigned long long)val, (unsigned long long)val);
		return true;
	}
	if (ps_check_err_ptr(val, arch, &errn, &ename)) {
		if (ename) {
			snprintf(out, outsz, "ERR_PTR(-%d / -%s)", errn, ename);
			if (err_out && errsz > 0)
				snprintf(err_out, errsz, "%s", ename);
		} else {
			snprintf(out, outsz, "ERR_PTR(-%d)", errn);
			if (err_out && errsz > 0)
				snprintf(err_out, errsz, "-%d", errn);
		}
		return true;
	}
	if (val == 0x6b6b6b6b6b6b6b6bULL || (val & 0xffffffffULL) == 0x6b6b6b6bULL) {
		snprintf(out, outsz, "SLUB poison (0x6b) -> USE-AFTER-FREE");
		return true;
	}
	if (val == 0xa5a5a5a5a5a5a5a5ULL || (val & 0xffffffffULL) == 0xa5a5a5a5ULL) {
		snprintf(out, outsz, "POISON_END (0xa5) -> SLUB end-of-object / overrun");
		return true;
	}
	if (val == 0x5a5a5a5a5a5a5a5aULL || (val & 0xffffffffULL) == 0x5a5a5a5aULL) {
		snprintf(out, outsz, "SLUB uninit poison (0x5a) -> uninitialized memory");
		return true;
	}
	if (val == 0xccccccccccccccccULL || (val & 0xffffffffULL) == 0xccccccccULL) {
		snprintf(out, outsz, "SLUB RED_ACTIVE (0xcc) / INT3 -> active redzone overwrite");
		return true;
	}
	if (val == 0xbbbbbbbbbbbbbbbbULL || (val & 0xffffffffULL) == 0xbbbbbbbbULL) {
		snprintf(out, outsz, "SLUB RED_INACTIVE (0xbb) -> inactive redzone overwrite");
		return true;
	}
	if (val == 0xdead000000000100ULL || val == 0xdead000000000122ULL ||
	    val == 0x00100100ULL || val == 0x00200200ULL ||
	    (val >> 48) == 0xdeadULL) {
		snprintf(out, outsz, "LIST_POISON -> deleted/double-removed linked list node");
		return true;
	}
	if (val == 0xdeadbeefULL || val == 0xdeadbeefdeadbeefULL) {
		snprintf(out, outsz, "DEBUG poison (0xdeadbeef)");
		return true;
	}
	if (ps_is_repeated_byte(val, arch, &repb)) {
		if (repb >= 0x20 && repb <= 0x7e) {
			snprintf(out, outsz, "repeated byte 0x%02x ('%c') -> possible overflow/fill", repb, (char)repb);
		} else {
			snprintf(out, outsz, "repeated byte 0x%02x -> possible poison/fill", repb);
		}
		return true;
	}
	if (ps_is_printable_ascii(val, arch, ascii, sizeof(ascii))) {
		snprintf(out, outsz, "ASCII \"%s\" -> possible string overflow", ascii);
		return true;
	}
	if (arch == ARCH_ARM64 && ps_is_arm64_tbi_user(val)) {
		snprintf(out, outsz, "tagged user pointer (TBI/MTE tag=0x%02x)",
			 (unsigned int)((val >> 56) & 0xffULL));
		return true;
	}
	if (arch == ARCH_X86_64) {
		uint64_t hole_lo = is_la57 ? 0x0100000000000000ULL : 0x0000800000000000ULL;
		uint64_t hole_hi = is_la57 ? 0xfeffffffffffffffULL : 0xffff7fffffffffffULL;
		if (val >= hole_lo && val <= hole_hi) {
			snprintf(out, outsz, "non-canonical x86_64 address (corrupted pointer)");
			return true;
		}
	} else if (arch == ARCH_ARM64) {
		if (val >= 0x0001000000000000ULL && val < 0xffff000000000000ULL) {
			snprintf(out, outsz, "non-canonical arm64 address (corrupted pointer)");
			return true;
		}
	}
	return false;
}

static void ps_decode_taint(const char *taint, char *out, size_t outsz)
{
	const char *p;
	size_t used = 0;
	out[0] = '\0';
	if (!taint || !taint[0])
		return;
	if (strstr(taint, "Not tainted")) {
		snprintf(out, outsz, "clean (not tainted)");
		return;
	}
	p = strstr(taint, "Tainted:");
	p = p ? (p + 8) : taint;
	for (; *p; p++) {
		const char *desc = NULL;
		if (isdigit((unsigned char)*p) || islower((unsigned char)*p))
			break;
		switch (*p) {
		case 'P': desc = "proprietary-module"; break;
		case 'F': desc = "forced-module"; break;
		case 'S': desc = "smp-unsafe-cpu"; break;
		case 'R': desc = "forced-rmmod"; break;
		case 'M': desc = "machine-check"; break;
		case 'B': desc = "bad-page"; break;
		case 'U': desc = "user-requested"; break;
		case 'D': desc = "previous-oops/die"; break;
		case 'A': desc = "overridden-ACPI-table"; break;
		case 'W': desc = "prior-warning"; break;
		case 'C': desc = "staging-driver"; break;
		case 'I': desc = "firmware-workaround"; break;
		case 'O': desc = "out-of-tree-module"; break;
		case 'E': desc = "unsigned-module"; break;
		case 'L': desc = "soft-lockup"; break;
		case 'K': desc = "livepatch"; break;
		case 'X': desc = "aux-taint"; break;
		case 'T': desc = "randstruct"; break;
		case 'N': desc = "kernel-test"; break;
		case 'J': desc = "fwctl"; break;
		default: break;
		}
		if (desc) {
			int w = snprintf(out + used, outsz - used, "%s%s",
					 used ? ", " : "", desc);
			if (w > 0 && used + (size_t)w < outsz)
				used += (size_t)w;
		}
	}
	if (!out[0])
		snprintf(out, outsz, "%.*s", (int)(outsz - 1), taint);
}

static const char *ps_classify_frame_role(const char *func, const char *mod)
{
	if (strcmp(func, "panic") == 0 || strcmp(func, "die") == 0 ||
	    strcmp(func, "die_kernel_fault") == 0 || strcmp(func, "report_bug") == 0 ||
	    strcmp(func, "do_bug") == 0 || strcmp(func, "arm64_notify_die") == 0 ||
	    strcmp(func, "__stack_chk_fail") == 0 || strcmp(func, "show_stack") == 0 ||
	    strcmp(func, "dump_stack") == 0 || strcmp(func, "dump_stack_lvl") == 0 ||
	    strcmp(func, "dump_backtrace") == 0 || strncmp(func, "oops_", 5) == 0 ||
	    strcmp(func, "__warn") == 0 || strcmp(func, "__warn_printk") == 0 ||
	    strcmp(func, "warn_slowpath_fmt") == 0 || strcmp(func, "bug_handler") == 0)
		return "panic/die";
	if (strstr(func, "page_fault") || strstr(func, "mem_abort") ||
	    strstr(func, "translation_fault") || strstr(func, "DataAbort") ||
	    strstr(func, "PrefetchAbort") || strcmp(func, "do_bad_area") == 0 ||
	    strcmp(func, "do_kernel_address_page_fault") == 0 ||
	    strcmp(func, "bad_area_nosemaphore") == 0 || strcmp(func, "do_el1_sync") == 0 ||
	    strcmp(func, "el1h_64_sync_handler") == 0 || strcmp(func, "el1_sync_handler") == 0 ||
	    strcmp(func, "el1h_64_sync") == 0 || strcmp(func, "exc_page_fault") == 0 ||
	    strcmp(func, "asm_exc_page_fault") == 0 || strcmp(func, "do_trap") == 0 ||
	    strcmp(func, "do_error_trap") == 0 || strcmp(func, "exc_invalid_op") == 0 ||
	    strcmp(func, "exc_general_protection") == 0 || strcmp(func, "do_general_protection") == 0)
		return "fault";
	if (strstr(func, "irq") || strstr(func, "softirq") || strncmp(func, "rcu_", 4) == 0 ||
	    strcmp(func, "schedule") == 0 || strcmp(func, "__schedule") == 0)
		return "irq/sched";
	if (strncmp(func, "kmem_cache_", 11) == 0 || strncmp(func, "kmalloc", 7) == 0 ||
	    strncmp(func, "__kmalloc", 9) == 0 || strncmp(func, "vmalloc", 7) == 0 ||
	    strncmp(func, "alloc_pages", 11) == 0 || strncmp(func, "shrink_", 7) == 0 ||
	    strncmp(func, "try_to_free", 11) == 0 || strncmp(func, "oom_kill", 8) == 0)
		return "mm/alloc";
	if (mod && mod[0])
		return "driver/mod";
	if (strncmp(func, "el0", 3) == 0 || strcmp(func, "invoke_syscall") == 0 ||
	    strncmp(func, "entry_SYSCALL", 13) == 0 || strncmp(func, "do_syscall", 10) == 0 ||
	    strncmp(func, "__arm64_sys_", 12) == 0 || strncmp(func, "__x64_sys_", 10) == 0 ||
	    strncmp(func, "ksys_", 5) == 0 || strncmp(func, "sys_", 4) == 0 ||
	    strcmp(func, "vfs_write") == 0 || strcmp(func, "vfs_read") == 0 ||
	    strcmp(func, "vfs_ioctl") == 0)
		return "syscall/entry";
	if (strcmp(func, "worker_thread") == 0 || strcmp(func, "process_one_work") == 0 ||
	    strcmp(func, "kthread") == 0 || strcmp(func, "ret_from_fork") == 0)
		return "kthread/work";
	return "kernel";
}

static bool ps_parse_frame_line(const char *s, struct ps_frame *f)
{
	const char *p = s;
	size_t i = 0;

	memset(f, 0, sizeof(*f));
	while (*p == ' ' || *p == '\t') p++;
	if (*p == '?') {
		f->uncertain = true;
		p++;
		while (*p == ' ' || *p == '\t') p++;
	}
	if (p[0] == '[' && p[1] == '<') {
		const char *rb = strstr(p, ">]");
		if (rb) {
			size_t al = (size_t)(rb - (p + 2));
			if (al >= sizeof(f->addr)) al = sizeof(f->addr) - 1;
			memcpy(f->addr, p + 2, al);
			f->addr[al] = '\0';
			p = rb + 2;
			while (*p == ' ' || *p == '\t') p++;
		}
	}
	if (*p == '(') p++;
	if (!isalpha((unsigned char)*p) && *p != '_')
		return false;
	if (!strstr(p, "+0x"))
		return false;
	if (strncmp(p, "pc ", 3) == 0 || strncmp(p, "lr ", 3) == 0 ||
	    strncmp(p, "PC ", 3) == 0 || strncmp(p, "LR ", 3) == 0 ||
	    strncmp(p, "RIP:", 4) == 0 || strncmp(p, "Workqueue:", 10) == 0 ||
	    strncmp(p, "CPU:", 4) == 0 || strncmp(p, "Call ", 5) == 0)
		return false;

	while (*p && (isalnum((unsigned char)*p) || *p == '_' || *p == '.')) {
		if (i + 1 < sizeof(f->func)) f->func[i++] = *p;
		p++;
	}
	f->func[i] = '\0';
	if (*p != '+')
		return false;

	i = 0;
	while (*p && *p != ' ' && *p != '\t' && *p != ')' && *p != '[' && i + 1 < sizeof(f->offset))
		f->offset[i++] = *p++;
	f->offset[i] = '\0';

	while (*p == ' ' || *p == '\t') p++;
	if (*p == '[') {
		const char *rb = strchr(p + 1, ']');
		if (rb) {
			size_t ml = (size_t)(rb - (p + 1));
			if (ml >= sizeof(f->module)) ml = sizeof(f->module) - 1;
			memcpy(f->module, p + 1, ml);
			f->module[ml] = '\0';
		}
	}
	snprintf(f->role, sizeof(f->role), "%s", ps_classify_frame_role(f->func, f->module));
	return (f->func[0] != '\0');
}

/* Only hardware-fixed register roles (no misleading entry-ABI labels like arg0/scratch). */
static const char *ps_fixed_reg_role(const char *name)
{
	if (strcmp(name, "pstate") == 0)   return "flags/mode";
	if (strcmp(name, "cpsr") == 0 || strcmp(name, "psr") == 0) return "flags/mode";
	if (strcmp(name, "eflags") == 0)   return "cpu flags";
	if (strcmp(name, "esr") == 0)      return "exception synd";
	if (strcmp(name, "fsr") == 0)      return "fault status";
	if (strcmp(name, "pf_err") == 0)   return "page-fault err";
	if (strcmp(name, "CR2") == 0)      return "fault addr";
	if (strcmp(name, "CR0") == 0 || strcmp(name, "CR4") == 0) return "control reg";
	if (strcmp(name, "CR3") == 0)      return "pgd / PCID";
	if (strcmp(name, "CS") == 0)       return "code seg / ring";
	if (strcmp(name, "FS") == 0)       return "TLS / FS base";
	if (strcmp(name, "GS") == 0)       return "per-CPU / GS base";
	if (strcmp(name, "knlGS") == 0)    return "shadow GS base";
	if (strcmp(name, "PKRU") == 0)     return "prot keys (user)";
	if (strcmp(name, "ORIG_RAX") == 0) return "syscall#";
	if (strcmp(name, "pc") == 0 || strcmp(name, "RIP") == 0 || strcmp(name, "r15") == 0)
		return "instruction ptr";
	if (strcmp(name, "lr") == 0 || strcmp(name, "x30") == 0 || strcmp(name, "r14") == 0)
		return "link reg";
	if (strcmp(name, "sp") == 0 || strcmp(name, "RSP") == 0 || strcmp(name, "r13") == 0)
		return "stack pointer";
	if (strcmp(name, "x29") == 0 || strcmp(name, "fp") == 0 ||
	    strcmp(name, "RBP") == 0 || strcmp(name, "r11") == 0)
		return "frame pointer";
	if (strcmp(name, "ip") == 0)
		return "intra-proc call";
	return "";
}

static struct ps_reg *ps_find_or_add_reg(struct ps_event *ev, const char *name, uint64_t val)
{
	struct ps_reg *r;
	int i;
	for (i = 0; i < ev->nregs; i++) {
		if (strcmp(ev->regs[i].name, name) == 0) {
			ev->regs[i].val = val;
			return &ev->regs[i];
		}
	}
	if (ev->nregs >= PSTORE_MAX_REGS)
		return NULL;
	r = &ev->regs[ev->nregs++];
	memset(r, 0, sizeof(*r));
	snprintf(r->name, sizeof(r->name), "%.*s", (int)(sizeof(r->name) - 1), name);
	r->val = val;
	return r;
}

static void ps_add_reg_note(struct ps_event *ev, const char *name, uint64_t val,
			    const char *note, bool interesting)
{
	struct ps_reg *r = ps_find_or_add_reg(ev, name, val);
	if (!r) return;
	if (note) {
		snprintf(r->note, sizeof(r->note), "%.*s", (int)(sizeof(r->note) - 1), note);
		r->interesting = interesting;
	}
}

static void ps_append_note(struct ps_reg *r, const char *extra)
{
	size_t len;
	if (!r || !extra || !extra[0]) return;
	len = strlen(r->note);
	if (len == 0)
		snprintf(r->note, sizeof(r->note), "%.*s", (int)(sizeof(r->note) - 1), extra);
	else if (len + 4 < sizeof(r->note))
		snprintf(r->note + len, sizeof(r->note) - len, "; %.*s",
			 (int)(sizeof(r->note) - len - 3), extra);
}

/* ---- Decoders: ARM64 pstate / ESR, ARM32 CPSR / FSR, x86 EFLAGS / CR* / PF ---- */

static void ps_decode_pstate(uint64_t v, char *out, size_t outsz, bool *el1t_out)
{
	static const char *const btype_s[4] = { "", " BTYPE=JC", " BTYPE=C", " BTYPE=J" };
	const char *mode;
	char nzcv[5], mask[5];
	int mi = 0;
	unsigned int btype = (unsigned int)((v >> 10) & 3U);

	if (el1t_out) *el1t_out = false;
	nzcv[0] = (v & (1ULL << 31)) ? 'N' : 'n';
	nzcv[1] = (v & (1ULL << 30)) ? 'Z' : 'z';
	nzcv[2] = (v & (1ULL << 29)) ? 'C' : 'c';
	nzcv[3] = (v & (1ULL << 28)) ? 'V' : 'v';
	nzcv[4] = '\0';

	if (v & (1ULL << 4)) {
		mode = "AArch32";
	} else {
		switch (v & 0xfULL) {
		case 0x0: mode = "EL0t (user)"; break;
		case 0x4:
			mode = "EL1t (SP0 in kernel -> stack corruption?)";
			if (el1t_out) *el1t_out = true;
			break;
		case 0x5: mode = "EL1h (kernel)"; break;
		case 0x8: mode = "EL2t (hyp, SP0)"; break;
		case 0x9: mode = "EL2h (hyp)"; break;
		default:  mode = "EL?"; break;
		}
	}
	if (v & (1ULL << 9)) mask[mi++] = 'D';
	if (v & (1ULL << 8)) mask[mi++] = 'A';
	if (v & (1ULL << 7)) mask[mi++] = 'I';
	if (v & (1ULL << 6)) mask[mi++] = 'F';
	mask[mi] = '\0';

	snprintf(out, outsz, "%s flags=%s%s%s%s%s%s%s%s%s%s",
		 mode, nzcv,
		 mi ? " mask=" : "", mask,
		 (v & (1ULL << 22)) ? " PAN" : "",
		 (v & (1ULL << 23)) ? " UAO" : "",
		 (v & (1ULL << 24)) ? " DIT" : "",
		 (v & (1ULL << 25)) ? " TCO" : "",
		 (v & (1ULL << 12)) ? " SSBS" : "",
		 (v & (1ULL << 21)) ? " SS" : "",
		 (v & (1ULL << 20)) ? " IL" : "");
	if (btype) {
		size_t cur = strlen(out);
		if (cur < outsz)
			snprintf(out + cur, outsz - cur, "%s", btype_s[btype]);
	}
}

static const char *ps_arm64_fsc_str(unsigned int fsc)
{
	switch (fsc) {
	case 0x00: return "address size fault L0";
	case 0x01: return "address size fault L1";
	case 0x02: return "address size fault L2";
	case 0x03: return "address size fault L3";
	case 0x04: return "translation fault L0";
	case 0x05: return "translation fault L1";
	case 0x06: return "translation fault L2";
	case 0x07: return "translation fault L3";
	case 0x08: return "access flag fault L0";
	case 0x09: return "access flag fault L1";
	case 0x0a: return "access flag fault L2";
	case 0x0b: return "access flag fault L3";
	case 0x0c: return "permission fault L0";
	case 0x0d: return "permission fault L1";
	case 0x0e: return "permission fault L2";
	case 0x0f: return "permission fault L3";
	case 0x10: return "sync external abort";
	case 0x11: return "tag check fault (MTE)";
	case 0x14: return "sync ext abort (walk L0)";
	case 0x15: return "sync ext abort (walk L1)";
	case 0x16: return "sync ext abort (walk L2)";
	case 0x17: return "sync ext abort (walk L3)";
	case 0x18: return "sync parity/ECC error";
	case 0x1c: return "sync parity/ECC (walk L0)";
	case 0x1d: return "sync parity/ECC (walk L1)";
	case 0x1e: return "sync parity/ECC (walk L2)";
	case 0x1f: return "sync parity/ECC (walk L3)";
	case 0x21: return "alignment fault";
	case 0x30: return "TLB conflict abort";
	case 0x35: return "impl-defined fault";
	default:   return NULL;
	}
}

static void ps_decode_esr(uint64_t esr, struct ps_event *ev, char *out, size_t outsz)
{
	unsigned int ec = (unsigned int)((esr >> 26) & 0x3fU);
	unsigned int iss = (unsigned int)(esr & 0x1ffffffU);
	const char *ec_str;

	ev->esr_ec = (int)ec;
	switch (ec) {
	case 0x00: ec_str = "Unknown"; break;
	case 0x01: ec_str = "Trapped WF*"; break;
	case 0x07: ec_str = "FP/SVE/ASIMD trap"; break;
	case 0x0d: ec_str = "BTI branch target fault"; break;
	case 0x0e: ec_str = "Illegal execution state"; break;
	case 0x11: ec_str = "SVC (AArch32)"; break;
	case 0x12: ec_str = "HVC (AArch32)"; break;
	case 0x13: ec_str = "SMC (AArch32)"; break;
	case 0x15: ec_str = "SVC (AArch64)"; break;
	case 0x16: ec_str = "HVC (AArch64)"; break;
	case 0x17: ec_str = "SMC (AArch64)"; break;
	case 0x18: ec_str = "MSR/MRS/System trap"; break;
	case 0x1c: ec_str = "PAC/FPAC auth failure"; break;
	case 0x20: ec_str = "Instr Abort (lower EL)"; break;
	case 0x21: ec_str = "Instr Abort (current EL)"; break;
	case 0x22: ec_str = "PC alignment fault"; break;
	case 0x24: ec_str = "Data Abort (lower EL)"; break;
	case 0x25: ec_str = "Data Abort (current EL)"; break;
	case 0x26: ec_str = "SP alignment fault"; break;
	case 0x28: ec_str = "FP exception (AArch32)"; break;
	case 0x2c: ec_str = "FP exception (AArch64)"; break;
	case 0x2f: ec_str = "SError interrupt"; break;
	case 0x30: ec_str = "Breakpoint (lower EL)"; break;
	case 0x31: ec_str = "Breakpoint (current EL)"; break;
	case 0x32: ec_str = "Software Step (lower EL)"; break;
	case 0x33: ec_str = "Software Step (current EL)"; break;
	case 0x34: ec_str = "Watchpoint (lower EL)"; break;
	case 0x35: ec_str = "Watchpoint (current EL)"; break;
	case 0x3c: ec_str = "BRK trap"; break;
	default:   ec_str = "other"; break;
	}

	if (ec == 0x24 || ec == 0x25) {
		int il    = (int)((esr >> 25) & 1U);
		int isv   = (int)((iss >> 24) & 1U);
		int sas   = (int)((iss >> 22) & 3U);
		int srt   = (int)((iss >> 16) & 0x1fU);
		int sf    = (int)((iss >> 15) & 1U);
		int set   = (int)((iss >> 11) & 3U);
		int wnr   = (int)((iss >> 6) & 1U);
		int s1ptw = (int)((iss >> 7) & 1U);
		int cm    = (int)((iss >> 8) & 1U);
		int ea    = (int)((iss >> 9) & 1U);
		int fnv   = (int)((iss >> 10) & 1U);
		unsigned int fsc = iss & 0x3fU;
		const char *fsc_s = ps_arm64_fsc_str(fsc);
		const char *set_str = "";
		char isv_buf[48];
		if (fsc >= 0x10 && fsc <= 0x1f) {
			if (set == 0) set_str = ", SET=UER";
			else if (set == 2) set_str = ", SET=UC";
			else if (set == 3) set_str = ", SET=UEO";
		}
		ev->esr_fsc = (int)fsc;
		ev->esr_wnr = wnr;
		if (!ev->fault_access[0])
			snprintf(ev->fault_access, sizeof(ev->fault_access), "%s", wnr ? "WRITE" : "READ");
		if (isv)
			snprintf(isv_buf, sizeof(isv_buf), ", %uB %c%d", 1U << sas, sf ? 'x' : 'w', srt);
		else
			isv_buf[0] = '\0';
		snprintf(out, outsz, "EC=0x%02x %s (IL=%db), %s%s%s%s%s%s%s%s%s",
			 ec, ec_str, il ? 32 : 16, wnr ? "WRITE" : "READ",
			 fsc_s ? ", " : "", fsc_s ? fsc_s : "",
			 isv_buf,
			 set_str,
			 s1ptw ? ", S1PTW" : "",
			 cm ? ", CM" : "",
			 ea ? ", EA" : "",
			 fnv ? ", FnV" : "");
	} else if (ec == 0x20 || ec == 0x21) {
		unsigned int fsc = iss & 0x3fU;
		const char *fsc_s = ps_arm64_fsc_str(fsc);
		ev->esr_fsc = (int)fsc;
		if (!ev->fault_access[0])
			snprintf(ev->fault_access, sizeof(ev->fault_access), "EXEC");
		snprintf(out, outsz, "EC=0x%02x %s%s%s",
			 ec, ec_str, fsc_s ? ", " : "", fsc_s ? fsc_s : "");
	} else if (ec == 0x3c) {
		unsigned int imm16 = iss & 0xffffU;
		if (imm16 == 0x800)
			snprintf(out, outsz, "EC=0x3c BRK #0x%x (BUG)", imm16);
		else if ((imm16 & 0xff00U) == 0x0900U)
			snprintf(out, outsz, "EC=0x3c BRK #0x%x (KASAN)", imm16);
		else if ((imm16 & 0xff00U) == 0x5500U)
			snprintf(out, outsz, "EC=0x3c BRK #0x%x (UBSAN)", imm16);
		else if (imm16 == 0x100)
			snprintf(out, outsz, "EC=0x3c BRK #0x%x (FAULT)", imm16);
		else if (imm16 >= 0x8000)
			snprintf(out, outsz, "EC=0x3c BRK #0x%x (CFI type=%u, target=x%u)",
				 imm16, (imm16 >> 5) & 0x1fU, imm16 & 0x1fU);
		else
			snprintf(out, outsz, "EC=0x3c BRK #0x%x", imm16);
	} else {
		snprintf(out, outsz, "EC=0x%02x %s, ISS=0x%x", ec, ec_str, iss);
	}
}

static void ps_decode_cpsr(uint64_t v, char *out, size_t outsz)
{
	const char *mode;
	char flags[5], mask[5];
	int mi = 0;
	switch (v & 0x1fULL) {
	case 0x10: mode = "USR"; break;
	case 0x11: mode = "FIQ"; break;
	case 0x12: mode = "IRQ"; break;
	case 0x13: mode = "SVC"; break;
	case 0x17: mode = "ABT"; break;
	case 0x1b: mode = "UND"; break;
	case 0x1f: mode = "SYS"; break;
	default:   mode = "MODE?"; break;
	}
	flags[0] = (v & (1ULL << 31)) ? 'N' : 'n';
	flags[1] = (v & (1ULL << 30)) ? 'Z' : 'z';
	flags[2] = (v & (1ULL << 29)) ? 'C' : 'c';
	flags[3] = (v & (1ULL << 28)) ? 'V' : 'v';
	flags[4] = '\0';
	if (v & (1ULL << 8)) mask[mi++] = 'A';
	if (v & (1ULL << 7)) mask[mi++] = 'I';
	if (v & (1ULL << 6)) mask[mi++] = 'F';
	mask[mi] = '\0';
	snprintf(out, outsz, "%s%s flags=%s%s%s",
		 mode, (v & (1ULL << 5)) ? " Thumb" : " ARM", flags,
		 mi ? " mask=" : "", mask);
}

static void ps_decode_arm32_fsr(uint64_t fsr, struct ps_event *ev, char *out, size_t outsz)
{
	int wnr = (int)((fsr >> 11) & 1U);
	unsigned int fs = (unsigned int)((fsr & 0xfU) | ((fsr >> 6) & 0x10U));
	const char *fs_s;
	switch (fs) {
	case 0x01: fs_s = "alignment fault"; break;
	case 0x02: fs_s = "debug event"; break;
	case 0x03: fs_s = "access flag (section)"; break;
	case 0x04: fs_s = "icache maint fault"; break;
	case 0x05: fs_s = "translation fault (section)"; break;
	case 0x06: fs_s = "access flag (page)"; break;
	case 0x07: fs_s = "translation fault (page)"; break;
	case 0x08: fs_s = "sync external abort"; break;
	case 0x09: fs_s = "domain fault (section)"; break;
	case 0x0b: fs_s = "domain fault (page)"; break;
	case 0x0c: fs_s = "sync ext abort (walk L1)"; break;
	case 0x0d: fs_s = "permission fault (section)"; break;
	case 0x0e: fs_s = "sync ext abort (walk L2)"; break;
	case 0x0f: fs_s = "permission fault (page)"; break;
	case 0x16: fs_s = "async external abort"; break;
	default:   fs_s = "unknown FS"; break;
	}
	ev->esr_fsc = (int)fs;
	ev->esr_wnr = wnr;
	if (!ev->fault_access[0])
		snprintf(ev->fault_access, sizeof(ev->fault_access), "%s", wnr ? "WRITE" : "READ");
	snprintf(out, outsz, "FS=0x%02x %s, %s", fs, fs_s, wnr ? "WRITE" : "READ");
}

static void ps_decode_eflags(uint64_t v, char *out, size_t outsz)
{
	size_t u = 0;
	static const struct { unsigned bit; const char *name; } f[] = {
		{ 0, "CF" }, { 2, "PF" }, { 4, "AF" }, { 6, "ZF" }, { 7, "SF" },
		{ 8, "TF" }, { 9, "IF" }, { 10, "DF" }, { 11, "OF" }, { 16, "RF" }, { 18, "AC" }
	};
	size_t i;
	out[0] = '\0';
	for (i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
		if (v & (1ULL << f[i].bit)) {
			int w = snprintf(out + u, outsz - u, "%s%s", u ? " " : "", f[i].name);
			if (w > 0 && u + (size_t)w < outsz) u += (size_t)w;
		}
	}
	if (!(v & (1ULL << 9))) {
		int w = snprintf(out + u, outsz - u, "%sIF=0 (IRQs off)", u ? " | " : "");
		if (w > 0 && u + (size_t)w < outsz) u += (size_t)w;
	}
}

static void ps_decode_pf_err(uint64_t v, struct ps_event *ev, char *out, size_t outsz)
{
	int p    = (int)(v & 1ULL);
	int w    = (int)((v >> 1) & 1ULL);
	int u    = (int)((v >> 2) & 1ULL);
	int rsvd = (int)((v >> 3) & 1ULL);
	int ins  = (int)((v >> 4) & 1ULL);
	int pk   = (int)((v >> 5) & 1ULL);
	int ss   = (int)((v >> 6) & 1ULL);
	int sgx  = (int)((v >> 15) & 1ULL);
	int rmp  = (int)((v >> 31) & 1ULL);

	ev->esr_wnr = w;
	if (!ev->fault_access[0]) {
		if (ins) ps_set(ev->fault_access, sizeof(ev->fault_access), "EXEC");
		else ps_set(ev->fault_access, sizeof(ev->fault_access), w ? "WRITE" : "READ");
	}
	snprintf(out, outsz, "%s, %s, %s%s%s%s%s%s%s",
		 p ? "protection violation (P=1)" : "page not present (P=0)",
		 w ? "WRITE" : "READ",
		 u ? "user" : "kernel",
		 rsvd ? ", RSVD" : "",
		 ins ? ", instr-fetch" : "",
		 pk ? ", PK" : "",
		 ss ? ", SHSTK" : "",
		 sgx ? ", SGX" : "",
		 rmp ? ", RMP" : "");
}

static void ps_decode_cr(const char *name, uint64_t v, char *out, size_t outsz)
{
	if (strcmp(name, "CR0") == 0) {
		snprintf(out, outsz, "%s%s%s",
			 (v & (1ULL << 31)) ? "PG " : "",
			 (v & (1ULL << 16)) ? "WP " : "",
			 (v & (1ULL << 0))  ? "PE" : "");
	} else if (strcmp(name, "CR4") == 0) {
		snprintf(out, outsz, "%s%s%s%s",
			 (v & (1ULL << 20)) ? "SMEP " : "",
			 (v & (1ULL << 21)) ? "SMAP " : "",
			 (v & (1ULL << 17)) ? "PCIDE " : "",
			 (v & (1ULL << 12)) ? "LA57" : "");
	} else if (strcmp(name, "CR3") == 0) {
		snprintf(out, outsz, "PGD=0x%llx PCID=0x%llx%s",
			 (unsigned long long)(v & 0x000ffffffffff000ULL),
			 (unsigned long long)(v & 0xfffULL),
			 (v & (1ULL << 63)) ? " NOFLUSH" : "");
	} else {
		out[0] = '\0';
	}
}

/* ---- Faulting instruction decoders (from Code: line) ---- */

static const char *ps_arm64_rname(unsigned int r, bool is_sp, bool is64)
{
	static const char *const x[32] = {
		"x0","x1","x2","x3","x4","x5","x6","x7",
		"x8","x9","x10","x11","x12","x13","x14","x15",
		"x16","x17","x18","x19","x20","x21","x22","x23",
		"x24","x25","x26","x27","x28","x29","x30","xzr"
	};
	static const char *const w[32] = {
		"w0","w1","w2","w3","w4","w5","w6","w7",
		"w8","w9","w10","w11","w12","w13","w14","w15",
		"w16","w17","w18","w19","w20","w21","w22","w23",
		"w24","w25","w26","w27","w28","w29","w30","wzr"
	};
	r &= 31U;
	if (r == 31 && is_sp) return "sp";
	return is64 ? x[r] : w[r];
}

static bool ps_decode_arm64_insn(uint32_t insn, struct ps_event *ev)
{
	unsigned int size = (insn >> 30) & 3U;
	unsigned int rn = (insn >> 5) & 31U;
	unsigned int rt = insn & 31U;

	/* LDR/STR (unsigned immediate): xx11 1001 oo ii..ii nnnnn ttttt */
	if ((insn & 0x3b000000U) == 0x39000000U) {
		unsigned int opc = (insn >> 22) & 3U;
		unsigned int imm12 = (insn >> 10) & 0xfffU;
		bool is_load = (opc != 0);
		bool is64 = (size == 3 || opc == 2);
		int bytes = 1 << size;
		uint64_t off = (uint64_t)imm12 << size;
		const char *base = ps_arm64_rname(rn, true, true);
		const char *dst  = ps_arm64_rname(rt, false, is64);
		snprintf(ev->insn_base_reg, sizeof(ev->insn_base_reg), "%s", base);
		snprintf(ev->insn_dest_reg, sizeof(ev->insn_dest_reg), "%s", dst);
		ev->insn_has_off = true;
		ev->insn_off = (int64_t)off;
		ev->insn_size = bytes;
		ev->insn_is_write = is_load ? 0 : 1;
		snprintf(ev->insn_str, sizeof(ev->insn_str),
			 "%s%s %s, [%s, #0x%llx] (%dB)",
			 is_load ? "ldr" : "str",
			 size == 0 ? "b" : (size == 1 ? "h" : ""),
			 dst, base, (unsigned long long)off, bytes);
		return true;
	}
	/* LDUR/STUR / pre-index / post-index: xx11 1000 oo 0 imm9 idx nnnnn ttttt */
	if ((insn & 0x3b200000U) == 0x38000000U) {
		unsigned int opc = (insn >> 22) & 3U;
		unsigned int idx = (insn >> 10) & 3U;
		int64_t imm9 = (int64_t)((insn >> 12) & 0x1ffU);
		if (imm9 & 0x100) imm9 -= 0x200;
		if (idx == 0 || idx == 1 || idx == 3) {
			bool is_load = (opc != 0);
			bool is64 = (size == 3 || opc == 2);
			int bytes = 1 << size;
			const char *base = ps_arm64_rname(rn, true, true);
			const char *dst  = ps_arm64_rname(rt, false, is64);
			const char *mnem = (idx == 0) ? (is_load ? "ldur" : "stur") : (is_load ? "ldr" : "str");
			snprintf(ev->insn_base_reg, sizeof(ev->insn_base_reg), "%s", base);
			snprintf(ev->insn_dest_reg, sizeof(ev->insn_dest_reg), "%s", dst);
			ev->insn_has_off = true;
			ev->insn_off = (idx == 1) ? 0 : imm9;
			ev->insn_size = bytes;
			ev->insn_is_write = is_load ? 0 : 1;
			if (idx == 1)
				snprintf(ev->insn_str, sizeof(ev->insn_str), "%s %s, [%s], #%lld (%dB post-idx)",
					 mnem, dst, base, (long long)imm9, bytes);
			else if (idx == 3)
				snprintf(ev->insn_str, sizeof(ev->insn_str), "%s %s, [%s, #%lld]! (%dB pre-idx)",
					 mnem, dst, base, (long long)imm9, bytes);
			else
				snprintf(ev->insn_str, sizeof(ev->insn_str), "%s %s, [%s, #%lld] (%dB)",
					 mnem, dst, base, (long long)imm9, bytes);
			return true;
		}
	}
	/* LDR/STR (register offset): xx11 1000 oo 1 Rm opt S 10 Rn Rt */
	if ((insn & 0x3b200c00U) == 0x38200800U) {
		unsigned int opc = (insn >> 22) & 3U;
		unsigned int rm = (insn >> 16) & 31U;
		bool is_load = (opc != 0);
		int bytes = 1 << size;
		const char *base = ps_arm64_rname(rn, true, true);
		const char *idxr = ps_arm64_rname(rm, false, true);
		const char *dst  = ps_arm64_rname(rt, false, size == 3 || opc == 2);
		snprintf(ev->insn_base_reg, sizeof(ev->insn_base_reg), "%s", base);
		snprintf(ev->insn_dest_reg, sizeof(ev->insn_dest_reg), "%s", dst);
		ev->insn_size = bytes;
		ev->insn_is_write = is_load ? 0 : 1;
		snprintf(ev->insn_str, sizeof(ev->insn_str), "%s %s, [%s, %s] (%dB)",
			 is_load ? "ldr" : "str", dst, base, idxr, bytes);
		return true;
	}
	/* LDP/STP: x010 100x L imm7 Rt2 Rn Rt */
	if ((insn & 0x3a000000U) == 0x28000000U) {
		unsigned int opc = (insn >> 30) & 3U;
		unsigned int mode = (insn >> 23) & 3U;
		bool is_load = ((insn >> 22) & 1U) != 0;
		unsigned int rt2 = (insn >> 10) & 31U;
		int64_t imm7 = (int64_t)((insn >> 15) & 0x7fU);
		int scale = (opc == 2) ? 3 : 2;
		int bytes = 2 * (1 << scale);
		const char *base = ps_arm64_rname(rn, true, true);
		const char *d1 = ps_arm64_rname(rt, false, opc == 2);
		const char *d2 = ps_arm64_rname(rt2, false, opc == 2);
		if (imm7 & 0x40) imm7 -= 0x80;
		imm7 <<= scale;
		snprintf(ev->insn_base_reg, sizeof(ev->insn_base_reg), "%s", base);
		snprintf(ev->insn_dest_reg, sizeof(ev->insn_dest_reg), "%s", d1);
		ev->insn_has_off = true;
		ev->insn_off = (mode == 1) ? 0 : imm7;
		ev->insn_size = bytes;
		ev->insn_is_write = is_load ? 0 : 1;
		snprintf(ev->insn_str, sizeof(ev->insn_str), "%s %s, %s, [%s, #%lld]%s (%dB pair)",
			 is_load ? "ldp" : "stp", d1, d2, base, (long long)imm7,
			 mode == 3 ? "!" : "", bytes);
		return true;
	}
	/* LDXR/STXR/LDAR/STLR: xx00 1000 o L Rs o0 Rt2 Rn Rt */
	if ((insn & 0x3f000000U) == 0x08000000U) {
		bool is_load = ((insn >> 22) & 1U) != 0;
		bool is_acq_rel = ((insn >> 23) & 1U) != 0;
		int bytes = 1 << size;
		const char *base = ps_arm64_rname(rn, true, true);
		const char *dst  = ps_arm64_rname(rt, false, size == 3);
		const char *mnem = is_acq_rel ? (is_load ? "ldar" : "stlr") : (is_load ? "ldxr" : "stxr");
		snprintf(ev->insn_base_reg, sizeof(ev->insn_base_reg), "%s", base);
		snprintf(ev->insn_dest_reg, sizeof(ev->insn_dest_reg), "%s", dst);
		ev->insn_has_off = true;
		ev->insn_off = 0;
		ev->insn_size = bytes;
		ev->insn_is_write = is_load ? 0 : 1;
		snprintf(ev->insn_str, sizeof(ev->insn_str), "%s %s, [%s] (%dB)", mnem, dst, base, bytes);
		return true;
	}
	return false;
}

static const char *ps_x86_rname(int idx)
{
	static const char *const n[16] = {
		"RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
		"R8","R9","R10","R11","R12","R13","R14","R15"
	};
	return n[idx & 15];
}

static bool ps_decode_x86_insn(const uint8_t *b, int n, struct ps_event *ev)
{
	int p = 0;
	uint8_t rex = 0, op;
	bool has_0f = false, is_66 = false;
	bool is_store = false, has_imm = false;
	int width = 4;

	/* Consume legacy prefixes & REX */
	while (p < n) {
		uint8_t c = b[p];
		if (c == 0x66) { is_66 = true; p++; }
		else if (c == 0x67 || c == 0xf2 || c == 0xf3 ||
			 c == 0x26 || c == 0x2e || c == 0x36 ||
			 c == 0x3e || c == 0x64 || c == 0x65) { p++; }
		else if (c >= 0x40 && c <= 0x4f) { rex = c; p++; break; }
		else break;
	}
	if (p >= n) return false;
	op = b[p++];
	if (op == 0x0f && p < n) { has_0f = true; op = b[p++]; }

	if (!has_0f) {
		if (op == 0x8b) { is_store = false; width = (rex & 8) ? 8 : (is_66 ? 2 : 4); }
		else if (op == 0x89) { is_store = true; width = (rex & 8) ? 8 : (is_66 ? 2 : 4); }
		else if (op == 0x8a) { is_store = false; width = 1; }
		else if (op == 0x88) { is_store = true; width = 1; }
		else if (op == 0xc6) { is_store = true; width = 1; has_imm = true; }
		else if (op == 0xc7) { is_store = true; width = (rex & 8) ? 8 : (is_66 ? 2 : 4); has_imm = true; }
		else return false;
	} else {
		if (op == 0xb6 || op == 0xbe) { is_store = false; width = 1; }
		else if (op == 0xb7 || op == 0xbf) { is_store = false; width = 2; }
		else return false;
	}
	if (p >= n) return false;
	{
		uint8_t modrm = b[p++];
		int mod = (modrm >> 6) & 3;
		int reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
		int rm  = (modrm & 7) | ((rex & 1) ? 8 : 0);
		int base = rm;
		bool rip_rel = false;
		bool no_base = false, has_index = false;
		int index_reg = 0, scale = 0;
		int64_t disp = 0;

		if (mod == 3) return false; /* register-only */
		if ((rm & 7) == 4) {
			uint8_t sib;

			if (p >= n) return false;
			sib = b[p++];
			base = (sib & 7) | ((rex & 1) ? 8 : 0);
			scale = (sib >> 6) & 3;
			/* Index field 4 means "no index" unless REX.X extends it. */
			if (((sib >> 3) & 7) != 4 || (rex & 2)) {
				has_index = true;
				index_reg = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
			}
			/* mod=0, base=5 selects disp32 with no base register. */
			if (mod == 0 && (sib & 7) == 5)
				no_base = true;
		}
		if (mod == 0 && (rm & 7) == 5) {
			rip_rel = true;
			if (p + 4 <= n) {
				int32_t d;
				memcpy(&d, b + p, 4);
				disp = d;
			}
		} else if (mod == 0 && no_base) {
			if (p + 4 <= n) {
				int32_t d;
				memcpy(&d, b + p, 4);
				disp = d;
			}
		} else if (mod == 1 && p < n) {
			disp = (int8_t)b[p];
		} else if (mod == 2 && p + 4 <= n) {
			int32_t d;
			memcpy(&d, b + p, 4);
			disp = d;
		}
		{
			char eabuf[96];
			const char *bname = rip_rel ? "RIP" : (no_base ? "abs" : ps_x86_rname(base));
			const char *rname = has_imm ? "imm" : ps_x86_rname(reg);
			const char *mnem = has_0f ? ((op == 0xb6 || op == 0xb7) ? "movzx" : "movsx") : "mov";
			size_t el;

			snprintf(eabuf, sizeof(eabuf), "%s", bname);
			el = strlen(eabuf);
			if (has_index && el < sizeof(eabuf))
				snprintf(eabuf + el, sizeof(eabuf) - el, "+%s*%d",
					 ps_x86_rname(index_reg), 1 << scale);
			snprintf(ev->insn_base_reg, sizeof(ev->insn_base_reg), "%s", bname);
			if (!has_imm)
				snprintf(ev->insn_dest_reg, sizeof(ev->insn_dest_reg), "%s", rname);
			ev->insn_has_off = true;
			ev->insn_off = disp;
			ev->insn_size = width;
			ev->insn_is_write = is_store ? 1 : 0;
			if (is_store)
				snprintf(ev->insn_str, sizeof(ev->insn_str),
					 "%s [%s%s0x%llx], %s (%dB)", mnem, eabuf,
					 disp < 0 ? "-" : "+",
					 (unsigned long long)(disp < 0 ? -disp : disp),
					 rname, width);
			else
				snprintf(ev->insn_str, sizeof(ev->insn_str),
					 "%s %s, [%s%s0x%llx] (%dB)", mnem, rname, eabuf,
					 disp < 0 ? "-" : "+",
					 (unsigned long long)(disp < 0 ? -disp : disp),
					 width);
			return true;
		}
	}
}

static void ps_parse_code_line(const char *s, struct ps_event *ev)
{
	const char *p = s + 5; /* after "Code:" */
	while (*p == ' ' || *p == '\t') p++;
	if ((ev->arch == ARCH_ARM64 || ev->arch == ARCH_UNKNOWN) && strchr(p, '(')) {
		const char *lp = strchr(p, '(');
		uint32_t insn = (uint32_t)strtoul(lp + 1, NULL, 16);
		if (insn != 0)
			ps_decode_arm64_insn(insn, ev);
	} else if ((ev->arch == ARCH_X86_64 || ev->arch == ARCH_UNKNOWN) && strchr(p, '<')) {
		const char *lt = strchr(p, '<');
		uint8_t bytes[16];
		int nb = 0;
		const char *q = lt + 1;
		while (*q && nb < 16) {
			while (*q == ' ' || *q == '>' || *q == '\t') q++;
			if (!isxdigit((unsigned char)*q)) break;
			bytes[nb++] = (uint8_t)strtoul(q, NULL, 16);
			while (isxdigit((unsigned char)*q)) q++;
		}
		if (nb > 0)
			ps_decode_x86_insn(bytes, nb, ev);
	}
}

/* ---- Register & metadata line parsers ---- */

static void ps_extract_addr_from_sym(const char *sym, bool *has, uint64_t *addr)
{
	const char *lb = strstr(sym, "[<");
	if (lb) {
		char *end = NULL;
		unsigned long long v = strtoull(lb + 2, &end, 16);
		if (end && end > lb + 2) {
			*has = true;
			*addr = (uint64_t)v;
		}
	}
}

static void ps_parse_pc_lr_line(const char *s, struct ps_event *ev, struct ps_report *rep)
{
	const char *p_pc = strstr(s, "pc :");
	const char *p_lr = strstr(s, "lr :");
	const char *p_pstate = strstr(s, "pstate:");
	const char *p_psr = strstr(s, "psr:");
	if (!p_pc) p_pc = strstr(s, "pc:");
	if (!p_lr) p_lr = strstr(s, "lr:");

	if (p_psr) {
		ev->arch = ARCH_ARM32;
		rep->arch = ARCH_ARM32;
		ev->has_cpsr = true;
		ev->cpsr_val = (uint64_t)strtoull(p_psr + 4, NULL, 16);
	} else if (p_pstate) {
		ev->arch = ARCH_ARM64;
		rep->arch = ARCH_ARM64;
		ev->has_pstate = true;
		ev->pstate_val = (uint64_t)strtoull(p_pstate + 7, NULL, 16);
	} else if (ev->arch == ARCH_UNKNOWN && p_pc) {
		ev->arch = ARCH_ARM64;
		if (rep->arch == ARCH_UNKNOWN) rep->arch = ARCH_ARM64;
	}

	if (p_pc) {
		const char *v = strchr(p_pc, ':') + 1;
		const char *end = v + strlen(v);
		size_t l;
		while (*v == ' ') v++;
		if (p_lr && p_lr > v) end = p_lr;
		else if (p_pstate && p_pstate > v) end = p_pstate;
		else if (p_psr && p_psr > v) end = p_psr;
		while (end > v && (end[-1] == ' ' || end[-1] == '\t')) end--;
		l = (size_t)(end - v);
		if (l >= sizeof(ev->pc_sym)) l = sizeof(ev->pc_sym) - 1;
		memcpy(ev->pc_sym, v, l);
		ev->pc_sym[l] = '\0';
		ps_extract_addr_from_sym(ev->pc_sym, &ev->has_pc_addr, &ev->pc_addr);
	}
	if (p_lr) {
		const char *v = strchr(p_lr, ':') + 1;
		const char *end = v + strlen(v);
		size_t l;
		while (*v == ' ') v++;
		if (p_pstate && p_pstate > v) end = p_pstate;
		else if (p_psr && p_psr > v) end = p_psr;
		while (end > v && (end[-1] == ' ' || end[-1] == '\t')) end--;
		l = (size_t)(end - v);
		if (l >= sizeof(ev->lr_sym)) l = sizeof(ev->lr_sym) - 1;
		memcpy(ev->lr_sym, v, l);
		ev->lr_sym[l] = '\0';
		ps_extract_addr_from_sym(ev->lr_sym, &ev->has_lr_addr, &ev->lr_addr);
	}
}

static void ps_parse_reg_pairs(struct ps_event *ev, const char *line)
{
	const char *p = line;
	while (*p) {
		char name[16];
		unsigned long long v = 0;
		size_t ni = 0;
		while (*p == ' ' || *p == '\t' || *p == ',') p++;
		if (!*p) break;

		if ((p[0] == 'x' && isdigit((unsigned char)p[1])) ||
		    (p[0] == 'r' && isdigit((unsigned char)p[1])) ||
		    (p[0] == 'R' && (p[1] == 'A' || p[1] == 'B' || p[1] == 'C' || p[1] == 'D' ||
				     p[1] == 'S' || p[1] == 'I' || p[1] == '8' || p[1] == '9' ||
				     p[1] == '0' || p[1] == '1')) ||
		    strncmp(p, "ORIG_RAX:", 9) == 0 ||
		    strncmp(p, "EFLAGS:", 7) == 0 ||
		    strncmp(p, "CS:", 3) == 0 ||
		    strncmp(p, "FS:", 3) == 0 || strncmp(p, "GS:", 3) == 0 ||
		    strncmp(p, "knlGS:", 6) == 0 || strncmp(p, "PKRU:", 5) == 0 ||
		    strncmp(p, "CR0:", 4) == 0 || strncmp(p, "CR2:", 4) == 0 ||
		    strncmp(p, "CR3:", 4) == 0 || strncmp(p, "CR4:", 4) == 0 ||
		    strncmp(p, "sp ", 3) == 0 || strncmp(p, "sp:", 3) == 0 ||
		    strncmp(p, "fp ", 3) == 0 || strncmp(p, "fp:", 3) == 0 ||
		    strncmp(p, "ip ", 3) == 0 || strncmp(p, "ip:", 3) == 0 ||
		    strncmp(p, "pc ", 3) == 0 || strncmp(p, "lr ", 3) == 0) {
			while (*p && (isalnum((unsigned char)*p) || *p == '_') && ni + 1 < sizeof(name))
				name[ni++] = *p++;
			name[ni] = '\0';
			while (*p == ' ' || *p == '\t') p++;
			if (*p != ':') continue;
			p++;
			while (*p == ' ' || *p == '\t') p++;
			if (isxdigit((unsigned char)*p)) {
				char *end = NULL;
				v = strtoull(p, &end, 16);
				if (end && end > p) {
					/* Handle x86 selector:offset (e.g. RSP: 0018:ffff...) */
					if (*end == ':' && isxdigit((unsigned char)end[1])) {
						char *end2 = NULL;
						unsigned long long off = strtoull(end + 1, &end2, 16);
						if (end2 && end2 > end + 1) {
							if (strcmp(name, "RSP") == 0)
								ps_find_or_add_reg(ev, "SS", (uint64_t)v);
							else if (strcmp(name, "RIP") == 0) {
								ev->has_cs = true;
								ev->cs_val = (uint64_t)v;
							}
							v = off;
							end = end2;
						}
					}
					/* Normalize R08/R09 -> R8/R9 (in-place, 3 bytes each) */
					if (strcmp(name, "R08") == 0) memcpy(name, "R8", 3);
					else if (strcmp(name, "R09") == 0) memcpy(name, "R9", 3);

					if (strcmp(name, "sp") == 0 || strcmp(name, "RSP") == 0 || strcmp(name, "r13") == 0) {
						ev->has_sp = true;
						ev->sp_val = (uint64_t)v;
					}
					if (strcmp(name, "EFLAGS") == 0) {
						ev->has_eflags = true;
						ev->eflags_val = (uint64_t)v;
					} else if (strcmp(name, "CS") == 0) {
						ev->has_cs = true;
						ev->cs_val = (uint64_t)v;
					} else if (strcmp(name, "CR0") == 0) {
						ev->has_cr0 = true;
						ev->cr0_val = (uint64_t)v;
					} else if (strcmp(name, "CR3") == 0) {
						ev->has_cr3 = true;
						ev->cr3_val = (uint64_t)v;
					} else if (strcmp(name, "CR4") == 0) {
						ev->has_cr4 = true;
						ev->cr4_val = (uint64_t)v;
					} else if (strcmp(name, "CR2") == 0) {
						ev->arch = ARCH_X86_64;
						if (!ev->has_fault_addr) {
							ev->has_fault_addr = true;
							ev->fault_addr = (uint64_t)v;
						}
						ps_find_or_add_reg(ev, "CR2", (uint64_t)v);
					} else if (strcmp(name, "pc") != 0 && strcmp(name, "lr") != 0 &&
						   strcmp(name, "RIP") != 0) {
						ps_find_or_add_reg(ev, name, (uint64_t)v);
					}
					p = end;
					continue;
				}
			}
		}
		while (*p && *p != ' ' && *p != '\t') p++;
	}
}

static void ps_parse_mem_layout_line(const char *s, struct ps_report *rep)
{
	const char *colon, *dash;
	char label[24];
	unsigned long long st, en;
	char *end1 = NULL, *end2 = NULL;
	size_t l = 0;

	if (rep->nranges >= PSTORE_MAX_RANGES) return;
	colon = strchr(s, ':');
	dash = colon ? strchr(colon + 1, '-') : NULL;
	if (!colon || !dash) return;
	while (l + 1 < sizeof(label) && s + l < colon && s[l] != ' ' && s[l] != '\t') {
		label[l] = s[l];
		l++;
	}
	label[l] = '\0';
	if (!label[0]) return;
	st = strtoull(colon + 1, &end1, 16);
	en = strtoull(dash + 1, &end2, 16);
	if (end1 == colon + 1 || end2 == dash + 1 || en <= st || st < 0x10000000ULL)
		return;

	if (strcmp(label, "modules") == 0) ps_set(rep->ranges[rep->nranges].name, sizeof(rep->ranges[rep->nranges].name), "module");
	else if (strcmp(label, "vmalloc") == 0) ps_set(rep->ranges[rep->nranges].name, sizeof(rep->ranges[rep->nranges].name), "vmalloc");
	else if (strcmp(label, "vmemmap") == 0) ps_set(rep->ranges[rep->nranges].name, sizeof(rep->ranges[rep->nranges].name), "vmemmap");
	else if (strcmp(label, "memory") == 0) ps_set(rep->ranges[rep->nranges].name, sizeof(rep->ranges[rep->nranges].name), "linear");
	else if (label[0] == '.') ps_set(rep->ranges[rep->nranges].name, sizeof(rep->ranges[rep->nranges].name), "text");
	else snprintf(rep->ranges[rep->nranges].name, sizeof(rep->ranges[rep->nranges].name), "%s", label);

	rep->ranges[rep->nranges].start = (uint64_t)st;
	rep->ranges[rep->nranges].end = (uint64_t)en;
	rep->nranges++;
}

static void ps_add_timeline(struct ps_report *rep, bool has_ts, double ts,
			    int severity, const char *tag, const char *text)
{
	struct ps_tl_item *it;
	if (rep->ntimeline >= PSTORE_MAX_TIMELINE)
		return;
	it = &rep->timeline[rep->ntimeline++];
	it->has_ts = has_ts;
	it->ts = ts;
	it->severity = severity;
	snprintf(it->tag, sizeof(it->tag), "%.*s", (int)(sizeof(it->tag) - 1), tag);
	snprintf(it->text, sizeof(it->text), "%.*s", (int)(sizeof(it->text) - 1), text);
}

static void ps_pick_culprit(struct ps_event *ev)
{
	int i;
	ev->culprit_idx = -1;
	for (i = 0; i < ev->nframes; i++) {
		if (!ev->frames[i].uncertain && strcmp(ev->frames[i].role, "driver/mod") == 0) {
			ev->culprit_idx = i;
			ev->frames[i].is_culprit = true;
			return;
		}
	}
	for (i = 0; i < ev->nframes; i++) {
		if (ev->frames[i].uncertain) continue;
		if (strcmp(ev->frames[i].role, "panic/die") != 0 &&
		    strcmp(ev->frames[i].role, "fault") != 0 &&
		    strcmp(ev->frames[i].role, "irq/sched") != 0) {
			ev->culprit_idx = i;
			ev->frames[i].is_culprit = true;
			return;
		}
	}
	if (ev->nframes > 0) {
		ev->culprit_idx = 0;
		ev->frames[0].is_culprit = true;
	}
}

/* Post-parse enrichment once arch, regs, Code:, and memory layout are all collected. */
static void ps_finalize_event(struct ps_event *ev, const struct ps_report *rep)
{
	int i;
	bool is_la57 = (ev->has_cr4 && (ev->cr4_val & (1ULL << 12)));
	bool pan_set = (ev->has_pstate && (ev->pstate_val & (1ULL << 22)));
	int best_reg_idx = -1;
	uint64_t best_off = 0x1000ULL;

	if (ev->arch == ARCH_UNKNOWN && rep->arch != ARCH_UNKNOWN)
		ev->arch = rep->arch;
	if (rep->has_kaslr && !ev->has_kaslr) {
		ev->has_kaslr = true;
		ev->kaslr_offset = rep->kaslr_offset;
	}

	/* Decode oops_code according to finalized arch */
	if (ev->has_oops_code) {
		if (ev->arch == ARCH_ARM64 && !ev->has_esr) {
			ev->has_esr = true;
			ev->esr_val = ev->oops_code;
		} else if (ev->arch == ARCH_ARM32) {
			char fnote[144];
			ps_decode_arm32_fsr(ev->oops_code, ev, fnote, sizeof(fnote));
			ps_add_reg_note(ev, "fsr", ev->oops_code, fnote, true);
		} else if (ev->arch == ARCH_X86_64 && !ev->has_pf_err) {
			ev->has_pf_err = true;
			ev->pf_err = ev->oops_code;
		}
	}

	if (ev->has_esr) {
		char enote[192];
		ps_decode_esr(ev->esr_val, ev, enote, sizeof(enote));
		ps_add_reg_note(ev, "esr", ev->esr_val, enote, true);
	}
	if (ev->has_pstate) {
		char pnote[192];
		ps_decode_pstate(ev->pstate_val, pnote, sizeof(pnote), &ev->el1t_sp0);
		ps_add_reg_note(ev, "pstate", ev->pstate_val, pnote, true);
	}
	if (ev->has_cpsr) {
		char cnote[144];
		ps_decode_cpsr(ev->cpsr_val, cnote, sizeof(cnote));
		ps_add_reg_note(ev, "cpsr", ev->cpsr_val, cnote, true);
	}
	if (ev->has_eflags) {
		char fnote[144];
		ps_decode_eflags(ev->eflags_val, fnote, sizeof(fnote));
		ps_add_reg_note(ev, "eflags", ev->eflags_val, fnote, true);
	}
	if (ev->has_pf_err) {
		char pfn[192];
		ps_decode_pf_err(ev->pf_err, ev, pfn, sizeof(pfn));
		ps_add_reg_note(ev, "pf_err", ev->pf_err, pfn, true);
	}
	if (ev->has_cs) {
		char csn[48];
		snprintf(csn, sizeof(csn), "ring %llu (%s)",
			 (unsigned long long)(ev->cs_val & 3ULL),
			 (ev->cs_val & 3ULL) == 0 ? "kernel" : "user");
		ps_add_reg_note(ev, "CS", ev->cs_val, csn, true);
	}
	if (ev->has_cr0) {
		char cn[96];
		ps_decode_cr("CR0", ev->cr0_val, cn, sizeof(cn));
		ps_add_reg_note(ev, "CR0", ev->cr0_val, cn, true);
	}
	if (ev->has_cr3) {
		char cn[96];
		ps_decode_cr("CR3", ev->cr3_val, cn, sizeof(cn));
		ps_add_reg_note(ev, "CR3", ev->cr3_val, cn, true);
	}
	if (ev->has_cr4) {
		char cn[96];
		ps_decode_cr("CR4", ev->cr4_val, cn, sizeof(cn));
		ps_add_reg_note(ev, "CR4", ev->cr4_val, cn, true);
	}

	/* Annotate every general/special register with value analysis, region, and fixed role */
	for (i = 0; i < ev->nregs; i++) {
		struct ps_reg *r = &ev->regs[i];
		bool is_special = (strcmp(r->name, "esr") == 0 || strcmp(r->name, "fsr") == 0 ||
				   strcmp(r->name, "pstate") == 0 || strcmp(r->name, "cpsr") == 0 ||
				   strcmp(r->name, "eflags") == 0 || strcmp(r->name, "pf_err") == 0 ||
				   strcmp(r->name, "CS") == 0 || strcmp(r->name, "SS") == 0 ||
				   strcmp(r->name, "PKRU") == 0 ||
				   strcmp(r->name, "CR0") == 0 || strcmp(r->name, "CR3") == 0 ||
				   strcmp(r->name, "CR4") == 0);

		if (strcmp(r->name, "ORIG_RAX") == 0) {
			if (r->val == 0xffffffffffffffffULL) {
				snprintf(r->note, sizeof(r->note), "not a syscall (-1)");
				r->interesting = false;
			} else {
				snprintf(r->note, sizeof(r->note), "syscall #%llu", (unsigned long long)r->val);
				r->interesting = true;
			}
		} else if (!is_special) {
			r->interesting = ps_annotate_ptr(r->val, ev->arch, is_la57,
							 r->note, sizeof(r->note),
							 r->err_name, sizeof(r->err_name));
			{
				const char *regn = ps_classify_region(r->val, ev->arch, rep, ev, is_la57);
				if (regn[0])
					snprintf(r->region, sizeof(r->region), "%s", regn);
			}
		}

		/* Only fixed hardware role or decoded-instruction role */
		{
			const char *frole = ps_fixed_reg_role(r->name);
			if (frole[0])
				snprintf(r->role, sizeof(r->role), "%s", frole);
			if (ev->insn_base_reg[0] && strcasecmp(r->name, ev->insn_base_reg) == 0) {
				snprintf(r->role, sizeof(r->role), "base of faulting access");
				r->interesting = true;
			} else if (ev->insn_dest_reg[0] && strcasecmp(r->name, ev->insn_dest_reg) == 0 && !r->role[0]) {
				snprintf(r->role, sizeof(r->role),
					 ev->insn_is_write == 1 ? "src of faulting store" : "dst of faulting load");
			}
		}
	}

	/* Fault address enrichment: region, errno, UAF poison, bad func ptr, PAN/SMAP, base+off */
	if (ev->has_fault_addr) {
		char ftmp[144];
		const char *freg = ps_classify_region(ev->fault_addr, ev->arch, rep, ev, is_la57);
		if (freg[0])
			snprintf(ev->fault_region, sizeof(ev->fault_region), "%s", freg);
		ps_annotate_ptr(ev->fault_addr, ev->arch, is_la57, ftmp, sizeof(ftmp),
				ev->fault_errno, sizeof(ev->fault_errno));
		if (ps_is_uaf_poison(ev->fault_addr))
			ev->uaf_poison = true;

		/* Bad function-pointer call */
		if ((ev->has_pc_addr && ev->pc_addr == ev->fault_addr) ||
		    (ev->arch == ARCH_ARM64 && (ev->esr_ec == 0x20 || ev->esr_ec == 0x21))) {
			ev->bad_func_ptr = true;
		}
		/* PAN violation (ARM64) */
		if (ev->arch == ARCH_ARM64 && pan_set && strcmp(ev->fault_region, "user") == 0 &&
		    (ev->esr_fsc >= 0x0c && ev->esr_fsc <= 0x0f)) {
			ev->pan_violation = true;
		}
		/* SMAP violation (x86_64) */
		if (ev->arch == ARCH_X86_64 && strcmp(ev->fault_region, "user") == 0 &&
		    (!ev->has_cs || (ev->cs_val & 3ULL) == 0) &&
		    (!ev->has_eflags || !(ev->eflags_val & (1ULL << 18))) &&
		    (!ev->has_cr4 || (ev->cr4_val & (1ULL << 21)))) {
			if (ev->has_pf_err && (ev->pf_err & 1ULL))
				ev->smap_violation = true;
		}

		/* Correlate fault address with register bases: 0 <= fault - reg < 0x1000 */
		for (i = 0; i < ev->nregs; i++) {
			struct ps_reg *r = &ev->regs[i];
			if (strcmp(r->name, "CR2") == 0 || strcmp(r->name, "esr") == 0 ||
			    strcmp(r->name, "fsr") == 0 || strcmp(r->name, "pstate") == 0 ||
			    strcmp(r->name, "cpsr") == 0 || strcmp(r->name, "eflags") == 0 ||
			    strcmp(r->name, "pf_err") == 0 || strcmp(r->name, "ORIG_RAX") == 0 ||
			    strcmp(r->name, "CR0") == 0 || strcmp(r->name, "CR3") == 0 ||
			    strcmp(r->name, "CR4") == 0 || strcmp(r->name, "CS") == 0 ||
			    strcmp(r->name, "SS") == 0 || strcmp(r->name, "PKRU") == 0 ||
			    strcmp(r->name, "FS") == 0 || strcmp(r->name, "GS") == 0 ||
			    strcmp(r->name, "knlGS") == 0)
				continue;
			if (ev->fault_addr >= r->val && (ev->fault_addr - r->val) < 0x1000ULL) {
				uint64_t off = ev->fault_addr - r->val;
				bool is_insn_base = (ev->insn_base_reg[0] &&
						     strcasecmp(r->name, ev->insn_base_reg) == 0);
				if (is_insn_base || best_reg_idx < 0 || off < best_off) {
					best_reg_idx = i;
					best_off = off;
					if (is_insn_base) break;
				}
			}
			if (ps_is_uaf_poison(r->val) && ev->insn_base_reg[0] &&
			    strcasecmp(r->name, ev->insn_base_reg) == 0) {
				ev->uaf_poison = true;
			}
		}
		if (best_reg_idx >= 0) {
			struct ps_reg *br = &ev->regs[best_reg_idx];
			char extra[64];
			snprintf(ev->fault_base_reg, sizeof(ev->fault_base_reg), "%s", br->name);
			ev->has_fault_off = true;
			ev->fault_off = best_off;
			snprintf(extra, sizeof(extra), "fault = %s + 0x%llx",
				 br->name, (unsigned long long)best_off);
			ps_append_note(br, extra);
			br->interesting = true;
		}
	}

	ps_pick_culprit(ev);
}

static void ps_analyze_lines(char **lines, size_t nlines, const struct ps_opts *o, struct ps_report *rep)
{
	size_t i;
	struct ps_event *cur = NULL;
	bool in_calltrace = false;
	bool in_memlayout = false;

	rep->primary_idx = -1;
	rep->panic_idx = -1;

	for (i = 0; i < nlines; i++) {
		bool has_ts = false;
		double ts = 0.0;
		const char *s = ps_strip_prefix(lines[i], &has_ts, &ts);
		if (!s || !*s) {
			in_memlayout = false;
			continue;
		}

		if (!rep->pstore_header[0] &&
		    (strncmp(s, "Panic#", 6) == 0 || strncmp(s, "Oops#", 5) == 0 ||
		     strncmp(s, "Emergency#", 10) == 0 || strncmp(s, "Shutdown#", 9) == 0)) {
			snprintf(rep->pstore_header, sizeof(rep->pstore_header), "%.*s",
				 (int)(sizeof(rep->pstore_header) - 1), s);
			continue;
		}
		if (!rep->kernel_ver[0] && strncmp(s, "Linux version ", 14) == 0) {
			snprintf(rep->kernel_ver, sizeof(rep->kernel_ver), "%.*s",
				 (int)(sizeof(rep->kernel_ver) - 1), s + 14);
		}
		if (!rep->hardware[0] && strncmp(s, "Hardware name:", 14) == 0) {
			const char *hw = s + 14;
			while (*hw == ' ') hw++;
			snprintf(rep->hardware, sizeof(rep->hardware), "%.*s",
				 (int)(sizeof(rep->hardware) - 1), hw);
		}
		if (strncmp(s, "Virtual kernel memory layout", 28) == 0) {
			in_memlayout = true;
			continue;
		}
		if (in_memlayout) {
			if (strchr(s, ':') && strchr(s, '-')) {
				ps_parse_mem_layout_line(s, rep);
				continue;
			}
			in_memlayout = false;
		}
		if (strncmp(s, "Kernel Offset:", 14) == 0) {
			const char *kp = s + 14;
			while (*kp == ' ') kp++;
			if (strncmp(kp, "disabled", 8) != 0 && isxdigit((unsigned char)*kp)) {
				char *end = NULL;
				unsigned long long ko = strtoull(kp, &end, 16);
				if (end && end > kp) {
					rep->has_kaslr = true;
					rep->kaslr_offset = (uint64_t)ko;
					{
						const char *fp = strstr(end, "from ");
						if (fp)
							rep->kaslr_base = (uint64_t)strtoull(fp + 5, NULL, 16);
					}
					if (cur) {
						cur->has_kaslr = true;
						cur->kaslr_offset = (uint64_t)ko;
					}
				}
			}
			in_calltrace = false;
			continue;
		}

		/* Detect start of major crash/oops/warning events */
		{
			int ev_kind = 0;
			const char *tl_tag = NULL;
			int tl_sev = TL_CASCADE;

			if (strstr(s, "Kernel panic - not syncing:")) {
				ev_kind = EV_PANIC; tl_tag = "PANIC"; tl_sev = TL_PANIC;
			} else if (strstr(s, "Unable to handle kernel NULL pointer dereference") ||
				   strstr(s, "Unable to handle kernel paging request") ||
				   strstr(s, "Internal error: Oops") ||
				   strstr(s, "BUG: unable to handle page fault") ||
				   strstr(s, "BUG: kernel NULL pointer dereference") ||
				   strstr(s, "Oops:") ||
				   strstr(s, "general protection fault:")) {
				ev_kind = EV_OOPS; tl_tag = "OOPS";
			} else if (strstr(s, "SError Interrupt") || strstr(s, "synchronous external abort")) {
				ev_kind = EV_SERROR; tl_tag = "SERROR";
			} else if (strstr(s, "kernel BUG at ") || strstr(s, "BUG: KASAN:") ||
				   strstr(s, "UBSAN:") || strstr(s, "stack-protector:")) {
				ev_kind = EV_BUG; tl_tag = "BUG";
			} else if (strstr(s, "soft lockup") || strstr(s, "hard LOCKUP") ||
				   strstr(s, "blocked for more than")) {
				ev_kind = EV_SOFTLOCK; tl_tag = "LOCKUP";
			} else if (strstr(s, "rcu_sched self-detected stall") ||
				   strstr(s, "rcu_preempt self-detected stall") ||
				   strstr(s, "detected stalls on CPUs")) {
				ev_kind = EV_RCU_STALL; tl_tag = "RCU-STALL";
			} else if (strstr(s, "Out of memory: Killed process") || strstr(s, "panic_on_oom")) {
				ev_kind = EV_OOM; tl_tag = "OOM";
			} else if (strncmp(s, "WARNING: CPU:", 13) == 0 || strstr(s, "WARNING: at ")) {
				ev_kind = EV_WARN; tl_tag = "WARNING";
			}

			if (cur && cur->kind == EV_OOPS && cur->nframes == 0 && cur->nregs == 0 &&
			    !cur->pc_sym[0] && !cur->has_oops_code &&
			    (strstr(s, "Internal error: Oops") || strstr(s, "Oops:"))) {
				const char *op = strstr(s, "Oops:");
				if (op) {
					const char *vp = op + 5;
					while (*vp == ' ') vp++;
					if (isxdigit((unsigned char)*vp)) {
						cur->has_oops_code = true;
						cur->oops_code = (uint64_t)strtoull(vp, NULL, 16);
					}
				}
				continue;
			}

			if (ev_kind != 0) {
				if (rep->nevents < PSTORE_MAX_EVENTS) {
					cur = &rep->events[rep->nevents];
					memset(cur, 0, sizeof(*cur));
					cur->kind = ev_kind;
					cur->has_ts = has_ts;
					cur->ts = ts;
					cur->line_idx = (int)i;
					cur->culprit_idx = -1;
					cur->esr_ec = -1;
					cur->esr_fsc = -1;
					cur->esr_wnr = -1;
					cur->insn_is_write = -1;
					snprintf(cur->header, sizeof(cur->header), "%.*s",
						 (int)(sizeof(cur->header) - 1), s);

					/* Extract Oops: <hex> (ARM64 ESR pre-4.19, ARM32 FSR, x86 PF err) */
					{
						const char *op = strstr(s, "Oops:");
						if (op) {
							const char *vp = op + 5;
							while (*vp == ' ') vp++;
							if (isxdigit((unsigned char)*vp)) {
								cur->has_oops_code = true;
								cur->oops_code = (uint64_t)strtoull(vp, NULL, 16);
							}
						}
					}

					if (ev_kind == EV_OOPS || ev_kind == EV_BUG || ev_kind == EV_SERROR || ev_kind == EV_WARN) {
						const char *at = strstr(s, "at virtual address ");
						if (at && (ev_kind == EV_OOPS || ev_kind == EV_BUG || ev_kind == EV_SERROR)) {
							cur->has_fault_addr = true;
							cur->fault_addr = (uint64_t)strtoull(at + 19, NULL, 16);
						}
						at = strstr(s, "address: ");
						if (!cur->has_fault_addr && at && (ev_kind == EV_OOPS || ev_kind == EV_BUG || ev_kind == EV_SERROR)) {
							cur->has_fault_addr = true;
							cur->fault_addr = (uint64_t)strtoull(at + 9, NULL, 16);
						}
						at = strstr(s, " at ");
						if (at && (ev_kind == EV_BUG || ev_kind == EV_WARN)) {
							snprintf(cur->source_loc, sizeof(cur->source_loc), "%.*s",
								 (int)(sizeof(cur->source_loc) - 1), at + 4);
						}
					}
					if (ev_kind == EV_PANIC) {
						const char *msg = strstr(s, "not syncing:");
						if (msg) {
							msg += 12;
							while (*msg == ' ') msg++;
							snprintf(cur->detail, sizeof(cur->detail), "%.*s",
								 (int)(sizeof(cur->detail) - 1), msg);
						}
						rep->panic_idx = rep->nevents;
					}
					{
						int new_rank = (ev_kind == EV_OOPS || ev_kind == EV_BUG || ev_kind == EV_SERROR) ? 3 :
							       (ev_kind == EV_SOFTLOCK || ev_kind == EV_RCU_STALL || ev_kind == EV_OOM) ? 2 :
							       (ev_kind == EV_WARN) ? 1 : 0;
						int cur_kind = (rep->primary_idx >= 0) ? rep->events[rep->primary_idx].kind : 0;
						int cur_rank = (cur_kind == EV_OOPS || cur_kind == EV_BUG || cur_kind == EV_SERROR) ? 3 :
							       (cur_kind == EV_SOFTLOCK || cur_kind == EV_RCU_STALL || cur_kind == EV_OOM) ? 2 :
							       (cur_kind == EV_WARN) ? 1 : 0;
						if (rep->primary_idx < 0 || new_rank > cur_rank) {
							if (rep->primary_idx >= 0) {
								int ti;
								for (ti = 0; ti < rep->ntimeline; ti++) {
									if (rep->timeline[ti].severity == TL_PRIMARY)
										rep->timeline[ti].severity = TL_CASCADE;
								}
							}
							rep->primary_idx = rep->nevents;
							if (ev_kind != EV_PANIC) tl_sev = TL_PRIMARY;
						}
					}
					rep->nevents++;
				}
				in_calltrace = false;
				ps_add_timeline(rep, has_ts, ts, tl_sev, tl_tag, s);
				continue;
			}
		}

		/* Pre-crash warning/error context for timeline (--warnings) */
		if (o->include_warnings && rep->nevents == 0) {
			if (strcasestr(s, "failed") || strcasestr(s, "error") ||
			    strcasestr(s, "thermal") || strcasestr(s, "watchdog") ||
			    strcasestr(s, "timeout") || strcasestr(s, "corrupt")) {
				ps_add_timeline(rep, has_ts, ts, TL_PREWARN, "PRE-ERR", s);
			}
		}

		if (!cur) continue;

		/* x86 #PF: error_code(0x0002) */
		if (strstr(s, "error_code(")) {
			const char *ec = strstr(s, "error_code(");
			cur->arch = ARCH_X86_64;
			rep->arch = ARCH_X86_64;
			cur->has_pf_err = true;
			cur->pf_err = (uint64_t)strtoull(ec + 11, NULL, 16);
			continue;
		}
		/* ARM32 Flags / Control / Table */
		if (strncmp(s, "Flags:", 6) == 0) {
			cur->arch = ARCH_ARM32;
			rep->arch = ARCH_ARM32;
			snprintf(cur->arm32_flags, sizeof(cur->arm32_flags), "%.*s",
				 (int)(sizeof(cur->arm32_flags) - 1), s + 6);
			continue;
		}
		if (strncmp(s, "Control:", 8) == 0) {
			const char *tp = strstr(s, "Table:");
			cur->arch = ARCH_ARM32;
			rep->arch = ARCH_ARM32;
			if (tp) {
				size_t cl = (size_t)(tp - (s + 8));
				while (cl > 0 && (s[8 + cl - 1] == ' ' || s[8 + cl - 1] == '\t')) cl--;
				if (cl >= sizeof(cur->arm32_control)) cl = sizeof(cur->arm32_control) - 1;
				memcpy(cur->arm32_control, s + 8, cl);
				cur->arm32_control[cl] = '\0';
				snprintf(cur->arm32_table, sizeof(cur->arm32_table), "%.*s",
					 (int)(sizeof(cur->arm32_table) - 1), tp + 6);
			} else {
				snprintf(cur->arm32_control, sizeof(cur->arm32_control), "%.*s",
					 (int)(sizeof(cur->arm32_control) - 1), s + 8);
			}
			continue;
		}
		if (strncmp(s, "Table:", 6) == 0) {
			snprintf(cur->arm32_table, sizeof(cur->arm32_table), "%.*s",
				 (int)(sizeof(cur->arm32_table) - 1), s + 6);
			continue;
		}
		/* Metadata: CPU / PID / Comm / Tainted */
		if (strncmp(s, "CPU:", 4) == 0 && strstr(s, "PID:")) {
			const char *p;
			sscanf(s, "CPU: %15s PID: %15s Comm: %63s", cur->cpu, cur->pid, cur->comm);
			p = strstr(s, "Tainted:");
			if (!p) p = strstr(s, "Not tainted");
			if (p) {
				snprintf(cur->taint, sizeof(cur->taint), "%.*s",
					 (int)(sizeof(cur->taint) - 1), p);
				ps_decode_taint(cur->taint, rep->taint_decoded, sizeof(rep->taint_decoded));
			}
			continue;
		}
		/* PC / LR / pstate / psr (handles ARM32 & ARM64 4.x single-line and 5.x/6.x multi-line) */
		if (strncmp(s, "pc :", 3) == 0 || strncmp(s, "pc:", 3) == 0) {
			ps_parse_pc_lr_line(s, cur, rep);
			continue;
		}
		if (strncmp(s, "lr :", 3) == 0 || strncmp(s, "lr:", 3) == 0) {
			ps_parse_pc_lr_line(s, cur, rep);
			continue;
		}
		if (strncmp(s, "PC is at ", 9) == 0) {
			cur->arch = ARCH_ARM32;
			rep->arch = ARCH_ARM32;
			snprintf(cur->pc_sym, sizeof(cur->pc_sym), "%.*s", (int)(sizeof(cur->pc_sym) - 1), s + 9);
			continue;
		}
		if (strncmp(s, "LR is at ", 9) == 0) {
			snprintf(cur->lr_sym, sizeof(cur->lr_sym), "%.*s", (int)(sizeof(cur->lr_sym) - 1), s + 9);
			continue;
		}
		if (strncmp(s, "RIP:", 4) == 0) {
			const char *v = s + 4;
			while (*v == ' ') v++;
			cur->arch = ARCH_X86_64;
			rep->arch = ARCH_X86_64;
			snprintf(cur->pc_sym, sizeof(cur->pc_sym), "%.*s", (int)(sizeof(cur->pc_sym) - 1), v);
			/* Extract numeric CS:RIP if present (e.g. "0010:0xffffffff81001234" or "0010:func+0x...") */
			{
				const char *col = strchr(v, ':');
				if (col && isxdigit((unsigned char)col[1])) {
					char *end = NULL;
					unsigned long long cs = strtoull(v, NULL, 16);
					unsigned long long rip = strtoull(col + 1, &end, 16);
					cur->has_cs = true;
					cur->cs_val = (uint64_t)cs;
					if (end && end > col + 1 && (*end == '\0' || *end == ' ')) {
						cur->has_pc_addr = true;
						cur->pc_addr = (uint64_t)rip;
					}
				}
			}
			continue;
		}
		if (strncmp(s, "Code:", 5) == 0) {
			in_calltrace = false;
			ps_parse_code_line(s, cur);
			continue;
		}
		if (strncmp(s, "Call trace:", 11) == 0 || strncmp(s, "Call Trace:", 11) == 0 ||
		    strncmp(s, "Backtrace:", 10) == 0) {
			in_calltrace = true;
			continue;
		}
		if (in_calltrace) {
			if (strcmp(s, "<TASK>") == 0 || strcmp(s, "</TASK>") == 0 ||
			    strcmp(s, "<IRQ>") == 0 || strcmp(s, "</IRQ>") == 0 ||
			    strcmp(s, "<SOFTIRQ>") == 0 || strcmp(s, "</SOFTIRQ>") == 0 ||
			    strcmp(s, "<NMI>") == 0 || strcmp(s, "</NMI>") == 0)
				continue;
			if (strncmp(s, "---[ end trace", 14) == 0 ||
			    strncmp(s, "Modules linked in:", 18) == 0) {
				in_calltrace = false;
				continue;
			}
			if (cur->nframes < PSTORE_MAX_FRAMES) {
				struct ps_frame f;
				if (ps_parse_frame_line(s, &f)) {
					cur->frames[cur->nframes++] = f;
					continue;
				}
			}
			if (cur->nframes > 0)
				in_calltrace = false;
		}

		/* Standalone pstate: */
		if (strncmp(s, "pstate:", 7) == 0) {
			cur->arch = ARCH_ARM64;
			rep->arch = ARCH_ARM64;
			cur->has_pstate = true;
			cur->pstate_val = (uint64_t)strtoull(s + 7, NULL, 16);
		}
		/* ESR = / ESR: */
		if (strstr(s, "ESR =") || strstr(s, "ESR:")) {
			const char *ep = strstr(s, "ESR =");
			if (!ep) ep = strstr(s, "ESR:");
			if (ep) {
				const char *vp = ep + (ep[4] == '=' ? 5 : 4);
				cur->arch = ARCH_ARM64;
				rep->arch = ARCH_ARM64;
				cur->has_esr = true;
				cur->esr_val = (uint64_t)strtoull(vp, NULL, 16);
			}
		}
		if (strstr(s, "WnR = 1")) ps_set(cur->fault_access, sizeof(cur->fault_access), "WRITE");
		else if (strstr(s, "WnR = 0")) ps_set(cur->fault_access, sizeof(cur->fault_access), "READ");

		/* Register pairs (ARM64 / ARM32 / x86_64) */
		if (strstr(s, " : ") || (s[0] == 'x' && isdigit((unsigned char)s[1])) ||
		    (s[0] == 'r' && isdigit((unsigned char)s[1])) ||
		    strncmp(s, "sp:", 3) == 0 || strncmp(s, "fp:", 3) == 0 || strncmp(s, "ip:", 3) == 0 ||
		    strncmp(s, "RAX:", 4) == 0 || strncmp(s, "RDX:", 4) == 0 ||
		    strncmp(s, "RBP:", 4) == 0 || strncmp(s, "RSP:", 4) == 0 ||
		    strncmp(s, "R08:", 4) == 0 || strncmp(s, "R09:", 4) == 0 ||
		    strncmp(s, "R10:", 4) == 0 || strncmp(s, "R13:", 4) == 0 ||
		    strncmp(s, "EFLAGS:", 7) == 0 || strncmp(s, "ORIG_RAX:", 9) == 0 ||
		    strncmp(s, "CS:", 3) == 0 || strncmp(s, "FS:", 3) == 0 ||
		    strncmp(s, "GS:", 3) == 0 || strncmp(s, "knlGS:", 6) == 0 ||
		    strncmp(s, "PKRU:", 5) == 0 || strncmp(s, "CR0:", 4) == 0 ||
		    strstr(s, "CR2:") || strncmp(s, "CR3:", 4) == 0 || strncmp(s, "CR4:", 4) == 0) {
			if (strstr(s, "CR2:") || strncmp(s, "RAX:", 4) == 0 ||
			    strncmp(s, "RSP:", 4) == 0 || strncmp(s, "EFLAGS:", 7) == 0 ||
			    strncmp(s, "ORIG_RAX:", 9) == 0 || strncmp(s, "FS:", 3) == 0 ||
			    strncmp(s, "PKRU:", 5) == 0) {
				cur->arch = ARCH_X86_64;
				rep->arch = ARCH_X86_64;
			}
			ps_parse_reg_pairs(cur, s);
		}
	}

	for (i = 0; i < (size_t)rep->nevents; i++)
		ps_finalize_event(&rep->events[i], rep);

	/* Synthesize plain-English crash class + summary */
	if (rep->nevents == 0) {
		ps_set(rep->crash_class, sizeof(rep->crash_class), "no-crash-found");
		ps_set(rep->plain_summary, sizeof(rep->plain_summary), "No kernel oops, BUG, warning, lockup, or panic signature detected in input.");
		return;
	}

	{
		const struct ps_event *p = &rep->events[rep->primary_idx >= 0 ? rep->primary_idx : 0];
		const char *culprit = (p->bad_func_ptr && p->lr_sym[0]) ? p->lr_sym :
				      ((p->culprit_idx >= 0) ? p->frames[p->culprit_idx].func :
				       (p->pc_sym[0] ? p->pc_sym : "unknown"));
		const char *mod = (!p->bad_func_ptr && p->culprit_idx >= 0) ?
				  p->frames[p->culprit_idx].module : "";
		bool is_la57 = (p->has_cr4 && (p->cr4_val & (1ULL << 12)));

		if (p->has_fault_addr)
			ps_annotate_ptr(p->fault_addr, p->arch, is_la57,
					rep->fault_hint, sizeof(rep->fault_hint), NULL, 0);

		if (p->kind == EV_OOPS && p->bad_func_ptr) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), p->fault_addr < 0x1000ULL ?
			       "NULL-function-pointer-call" : "bad-function-pointer");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel jumped to invalid address 0x%llx (called from %s)%s%s%s.",
				 (unsigned long long)p->fault_addr, culprit,
				 p->comm[0] ? " (process: " : "",
				 p->comm[0] ? p->comm : "",
				 p->comm[0] ? ")" : "");
		} else if (p->kind == EV_OOPS && p->fault_errno[0]) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "ERR_PTR-dereference");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel dereferenced ERR_PTR (-%s) in %s%s%s%s.",
				 p->fault_errno, culprit,
				 mod[0] ? " [" : "", mod, mod[0] ? "]" : "");
		} else if (p->kind == EV_OOPS && p->uaf_poison) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "use-after-free-poison");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel dereferenced freed/poisoned memory (0x%llx) in %s%s%s%s.",
				 (unsigned long long)p->fault_addr, culprit,
				 mod[0] ? " [" : "", mod, mod[0] ? "]" : "");
		} else if (p->kind == EV_OOPS && p->pan_violation) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "user-pointer-PAN-violation");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel directly accessed user address 0x%llx with PAN enabled in %s%s%s%s.",
				 (unsigned long long)p->fault_addr, culprit,
				 mod[0] ? " [" : "", mod, mod[0] ? "]" : "");
		} else if (p->kind == EV_OOPS && p->smap_violation) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "user-pointer-SMAP-violation");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel directly accessed user address 0x%llx with SMAP/AC=0 in %s%s%s%s.",
				 (unsigned long long)p->fault_addr, culprit,
				 mod[0] ? " [" : "", mod, mod[0] ? "]" : "");
		} else if (p->kind == EV_OOPS && p->has_fault_addr && p->fault_addr < 0x1000ULL) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "NULL-pointer-dereference");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel dereferenced %s in %s%s%s%s%s%s%s.",
				 p->fault_addr == 0 ? "a NULL pointer" : "a tiny offset off a NULL pointer",
				 culprit,
				 mod[0] ? " [" : "", mod, mod[0] ? "]" : "",
				 p->comm[0] ? " (process: " : "",
				 p->comm[0] ? p->comm : "",
				 p->comm[0] ? ")" : "");
		} else if (p->kind == EV_OOPS && p->has_fault_addr) {
			if (strcmp(p->fault_region, "user") == 0 &&
			    (!p->has_cs || (p->cs_val & 3ULL) == 0))
				ps_set(rep->crash_class, sizeof(rep->crash_class), "user-pointer-from-kernel");
			else
				ps_set(rep->crash_class, sizeof(rep->crash_class), "invalid-memory-access");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel accessed invalid address 0x%llx%s%s%s in %s%s%s%s.",
				 (unsigned long long)p->fault_addr,
				 p->fault_region[0] ? " (" : "", p->fault_region, p->fault_region[0] ? ")" : "",
				 culprit, mod[0] ? " [" : "", mod, mod[0] ? "]" : "");
		} else if (p->kind == EV_BUG) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "kernel-BUG-assertion");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel hit a fatal BUG/assertion in %s%s%s.",
				 culprit, p->source_loc[0] ? " at " : "", p->source_loc);
		} else if (p->kind == EV_SERROR) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "hardware-SError");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Hardware/SoC SError or external bus abort caught around %s.", culprit);
		} else if (p->kind == EV_SOFTLOCK) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "cpu-lockup-hung-task");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "CPU lockup or hung task detected near %s.", culprit);
		} else if (p->kind == EV_RCU_STALL) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "rcu-stall");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "RCU grace-period stall detected near %s (CPU starved or deadlocked).", culprit);
		} else if (p->kind == EV_OOM) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "out-of-memory");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "System exhausted memory (OOM killer triggered).");
		} else if (p->kind == EV_PANIC) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "kernel-panic");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel panic: %s", p->detail[0] ? p->detail : p->header);
		} else if (p->kind == EV_OOPS) {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "kernel-oops");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel oops in %s%s%s%s.", culprit,
				 mod[0] ? " [" : "", mod, mod[0] ? "]" : "");
		} else {
			ps_set(rep->crash_class, sizeof(rep->crash_class), "kernel-warning");
			snprintf(rep->plain_summary, sizeof(rep->plain_summary),
				 "Kernel warning in %s.",
				 (p->culprit_idx >= 0 || p->pc_sym[0]) ? culprit :
				 (p->source_loc[0] ? p->source_loc : "unknown"));
		}
	}
}

/* ---- File discovery & loading ---- */

static int ps_cmp_file(const void *a, const void *b)
{
	const struct ps_file *x = (const struct ps_file *)a;
	const struct ps_file *y = (const struct ps_file *)b;
	if (y->mtime != x->mtime) return (y->mtime > x->mtime) ? 1 : -1;
	return strcmp(x->path, y->path);
}

static void ps_add_file_if_ok(const char *path, struct ps_file *out, size_t *nout, size_t max_out)
{
	struct stat st;
	if (*nout >= max_out) return;
	if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0)
		return;
	snprintf(out[*nout].path, sizeof(out[*nout].path), "%.*s", (int)(sizeof(out[*nout].path) - 1), path);
	out[*nout].size = st.st_size;
	out[*nout].mtime = st.st_mtime;
	(*nout)++;
}

static size_t ps_discover_files(struct ps_file *out, size_t max_out)
{
	static const char *const singles[] = {
		"/proc/last_kmsg",
		"/cache/recovery/last_kmsg",
		NULL
	};
	DIR *d = opendir("/sys/fs/pstore");
	size_t n = 0;
	int i;

	if (d) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL && n < max_out) {
			char full[320];
			if (de->d_name[0] == '.') continue;
			snprintf(full, sizeof(full), "/sys/fs/pstore/%.*s", 255, de->d_name);
			ps_add_file_if_ok(full, out, &n, max_out);
		}
		closedir(d);
	}
	for (i = 0; singles[i]; i++)
		ps_add_file_if_ok(singles[i], out, &n, max_out);
	if (n > 1)
		qsort(out, n, sizeof(*out), ps_cmp_file);
	return n;
}

static void ps_load_stream(FILE *fp, char ***lines_p, size_t *n_p, size_t *cap_p)
{
	char *line;

	while ((line = xmalloc_fgetline(fp)) != NULL) {
		if (*n_p == *cap_p) {
			*cap_p = *cap_p ? *cap_p * 2 : 256;
			*lines_p = xrealloc(*lines_p, *cap_p * sizeof(char *));
		}
		(*lines_p)[(*n_p)++] = xstrdup(ps_trim(line));
		free(line);
	}
}

/* ---- Rendering ---- */

static void ps_print_timeline(const struct ps_report *rep, const struct ps_opts *o)
{
	int i;
	double prev_ts = 0.0;
	bool have_prev = false;
	const char *rst = o->use_color ? "\033[0m" : "";
	const char *bold = o->use_color ? "\033[1m" : "";

	printf("%sTimeline (%d event%s):%s\n", bold, rep->ntimeline, rep->ntimeline == 1 ? "" : "s", rst);
	if (rep->ntimeline == 0) {
		printf("  (no crash events found)\n");
		return;
	}
	for (i = 0; i < rep->ntimeline; i++) {
		const struct ps_tl_item *it = &rep->timeline[i];
		const char *col = "";
		if (o->use_color) {
			if (it->severity == TL_PANIC) col = "\033[1;31m";
			else if (it->severity == TL_PRIMARY) col = "\033[1;33m";
			else if (it->severity == TL_CASCADE) col = "\033[35m";
			else col = "\033[36m";
		}
		if (it->has_ts) {
			char dlt[24];
			if (have_prev) {
				double dt = it->ts - prev_ts;
				if (dt < 0.0) snprintf(dlt, sizeof(dlt), "%.3fs", dt);
				else if (dt >= 1.0) snprintf(dlt, sizeof(dlt), "+%.3fs", dt);
				else snprintf(dlt, sizeof(dlt), "+%.1fms", dt * 1000.0);
			} else {
				ps_set(dlt, sizeof(dlt), "start");
			}
			prev_ts = it->ts;
			have_prev = true;
			printf("  [%10.6f] (%8s) %s%-9s%s %s\n", it->ts, dlt, col, it->tag, rst, it->text);
		} else {
			printf("  [   no-ts  ] (%8s) %s%-9s%s %s\n", "-", col, it->tag, rst, it->text);
		}
	}
}

static void ps_print_call_graph(const struct ps_event *ev, const struct ps_opts *o)
{
	int i, depth = 0;
	const char *rst = o->use_color ? "\033[0m" : "";
	const char *bold = o->use_color ? "\033[1m" : "";

	printf("%sCall Graph (%s%s", bold, ps_ev_kind_str(ev->kind), ev->has_ts ? " @ " : "");
	if (ev->has_ts) printf("%.6fs", ev->ts);
	printf("):%s\n", rst);

	if (ev->nframes == 0) {
		if (ev->bad_func_ptr && ev->lr_sym[0])
			printf("  lr (caller) -> %s  --> bad jump target\n", ev->lr_sym);
		else if (ev->pc_sym[0])
			printf("  pc -> %s\n", ev->pc_sym);
		else
			printf("  (no stack frames parsed)\n");
		return;
	}
	for (i = ev->nframes - 1; i >= 0; i--) {
		const struct ps_frame *f = &ev->frames[i];
		const char *col = "";
		int s;
		if (o->use_color) {
			if (f->is_culprit) col = "\033[1;31m";
			else if (strcmp(f->role, "panic/die") == 0 || strcmp(f->role, "fault") == 0) col = "\033[33m";
			else if (strcmp(f->role, "driver/mod") == 0) col = "\033[36m";
		}
		printf("  ");
		for (s = 0; s < (depth > 8 ? 8 : depth); s++) printf("  ");
		printf("%s%s%s%s%s%s%s%s  [%s]%s%s\n",
		       depth == 0 ? "" : "`-> ", col,
		       f->uncertain ? "? " : "",
		       f->func, f->offset,
		       f->module[0] ? " [" : "", f->module, f->module[0] ? "]" : "",
		       f->role,
		       f->is_culprit ? "  <-- LIKELY CULPRIT" : "", rst);
		depth++;
	}
	if (ev->lr_sym[0])
		printf("  (caller lr: %s)\n", ev->lr_sym);
}

static void ps_print_regs(const struct ps_event *ev, const struct ps_opts *o, bool only_interesting)
{
	int i, shown = 0;
	bool is_la57 = (ev->has_cr4 && (ev->cr4_val & (1ULL << 12)));
	const char *rst  = o->use_color ? "\033[0m" : "";
	const char *bold = o->use_color ? "\033[1m" : "";
	const char *red  = o->use_color ? "\033[1;31m" : "";
	const char *yel  = o->use_color ? "\033[1;33m" : "";
	const char *cyn  = o->use_color ? "\033[36m" : "";
	const char *mag  = o->use_color ? "\033[35m" : "";

	if (ev->nregs == 0 && !ev->has_fault_addr && !ev->pc_sym[0] && !ev->insn_str[0])
		return;
	printf("%sRegisters (%s):%s\n", bold, ps_arch_str(ev->arch), rst);
	if (ev->pc_sym[0]) {
		printf("  pc      : %s  (instruction ptr)\n", ev->pc_sym);
		if (ev->has_kaslr && ev->has_pc_addr)
			printf("            unslid=0x%llx (KASLR offset=0x%llx)\n",
			       (unsigned long long)(ev->pc_addr - ev->kaslr_offset),
			       (unsigned long long)ev->kaslr_offset);
	}
	if (ev->lr_sym[0]) {
		printf("  lr      : %s  (link reg)\n", ev->lr_sym);
		if (ev->has_kaslr && ev->has_lr_addr)
			printf("            unslid=0x%llx\n",
			       (unsigned long long)(ev->lr_addr - ev->kaslr_offset));
	}
	if (ev->insn_str[0])
		printf("  insn    : %s\n", ev->insn_str);
	if (ev->has_fault_addr) {
		char note[144];
		ps_annotate_ptr(ev->fault_addr, ev->arch, is_la57, note, sizeof(note), NULL, 0);
		printf("  fault   : 0x%016llx%s%s%s%s%s%s\n",
		       (unsigned long long)ev->fault_addr,
		       ev->fault_access[0] ? " [" : "", ev->fault_access,
		       ev->fault_access[0] ? "]" : "",
		       ev->fault_region[0] ? " (" : "", ev->fault_region,
		       ev->fault_region[0] ? ")" : "");
		if (ev->fault_base_reg[0])
			printf("            = %s + 0x%llx\n",
			       ev->fault_base_reg, (unsigned long long)ev->fault_off);
		if (note[0])
			printf("            -> %s\n", note);
		if (ev->pan_violation)
			printf("            -> PAN violation (kernel touched user VA)\n");
		if (ev->smap_violation)
			printf("            -> SMAP violation (kernel touched user VA with AC=0)\n");
	}
	if (ev->arm32_flags[0])
		printf("  flags   :%s\n", ev->arm32_flags);
	if (ev->arm32_control[0])
		printf("  control :%s\n", ev->arm32_control);
	if (ev->arm32_table[0])
		printf("  table   :%s\n", ev->arm32_table);

	for (i = 0; i < ev->nregs; i++) {
		const struct ps_reg *r = &ev->regs[i];
		if (only_interesting && !r->interesting) continue;
		shown++;
		printf("  %s%-8s%s: %s0x%016llx%s",
		       r->interesting ? yel : cyn, r->name, rst,
		       (ps_is_uaf_poison(r->val) || r->err_name[0]) ? red : "",
		       (unsigned long long)r->val, rst);
		if (r->role[0])
			printf("  (%s)", r->role);
		if (r->region[0])
			printf(" %s[%s]%s", cyn, r->region, rst);
		if (r->note[0])
			printf(" -> %s%s%s",
			       (ps_is_uaf_poison(r->val) || r->err_name[0]) ? red : (r->interesting ? yel : mag),
			       r->note, rst);
		putchar('\n');
	}
	if (only_interesting && shown == 0 && ev->nregs > 0)
		printf("  (%d registers parsed; use -r/--regs to show all)\n", ev->nregs);
}

static void ps_render_json(const struct ps_report *rep)
{
	int i, j;
	fputs("{\n  \"source\": ", stdout); ps_json_str(rep->source);
	fputs(",\n  \"arch\": ", stdout); ps_json_str(ps_arch_str(rep->arch));
	fputs(",\n  \"crash_class\": ", stdout); ps_json_str(rep->crash_class);
	fputs(",\n  \"summary\": ", stdout); ps_json_str(rep->plain_summary);
	fputs(",\n  \"fault_hint\": ", stdout); ps_json_str(rep->fault_hint);
	fputs(",\n  \"kernel_version\": ", stdout); ps_json_str(rep->kernel_ver);
	fputs(",\n  \"hardware\": ", stdout); ps_json_str(rep->hardware);
	fputs(",\n  \"taint\": ", stdout); ps_json_str(rep->taint_decoded);
	fputs(",\n  \"pstore_header\": ", stdout); ps_json_str(rep->pstore_header);
	if (rep->has_kaslr)
		printf(",\n  \"kaslr_offset\": \"0x%llx\"", (unsigned long long)rep->kaslr_offset);
	else
		fputs(",\n  \"kaslr_offset\": null", stdout);
	printf(",\n  \"cascade_count\": %d,\n  \"timeline\": [\n", rep->nevents);
	for (i = 0; i < rep->ntimeline; i++) {
		const struct ps_tl_item *it = &rep->timeline[i];
		printf("    {\"has_ts\":%s,\"ts\":%.6f,\"tag\":", it->has_ts ? "true" : "false", it->ts);
		ps_json_str(it->tag);
		fputs(",\"text\":", stdout);
		ps_json_str(it->text);
		printf("}%s\n", (i + 1 < rep->ntimeline) ? "," : "");
	}
	fputs("  ],\n  \"events\": [\n", stdout);
	for (i = 0; i < rep->nevents; i++) {
		const struct ps_event *ev = &rep->events[i];
		fputs("    {\"kind\":", stdout); ps_json_str(ps_ev_kind_str(ev->kind));
		printf(",\"has_ts\":%s,\"ts\":%.6f,\"cpu\":", ev->has_ts ? "true" : "false", ev->ts);
		ps_json_str(ev->cpu);
		fputs(",\"pid\":", stdout); ps_json_str(ev->pid);
		fputs(",\"comm\":", stdout); ps_json_str(ev->comm);
		fputs(",\"header\":", stdout); ps_json_str(ev->header);
		fputs(",\"pc\":", stdout); ps_json_str(ev->pc_sym);
		fputs(",\"lr\":", stdout); ps_json_str(ev->lr_sym);
		if (ev->has_kaslr && ev->has_pc_addr)
			printf(",\"pc_unslid\":\"0x%llx\"", (unsigned long long)(ev->pc_addr - ev->kaslr_offset));
		fputs(",\"insn\":", stdout); ps_json_str(ev->insn_str);
		printf(",\"has_fault_addr\":%s,\"fault_addr\":\"0x%llx\",\"fault_access\":",
		       ev->has_fault_addr ? "true" : "false", (unsigned long long)ev->fault_addr);
		ps_json_str(ev->fault_access);
		fputs(",\"region\":", stdout); ps_json_str(ev->fault_region);
		fputs(",\"errno\":", stdout); ps_json_str(ev->fault_errno);
		fputs(",\"fault_base_reg\":", stdout); ps_json_str(ev->fault_base_reg);
		if (ev->has_fault_off)
			printf(",\"fault_off\":%llu", (unsigned long long)ev->fault_off);
		else
			fputs(",\"fault_off\":null", stdout);
		if (ev->esr_ec >= 0) printf(",\"esr_ec\":%d", ev->esr_ec);
		else fputs(",\"esr_ec\":null", stdout);
		if (ev->esr_fsc >= 0) printf(",\"fsc\":%d", ev->esr_fsc);
		else fputs(",\"fsc\":null", stdout);
		if (ev->esr_wnr >= 0) printf(",\"wnr\":%d", ev->esr_wnr);
		else fputs(",\"wnr\":null", stdout);
		printf(",\"bad_func_ptr\":%s,\"pan_violation\":%s,\"smap_violation\":%s",
		       ev->bad_func_ptr ? "true" : "false",
		       ev->pan_violation ? "true" : "false",
		       ev->smap_violation ? "true" : "false");
		fputs(",\"frames\":[", stdout);
		for (j = 0; j < ev->nframes; j++) {
			const struct ps_frame *f = &ev->frames[j];
			if (j > 0) putchar(',');
			fputs("{\"func\":", stdout); ps_json_str(f->func);
			fputs(",\"offset\":", stdout); ps_json_str(f->offset);
			fputs(",\"module\":", stdout); ps_json_str(f->module);
			fputs(",\"role\":", stdout); ps_json_str(f->role);
			printf(",\"uncertain\":%s,\"culprit\":%s}",
			       f->uncertain ? "true" : "false", f->is_culprit ? "true" : "false");
		}
		fputs("],\"regs\":[", stdout);
		for (j = 0; j < ev->nregs; j++) {
			const struct ps_reg *r = &ev->regs[j];
			if (j > 0) putchar(',');
			fputs("{\"name\":", stdout); ps_json_str(r->name);
			fputs(",\"role\":", stdout); ps_json_str(r->role);
			fputs(",\"region\":", stdout); ps_json_str(r->region);
			fputs(",\"errno\":", stdout); ps_json_str(r->err_name);
			printf(",\"val\":\"0x%llx\",\"interesting\":%s,\"note\":",
			       (unsigned long long)r->val, r->interesting ? "true" : "false");
			ps_json_str(r->note);
			putchar('}');
		}
		printf("]}%s\n", (i + 1 < rep->nevents) ? "," : "");
	}
	fputs("  ]\n}\n", stdout);
}

int pstore_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int pstore_main(int argc, char **argv)
{
	enum { OPT_NO_COLOR = 256 };
	static const struct option longopts[] = {
		{ "list",     no_argument, NULL, 'l' },
		{ "all",      no_argument, NULL, 'a' },
		{ "graph",    no_argument, NULL, 'g' },
		{ "timeline", no_argument, NULL, 't' },
		{ "regs",     no_argument, NULL, 'r' },
		{ "warnings", no_argument, NULL, 'w' },
		{ "json",     no_argument, NULL, 'j' },
		{ "no-color", no_argument, NULL, OPT_NO_COLOR },
		{ "help",     no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct ps_opts o;
	struct ps_file files[PSTORE_MAX_FILES];
	struct ps_report *rep;
	char **lines;
	size_t nfiles = 0, nlines = 0, linecap = 0, i;
	int opt;

	memset(&o, 0, sizeof(o));
	optind = 1;
	while ((opt = getopt_long(argc, argv, "lagtrwjh", longopts, NULL)) != -1) {
		switch (opt) {
		case 'l': o.list_only = true; break;
		case 'a': o.show_all = true; break;
		case 'g': o.graph_only = true; break;
		case 't': o.timeline_only = true; break;
		case 'r': o.show_regs = true; break;
		case 'w': o.include_warnings = true; break;
		case 'j': o.json = true; break;
		case OPT_NO_COLOR: o.no_color = true; break;
		case 'h':
		default:
			bb_show_usage();
		}
	}
	o.use_color = (!o.no_color && !o.json && isatty(STDOUT_FILENO));

	if (o.list_only) {
		nfiles = ps_discover_files(files, PSTORE_MAX_FILES);
		if (nfiles == 0) {
			printf("No pstore/ramoops/last_kmsg files found.\n");
			return 0;
		}
		for (i = 0; i < nfiles; i++) {
			char tbuf[32];
			struct tm *tm = localtime(&files[i].mtime);
			if (tm) strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", tm);
			else ps_set(tbuf, sizeof(tbuf), "-");
			printf("%s  %8lld  %s\n", tbuf, (long long)files[i].size, files[i].path);
		}
		return 0;
	}

	rep = (struct ps_report *)xzalloc(sizeof(*rep));
	lines = NULL;

	if (argc > optind) {
		const char *arg = argv[optind];
		if (strcmp(arg, "-") == 0) {
			ps_set(rep->source, sizeof(rep->source), "<stdin>");
			ps_load_stream(stdin, &lines, &nlines, &linecap);
		} else {
			struct stat st;
			if (stat(arg, &st) != 0) {
				fprintf(stderr, "pstore: %s: %s\n", arg, strerror(errno));
				free(lines); free(rep);
				return 1;
			}
			snprintf(rep->source, sizeof(rep->source), "%.*s", (int)(sizeof(rep->source) - 1), arg);
			if (S_ISDIR(st.st_mode)) {
				DIR *d = opendir(arg);
				struct ps_file df[PSTORE_MAX_FILES];
				size_t ndf = 0;
				if (d) {
					struct dirent *de;
					while ((de = readdir(d)) != NULL && ndf < PSTORE_MAX_FILES) {
						char full[320];
						if (de->d_name[0] == '.') continue;
						snprintf(full, sizeof(full), "%.*s/%.*s", 160, arg, 150, de->d_name);
						ps_add_file_if_ok(full, df, &ndf, PSTORE_MAX_FILES);
					}
					closedir(d);
				}
				if (ndf > 1) qsort(df, ndf, sizeof(*df), ps_cmp_file);
				for (i = 0; i < ndf; i++) {
					FILE *fp = fopen(df[i].path, "r");
					if (fp) { ps_load_stream(fp, &lines, &nlines, &linecap); fclose(fp); }
				}
			} else {
				FILE *fp = fopen(arg, "r");
				if (!fp) {
					fprintf(stderr, "pstore: %s: %s\n", arg, strerror(errno));
					free(lines); free(rep);
					return 1;
				}
				ps_load_stream(fp, &lines, &nlines, &linecap);
				fclose(fp);
			}
		}
	} else {
		nfiles = ps_discover_files(files, PSTORE_MAX_FILES);
		if (nfiles == 0) {
			fprintf(stderr, "pstore: no pstore/ramoops/last_kmsg files found (pass FILE or '-' for stdin)\n");
			free(lines); free(rep);
			return 1;
		}
		snprintf(rep->source, sizeof(rep->source), "%.*s", (int)(sizeof(rep->source) - 1), files[0].path);
		{
			FILE *fp = fopen(files[0].path, "r");
			if (fp) { ps_load_stream(fp, &lines, &nlines, &linecap); fclose(fp); }
		}
	}

	ps_analyze_lines(lines, nlines, &o, rep);

	if (o.json) {
		ps_render_json(rep);
	} else if (o.timeline_only) {
		ps_print_timeline(rep, &o);
	} else if (o.graph_only) {
		if (rep->nevents > 0) {
			int idx = (rep->primary_idx >= 0) ? rep->primary_idx : 0;
			if (rep->nevents > 1) {
				int ei;
				printf("Cascade (%d events):", rep->nevents);
				for (ei = 0; ei < rep->nevents; ei++) {
					const struct ps_event *ce = &rep->events[ei];
					printf("%s%s", ei > 0 ? " -> " : " ", ps_ev_kind_str(ce->kind));
					if (ce->has_ts) printf("@%.3fs", ce->ts);
				}
				putchar('\n');
			}
			ps_print_call_graph(&rep->events[idx], &o);
			if (o.show_all && rep->nevents > 1) {
				int ei;
				for (ei = 0; ei < rep->nevents; ei++) {
					if (ei == idx) continue;
					putchar('\n');
					ps_print_call_graph(&rep->events[ei], &o);
				}
			}
		} else {
			printf("(no call graph found)\n");
		}
	} else {
		const char *rst = o.use_color ? "\033[0m" : "";
		const char *bold = o.use_color ? "\033[1m" : "";
		const char *red = o.use_color ? "\033[1;31m" : "";

		printf("%s=== Crash Summary ===%s\n", bold, rst);
		printf("  source   : %s%s%s%s\n", rep->source,
		       rep->pstore_header[0] ? " (" : "", rep->pstore_header,
		       rep->pstore_header[0] ? ")" : "");
		printf("  class    : %s%s%s\n", rep->nevents > 0 ? red : "", rep->crash_class, rst);
		printf("  summary  : %s\n", rep->plain_summary);
		if (rep->fault_hint[0])
			printf("  pointer  : %s\n", rep->fault_hint);
		if (rep->arch != ARCH_UNKNOWN)
			printf("  arch     : %s\n", ps_arch_str(rep->arch));
		if (rep->has_kaslr)
			printf("  kaslr    : offset=0x%llx%s",
			       (unsigned long long)rep->kaslr_offset,
			       rep->kaslr_base ? " " : "\n");
		if (rep->has_kaslr && rep->kaslr_base)
			printf("(from 0x%llx)\n", (unsigned long long)rep->kaslr_base);
		if (rep->kernel_ver[0])
			printf("  kernel   : %s\n", rep->kernel_ver);
		if (rep->hardware[0])
			printf("  hardware : %s\n", rep->hardware);
		if (rep->taint_decoded[0])
			printf("  taint    : %s\n", rep->taint_decoded);
		if (rep->nevents > 1)
			printf("  cascade  : %d crash events detected (primary -> final)\n", rep->nevents);

		if (rep->nevents > 0) {
			const struct ps_event *p = &rep->events[rep->primary_idx >= 0 ? rep->primary_idx : 0];
			if (p->cpu[0] || p->pid[0] || p->comm[0])
				printf("  context  : CPU=%s PID=%s Comm=%s\n",
				       p->cpu[0] ? p->cpu : "-", p->pid[0] ? p->pid : "-",
				       p->comm[0] ? p->comm : "-");
			putchar('\n');
			ps_print_timeline(rep, &o);
			putchar('\n');
			ps_print_call_graph(p, &o);
			putchar('\n');
			ps_print_regs(p, &o, !o.show_regs);

			if (o.show_all && rep->nevents > 1) {
				int ei;
				for (ei = 0; ei < rep->nevents; ei++) {
					if (ei == (rep->primary_idx >= 0 ? rep->primary_idx : 0))
						continue;
					printf("\n--- Secondary Event #%d (%s) ---\n", ei + 1, ps_ev_kind_str(rep->events[ei].kind));
					printf("  %s\n", rep->events[ei].header);
					if (rep->events[ei].nframes > 0)
						ps_print_call_graph(&rep->events[ei], &o);
					if (o.show_regs)
						ps_print_regs(&rep->events[ei], &o, false);
				}
			}
		}
	}

	for (i = 0; i < nlines; i++) free(lines[i]);
	free(lines);
	free(rep);
	return 0;
}
