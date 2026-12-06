/* vi: set sw=4 ts=4: */
/*
 * strace.c - Trace system calls and signals.
 *
 * Copyright 2020 The Android Open Source Project (toybox base)
 * Extended with -f (follow forks/threads), -e trace=... filtering,
 * sockaddr/argv/byte-buffer/socket/fcntl decoders, and strace-7.1
 * multi-arch syscall tables.
 *
 * Licensed under 0BSD / GPLv2.
 */

//config:config STRACE
//config:	bool "strace (Trace system calls)"
//config:	default y
//config:	help
//config:	  Trace system calls and signals made by a process using ptrace.
//config:	  Supports -f (follow forks/threads), -p PID, -s NUM, -v, -e EXPR,
//config:	  and -o FILE.

//applet:IF_STRACE(APPLET(strace, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_STRACE) += strace.o

//usage:#define strace_trivial_usage
//usage:       "[-fv] [-p PID] [-s NUM] [-e EXPR] [-o FILE] COMMAND [ARGS...]"
//usage:#define strace_full_usage "\n\n"
//usage:       "Trace system calls made by a process.\n"
//usage:     "\nOptions:"
//usage:     "\n	-f		Follow child processes/threads (fork/vfork/clone)"
//usage:     "\n	-p PID		Attach to running PID"
//usage:     "\n	-s NUM		Maximum string/buffer length to print (default 32)"
//usage:     "\n	-v		Dump full structs/arrays"
//usage:     "\n	-e EXPR		Filter syscalls: file,process,network,signal,desc,memory or names"
//usage:     "\n	-o FILE		Write trace output to FILE instead of stderr"

#include "libbb.h"

#include <arpa/inet.h>
#include <asm/unistd.h>
#include <linux/elf.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <termios.h>
#include "strace_syscalls.h"

#if defined(__arm__)
static const signed char REG_ORDER[] = { 0, 1, 2, 3, 4, 5, 7, 0 };
#elif defined(__aarch64__)
static const signed char REG_ORDER[] = { 0, 1, 2, 3, 4, 5, 8, 0 };
#elif defined(__i386__)
static const signed char REG_ORDER[] = { 0, 1, 2, 3, 4, 5, 11, 6 };
#elif defined(__x86_64__)
static const signed char REG_ORDER[] = { 14, 13, 12, 7, 9, 8, 15, 10 };
#elif defined(__riscv)
static const signed char REG_ORDER[] = { 10, 11, 12, 13, 14, 15, 17, 10 };
#else
#error "strace: unsupported architecture"
#endif

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

#ifndef PTRACE_EVENT_FORK
#define PTRACE_EVENT_FORK  1
#define PTRACE_EVENT_VFORK 2
#define PTRACE_EVENT_CLONE 3
#define PTRACE_EVENT_EXEC  4
#endif

#ifndef FS_IOC_FSGETXATTR
#define FS_IOC_FSGETXATTR 0x801c581f
#define FS_IOC_FSSETXATTR 0x401c5820
#endif
#ifndef FS_IOC_GETFLAGS
#define FS_IOC_GETFLAGS   0x80086601
#define FS_IOC_SETFLAGS   0x40086602
#endif
#ifndef FS_IOC_GETVERSION
#define FS_IOC_GETVERSION 0x80087601
#define FS_IOC_SETVERSION 0x40047602
#endif

#define MAX_TRACE_PROCS 256
#define MAX_FILTER_NAMES 64

struct fsxattr_compat {
	unsigned fsx_xflags;
	unsigned fsx_extsize;
	unsigned fsx_nextents;
	unsigned fsx_projid;
	unsigned fsx_cowextsize;
	char fsx_pad[8];
};

struct trace_proc {
	pid_t pid;
	smallint in_syscall;
	smallint printing;
	int inject_sig;
	long syscall;
	const char *fmt;
	long regs[256 / sizeof(long)];
	int arg;
};

static struct {
	long str_limit;
	smallint verbose;
	smallint follow_forks;
	smallint multi_pid_seen;
	FILE *out;
	char buf[128];
	unsigned flt_cat_mask;
	const char *flt_names[MAX_FILTER_NAMES];
	int num_flt_names;
	smallint flt_negate;
	struct trace_proc procs[MAX_TRACE_PROCS];
	int num_procs;
} g_st;

static struct trace_proc *find_proc(pid_t pid)
{
	int i;

	for (i = 0; i < g_st.num_procs; i++) {
		if (g_st.procs[i].pid == pid)
			return &g_st.procs[i];
	}
	return NULL;
}

static struct trace_proc *add_proc(pid_t pid)
{
	struct trace_proc *tp = find_proc(pid);

	if (tp)
		return tp;
	if (g_st.num_procs >= MAX_TRACE_PROCS)
		return NULL;
	tp = &g_st.procs[g_st.num_procs++];
	memset(tp, 0, sizeof(*tp));
	tp->pid = pid;
	if (g_st.num_procs > 1)
		g_st.multi_pid_seen = 1;
	return tp;
}

static void del_proc(pid_t pid)
{
	int i;

	for (i = 0; i < g_st.num_procs; i++) {
		if (g_st.procs[i].pid == pid) {
			if (i < g_st.num_procs - 1)
				g_st.procs[i] = g_st.procs[g_st.num_procs - 1];
			g_st.num_procs--;
			return;
		}
	}
}

static int str_prefix(const char **p, const char *lit)
{
	size_t n = strlen(lit);

	if (strncmp(*p, lit, n) == 0) {
		*p += n;
		return 1;
	}
	return 0;
}

static void parse_trace_expr(char *expr)
{
	char *tok, *save = NULL;

	if (strncmp(expr, "trace=", 6) == 0)
		expr += 6;
	if (*expr == '!') {
		g_st.flt_negate = 1;
		expr++;
	}

	for (tok = strtok_r(expr, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		if (!*tok || strcmp(tok, "all") == 0)
			continue;
		if (strcmp(tok, "desc") == 0)         { g_st.flt_cat_mask |= ST_TD; continue; }
		if (strcmp(tok, "file") == 0)         { g_st.flt_cat_mask |= ST_TF; continue; }
		if (strcmp(tok, "process") == 0)      { g_st.flt_cat_mask |= ST_TP; continue; }
		if (strcmp(tok, "network") == 0)      { g_st.flt_cat_mask |= ST_TN; continue; }
		if (strcmp(tok, "signal") == 0)       { g_st.flt_cat_mask |= ST_TS; continue; }
		if (strcmp(tok, "memory") == 0)       { g_st.flt_cat_mask |= ST_TM; continue; }
		if (g_st.num_flt_names < MAX_FILTER_NAMES)
			g_st.flt_names[g_st.num_flt_names++] = tok;
	}
}

static int syscall_matches_filter(const char *name, unsigned char cat_flags)
{
	int matched = 0;
	int i;

	if (!g_st.flt_cat_mask && g_st.num_flt_names == 0)
		return 1;

	if (g_st.flt_cat_mask && (cat_flags & g_st.flt_cat_mask))
		matched = 1;
	for (i = 0; !matched && i < g_st.num_flt_names; i++) {
		if (strcmp(name, g_st.flt_names[i]) == 0)
			matched = 1;
	}
	return g_st.flt_negate ? !matched : matched;
}

#define C(x) case x: return #x

static const char *strioctl(int i)
{
	switch (i) {
		C(FS_IOC_FSGETXATTR); C(FS_IOC_FSSETXATTR);
		C(FS_IOC_GETFLAGS); C(FS_IOC_GETVERSION);
		C(FS_IOC_SETFLAGS); C(FS_IOC_SETVERSION);
		C(SIOCGIFADDR); C(SIOCGIFBRDADDR); C(SIOCGIFCONF);
		C(SIOCGIFDSTADDR); C(SIOCGIFFLAGS); C(SIOCGIFHWADDR);
		C(SIOCGIFMAP); C(SIOCGIFMTU); C(SIOCGIFNETMASK);
		C(SIOCGIFTXQLEN); C(TCGETS); C(TCSETS);
		C(TIOCGWINSZ); C(TIOCSWINSZ);
	}
	snprintf(g_st.buf, sizeof(g_st.buf), "%#x", i);
	return g_st.buf;
}

static const char *strerrno_name(int e)
{
	switch (e) {
		C(EPERM); C(ENOENT); C(ESRCH); C(EINTR); C(EIO); C(ENXIO);
		C(E2BIG); C(ENOEXEC); C(EBADF); C(ECHILD); C(EAGAIN); C(ENOMEM);
		C(EACCES); C(EFAULT); C(ENOTBLK); C(EBUSY); C(EEXIST); C(EXDEV);
		C(ENODEV); C(ENOTDIR); C(EISDIR); C(EINVAL); C(ENFILE); C(EMFILE);
		C(ENOTTY); C(ETXTBSY); C(EFBIG); C(ENOSPC); C(ESPIPE); C(EROFS);
		C(EMLINK); C(EPIPE); C(EDOM); C(ERANGE); C(EDEADLK);
		C(ENAMETOOLONG); C(ENOLCK); C(ENOSYS); C(ENOTEMPTY); C(ELOOP);
		C(ENOMSG); C(ECONNREFUSED); C(ETIMEDOUT); C(ECONNRESET);
		C(EADDRINUSE); C(EINPROGRESS); C(ENOTSOCK);
	}
	snprintf(g_st.buf, sizeof(g_st.buf), "%d", e);
	return g_st.buf;
}

#undef C

static void xptrace(int req, pid_t pid, void *addr, void *data)
{
	if (ptrace(req, pid, addr, data) != 0)
		bb_perror_msg_and_die("ptrace(%d, pid=%d)", req, (int)pid);
}

static int ptrace_read_mem(pid_t pid, unsigned long addr, void *dst, size_t bytes)
{
	size_t offset;

	for (offset = 0; offset < bytes; offset += sizeof(long)) {
		long v;
		size_t chunk = (bytes - offset < sizeof(long)) ? (bytes - offset) : sizeof(long);

		errno = 0;
		v = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + offset), NULL);
		if (errno)
			return -1;
		memcpy((char *)dst + offset, &v, chunk);
	}
	return 0;
}

#define C(n) (long)(n), #n

static void print_bits(int bitmask, long v, const char *zero, ...)
{
	va_list ap;
	int first = 1;

	if (!v && zero) {
		fprintf(g_st.out, "%s", zero);
		return;
	}
	va_start(ap, zero);
	for (;;) {
		long this_val = va_arg(ap, long);
		const char *name;

		if (!this_val)
			break;
		name = va_arg(ap, const char *);
		if (bitmask) {
			if (v & this_val) {
				fprintf(g_st.out, "%s%s", first ? "" : "|", name);
				first = 0;
				v &= ~this_val;
			}
		} else {
			if (v == this_val) {
				fprintf(g_st.out, "%s", name);
				v = 0;
				break;
			}
		}
	}
	va_end(ap);
	if (v)
		fprintf(g_st.out, "%s%#lx", first ? "" : "|", v);
}

static void print_mode(unsigned m)
{
	if (m & S_IFMT) {
		print_bits(0, m & S_IFMT, "",
			   C(S_IFREG), C(S_IFDIR), C(S_IFLNK), C(S_IFBLK),
			   C(S_IFCHR), C(S_IFIFO), C(S_IFSOCK), (long)0);
		fputc('|', g_st.out);
		m &= ~S_IFMT;
	}
	fprintf(g_st.out, "%#o", m);
}

static void print_ptr(long addr)
{
	if (!addr)
		fprintf(g_st.out, "NULL");
	else
		fprintf(g_st.out, "0x%lx", addr);
}

static void print_escaped_byte(unsigned char c)
{
	if (c >= 0x20 && c < 0x7f) {
		if (c == '"' || c == '\\')
			fputc('\\', g_st.out);
		fputc(c, g_st.out);
	} else {
		fputc('\\', g_st.out);
		if (c == '\n') fputc('n', g_st.out);
		else if (c == '\r') fputc('r', g_st.out);
		else if (c == '\t') fputc('t', g_st.out);
		else fprintf(g_st.out, "x%02x", c);
	}
}

static void print_string(pid_t pid, long addr, long limit)
{
	unsigned long offset = 0;
	long total = 0;
	char word[sizeof(long)];
	size_t i;

	if (!addr) {
		fprintf(g_st.out, "NULL");
		return;
	}

	fputc('"', g_st.out);
	for (;;) {
		long v;
		errno = 0;
		v = ptrace(PTRACE_PEEKDATA, pid, (void *)((unsigned long)addr + offset), NULL);
		if (errno) {
			fputc('"', g_st.out);
			return;
		}
		memcpy(word, &v, sizeof(v));
		for (i = 0; i < sizeof(v); ++i) {
			unsigned char c = (unsigned char)word[i];
			if (!c) {
				fputc('"', g_st.out);
				return;
			}
			print_escaped_byte(c);
			if (++total >= limit) {
				fprintf(g_st.out, "\"...");
				return;
			}
		}
		offset += sizeof(v);
	}
}

static void print_bytes(pid_t pid, long addr, long nbytes)
{
	long to_read, i;
	char buf[256];

	if (!addr) {
		fprintf(g_st.out, "NULL");
		return;
	}
	if (nbytes <= 0) {
		fprintf(g_st.out, "\"\"");
		return;
	}
	to_read = nbytes;
	if (to_read > g_st.str_limit)
		to_read = g_st.str_limit;
	if (to_read > (long)sizeof(buf))
		to_read = (long)sizeof(buf);

	if (ptrace_read_mem(pid, (unsigned long)addr, buf, (size_t)to_read) < 0) {
		print_ptr(addr);
		return;
	}
	fputc('"', g_st.out);
	for (i = 0; i < to_read; i++)
		print_escaped_byte((unsigned char)buf[i]);
	fputc('"', g_st.out);
	if (nbytes > to_read)
		fprintf(g_st.out, "...");
}

static void print_argv_array(pid_t pid, long addr)
{
	long ptrs[16];
	int i, max_items = g_st.verbose ? 16 : 6;

	if (!addr) {
		fprintf(g_st.out, "NULL");
		return;
	}
	fputc('[', g_st.out);
	for (i = 0; i < max_items; i++) {
		if (ptrace_read_mem(pid, (unsigned long)addr + (size_t)i * sizeof(long),
				    &ptrs[i], sizeof(long)) < 0) {
			fprintf(g_st.out, "...");
			break;
		}
		if (!ptrs[i])
			break;
		if (i)
			fprintf(g_st.out, ", ");
		print_string(pid, ptrs[i], g_st.str_limit);
	}
	if (i == max_items)
		fprintf(g_st.out, ", ...");
	fputc(']', g_st.out);
}

static void print_sockaddr(pid_t pid, long addr, long addrlen)
{
	struct sockaddr_storage ss;
	size_t rlen;

	if (!addr || addrlen <= 0) {
		print_ptr(addr);
		return;
	}
	rlen = (size_t)addrlen;
	if (rlen > sizeof(ss))
		rlen = sizeof(ss);
	memset(&ss, 0, sizeof(ss));
	if (ptrace_read_mem(pid, (unsigned long)addr, &ss, rlen) < 0) {
		print_ptr(addr);
		return;
	}

	if (ss.ss_family == AF_INET && rlen >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
		char ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
		fprintf(g_st.out, "{sa_family=AF_INET, sin_port=htons(%u), sin_addr=inet_addr(\"%s\")}",
			(unsigned)ntohs(sin->sin_port), ip);
	} else if (ss.ss_family == AF_INET6 && rlen >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
		char ip[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip));
		fprintf(g_st.out, "{sa_family=AF_INET6, sin6_port=htons(%u), sin6_addr=\"%s\"}",
			(unsigned)ntohs(sin6->sin6_port), ip);
	} else if (ss.ss_family == AF_UNIX && rlen >= sizeof(sa_family_t) + 1) {
		const struct sockaddr_un *sun = (const struct sockaddr_un *)&ss;
		fprintf(g_st.out, "{sa_family=AF_UNIX, sun_path=\"%.*s\"}",
			(int)(rlen - sizeof(sa_family_t)), sun->sun_path);
	} else if (ss.ss_family == AF_NETLINK && rlen >= sizeof(struct sockaddr_nl)) {
		const struct sockaddr_nl *nl = (const struct sockaddr_nl *)&ss;
		fprintf(g_st.out, "{sa_family=AF_NETLINK, nl_pid=%u, nl_groups=%#x}",
			(unsigned)nl->nl_pid, (unsigned)nl->nl_groups);
	} else {
		fprintf(g_st.out, "{sa_family=%u, ...}", (unsigned)ss.ss_family);
	}
}

static void print_struct(struct trace_proc *tp, long addr)
{
	if (!addr) {
		fprintf(g_st.out, "NULL");
		while (*tp->fmt && *tp->fmt != '}')
			++tp->fmt;
		if (*tp->fmt == '}')
			++tp->fmt;
	} else if (str_prefix(&tp->fmt, "ifreq}")) {
		struct ifreq ir;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &ir, sizeof(ir)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out, "{...}");
	} else if (str_prefix(&tp->fmt, "fsxattr}")) {
		struct fsxattr_compat fx;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &fx, sizeof(fx)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out,
				"{fsx_xflags=%#x, fsx_extsize=%u, fsx_nextents=%u, fsx_projid=%u, fsx_cowextsize=%u}",
				fx.fsx_xflags, fx.fsx_extsize, fx.fsx_nextents,
				fx.fsx_projid, fx.fsx_cowextsize);
	} else if (str_prefix(&tp->fmt, "long}")) {
		long l;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &l, sizeof(l)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out, "%ld", l);
	} else if (str_prefix(&tp->fmt, "longx}")) {
		long l;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &l, sizeof(l)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out, "%#lx", l);
	} else if (str_prefix(&tp->fmt, "rlimit}")) {
		struct rlimit rl;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &rl, sizeof(rl)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out, "{rlim_cur=%lld, rlim_max=%lld}",
				(long long)rl.rlim_cur, (long long)rl.rlim_max);
	} else if (str_prefix(&tp->fmt, "sigset}")) {
		unsigned long long ss = 0;
		int i;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &ss, sizeof(ss)) < 0) {
			print_ptr(addr);
		} else {
			fprintf(g_st.out, "[");
			for (i = 0; i < 64; ++i) {
				if (ss & (1ULL << i))
					fprintf(g_st.out, "%d ", i);
			}
			fprintf(g_st.out, "]");
		}
	} else if (str_prefix(&tp->fmt, "stat}")) {
		struct stat sb;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &sb, sizeof(sb)) < 0) {
			print_ptr(addr);
		} else if (g_st.verbose) {
			fprintf(g_st.out, "{st_dev=makedev(%#x, %#x), st_ino=%lld, st_mode=",
				major(sb.st_dev), minor(sb.st_dev), (long long)sb.st_ino);
			print_mode(sb.st_mode);
			fprintf(g_st.out,
				", st_nlink=%ld, st_uid=%u, st_gid=%u, st_blksize=%ld, st_blocks=%lld, st_size=%lld, st_atime=%lld, st_mtime=%lld, st_ctime=%lld}",
				(long)sb.st_nlink, (unsigned)sb.st_uid, (unsigned)sb.st_gid,
				(long)sb.st_blksize, (long long)sb.st_blocks,
				(long long)sb.st_size, (long long)sb.st_atime,
				(long long)sb.st_mtime, (long long)sb.st_ctime);
		} else {
			fprintf(g_st.out, "{st_mode=");
			print_mode(sb.st_mode);
			fprintf(g_st.out, ", st_size=%lld, ...}", (long long)sb.st_size);
		}
	} else if (str_prefix(&tp->fmt, "termios}")) {
		struct termios to;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &to, sizeof(to)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out, "{c_iflag=%#lx, c_oflag=%#lx, c_cflag=%#lx, c_lflag=%#lx}",
				(long)to.c_iflag, (long)to.c_oflag, (long)to.c_cflag, (long)to.c_lflag);
	} else if (str_prefix(&tp->fmt, "timespec}")) {
		struct timespec ts;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &ts, sizeof(ts)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out, "{tv_sec=%lld, tv_nsec=%lld}",
				(long long)ts.tv_sec, (long long)ts.tv_nsec);
	} else if (str_prefix(&tp->fmt, "winsize}")) {
		struct winsize ws;
		if (ptrace_read_mem(tp->pid, (unsigned long)addr, &ws, sizeof(ws)) < 0)
			print_ptr(addr);
		else
			fprintf(g_st.out, "{ws_row=%hu, ws_col=%hu, ws_xpixel=%hu, ws_ypixel=%hu}",
				ws.ws_row, ws.ws_col, ws.ws_xpixel, ws.ws_ypixel);
	} else {
		bb_error_msg_and_die("strace: unknown struct fmt '%s'", tp->fmt);
	}
}

static void strace_print_flags(struct trace_proc *tp, long v)
{
	if (str_prefix(&tp->fmt, "access|")) {
		print_bits(1, v, "F_OK", C(R_OK), C(W_OK), C(X_OK), (long)0);
	} else if (str_prefix(&tp->fmt, "mmap|")) {
		print_bits(1, v, NULL, C(MAP_SHARED), C(MAP_PRIVATE),
#ifdef MAP_32BIT
			   C(MAP_32BIT),
#endif
			   C(MAP_ANONYMOUS), C(MAP_FIXED), C(MAP_GROWSDOWN), C(MAP_HUGETLB),
#ifdef MAP_DENYWRITE
			   C(MAP_DENYWRITE),
#endif
			   (long)0);
	} else if (str_prefix(&tp->fmt, "open|")) {
		print_bits(1, v, "O_RDONLY", C(O_WRONLY), C(O_RDWR), C(O_CLOEXEC),
			   C(O_CREAT), C(O_DIRECTORY), C(O_EXCL), C(O_NOCTTY), C(O_NOFOLLOW),
			   C(O_TRUNC), C(O_ASYNC), C(O_APPEND), C(O_DSYNC),
			   C(O_NOATIME), C(O_NONBLOCK), C(O_PATH), C(O_SYNC),
#ifdef O_DIRECT
			   C(O_DIRECT),
#endif
			   (long)0x8000, "O_LARGEFILE", (long)0x410000, "O_TMPFILE", (long)0);
	} else if (str_prefix(&tp->fmt, "prot|")) {
		print_bits(1, v, "PROT_NONE", C(PROT_READ), C(PROT_WRITE), C(PROT_EXEC),
#ifdef PROT_BTI
			   C(PROT_BTI),
#endif
#ifdef PROT_MTE
			   C(PROT_MTE),
#endif
			   (long)0);
	} else if (str_prefix(&tp->fmt, "socktype|")) {
		long base = v & 0xf;
		long extra = v & ~0xfL;
		print_bits(0, base, "0", C(SOCK_STREAM), C(SOCK_DGRAM), C(SOCK_RAW),
			   C(SOCK_SEQPACKET), (long)0);
		if (extra) {
			fputc('|', g_st.out);
			print_bits(1, extra, NULL, C(SOCK_NONBLOCK), C(SOCK_CLOEXEC), (long)0);
		}
	} else if (str_prefix(&tp->fmt, "grnd|")) {
		print_bits(1, v, "0",
#ifdef GRND_RANDOM
			   C(GRND_RANDOM),
#endif
#ifdef GRND_NONBLOCK
			   C(GRND_NONBLOCK),
#endif
			   (long)0);
	} else {
		bb_error_msg_and_die("strace: unknown flags fmt '%s'", tp->fmt);
	}
}

static void print_alternatives(struct trace_proc *tp, long v)
{
	if (str_prefix(&tp->fmt, "af^")) {
		print_bits(0, v, "AF_UNSPEC", C(AF_UNIX), C(AF_INET), C(AF_INET6),
			   C(AF_NETLINK),
#ifdef AF_PACKET
			   C(AF_PACKET),
#endif
			   (long)0);
	} else if (str_prefix(&tp->fmt, "fcntl^")) {
		print_bits(0, v, "F_DUPFD", C(F_GETFD), C(F_SETFD), C(F_GETFL),
			   C(F_SETFL), C(F_GETLK), C(F_SETLK), C(F_SETLKW),
			   C(F_SETOWN), C(F_GETOWN),
#ifdef F_DUPFD_CLOEXEC
			   C(F_DUPFD_CLOEXEC),
#endif
			   (long)0);
	} else if (str_prefix(&tp->fmt, "clockid^")) {
		print_bits(0, v, "CLOCK_REALTIME", C(CLOCK_MONOTONIC),
			   C(CLOCK_PROCESS_CPUTIME_ID), C(CLOCK_THREAD_CPUTIME_ID),
			   C(CLOCK_MONOTONIC_RAW), C(CLOCK_REALTIME_COARSE),
			   C(CLOCK_MONOTONIC_COARSE), C(CLOCK_BOOTTIME),
#ifdef CLOCK_REALTIME_ALARM
			   C(CLOCK_REALTIME_ALARM),
#endif
#ifdef CLOCK_BOOTTIME_ALARM
			   C(CLOCK_BOOTTIME_ALARM),
#endif
			   (long)0);
	} else if (str_prefix(&tp->fmt, "rlimit^")) {
		print_bits(0, v, "RLIMIT_CPU", C(RLIMIT_FSIZE), C(RLIMIT_DATA),
			   C(RLIMIT_STACK), C(RLIMIT_CORE), C(RLIMIT_RSS), C(RLIMIT_NPROC),
			   C(RLIMIT_NOFILE), C(RLIMIT_MEMLOCK), C(RLIMIT_AS), C(RLIMIT_LOCKS),
			   C(RLIMIT_SIGPENDING), C(RLIMIT_MSGQUEUE), C(RLIMIT_NICE),
			   C(RLIMIT_RTPRIO),
#ifdef RLIMIT_RTTIME
			   C(RLIMIT_RTTIME),
#endif
			   (long)0);
	} else if (str_prefix(&tp->fmt, "seek^")) {
		print_bits(0, v, "SEEK_SET", C(SEEK_CUR), C(SEEK_END),
#ifdef SEEK_DATA
			   C(SEEK_DATA),
#endif
#ifdef SEEK_HOLE
			   C(SEEK_HOLE),
#endif
			   (long)0);
	} else if (str_prefix(&tp->fmt, "sig^")) {
		print_bits(0, v, "SIG_BLOCK", C(SIG_UNBLOCK), C(SIG_SETMASK), (long)0);
	} else {
		bb_error_msg_and_die("strace: unknown alt fmt '%s'", tp->fmt);
	}
}

static void print_args(struct trace_proc *tp, long exit_res)
{
	int i;

	for (i = 0; *tp->fmt && tp->arg < 6; i++, tp->arg++) {
		long v = tp->regs[REG_ORDER[tp->arg]];
		char ch;

		if (i)
			fprintf(g_st.out, ", ");
		switch (ch = *tp->fmt++) {
		case 'd': fprintf(g_st.out, "%ld", v); break;
		case 'f':
			if ((int)v == AT_FDCWD)
				fprintf(g_st.out, "AT_FDCWD");
			else
				fprintf(g_st.out, "%ld", v);
			break;
		case 'F': print_string(tp->pid, v, 4096); break;
		case 'i': fprintf(g_st.out, "%s", strioctl((int)v)); break;
		case 'm': print_mode((unsigned)v); break;
		case 'o': fprintf(g_st.out, "%ld", v); break;
		case 'p': print_ptr(v); break;
		case 's': print_string(tp->pid, v, g_st.str_limit); break;
		case 'B': {
			long cnt = (tp->arg + 1 < 6) ? tp->regs[REG_ORDER[tp->arg + 1]] : g_st.str_limit;
			print_bytes(tp->pid, v, cnt);
			break;
		}
		case 'R':
			print_bytes(tp->pid, v, exit_res);
			break;
		case 'V':
			print_argv_array(tp->pid, v);
			break;
		case 'A': {
			long alen = (tp->arg + 1 < 6) ? tp->regs[REG_ORDER[tp->arg + 1]] : 0;
			print_sockaddr(tp->pid, v, alen);
			break;
		}
		case 'S': {
			const char *sn = get_signame((int)v);
			if (sn && sn[0] && !isdigit((unsigned char)sn[0]))
				fprintf(g_st.out, "SIG%s", sn);
			else
				fprintf(g_st.out, "%ld", v);
			break;
		}
		case 'z': fprintf(g_st.out, "%lu", (unsigned long)v); break;
		case 'x': fprintf(g_st.out, "%#lx", v); break;
		case '{': print_struct(tp, v); break;
		case '|': strace_print_flags(tp, v); break;
		case '^': print_alternatives(tp, v); break;
		case '/': return;
		default: fprintf(g_st.out, "?%c<%#lx>", ch, v); break;
		}
	}
}

static void print_enter(struct trace_proc *tp)
{
	struct iovec v = { .iov_base = &tp->regs, .iov_len = sizeof(tp->regs) };
	const char *name;
	unsigned char cat_flags = 0;

	if (ptrace(PTRACE_GETREGSET, tp->pid, (void *)(long)NT_PRSTATUS, &v) != 0)
		return;
	tp->syscall = tp->regs[REG_ORDER[6]];

	if (tp->syscall >= 0 &&
	    (size_t)tp->syscall < ARRAY_SIZE(strace_sys_tbl) &&
	    strace_sys_tbl[tp->syscall].name) {
		cat_flags = strace_sys_tbl[tp->syscall].flags;
	}

	if (tp->syscall == __NR_ioctl) {
		name = "ioctl";
		switch (tp->regs[REG_ORDER[1]]) {
		case FS_IOC_FSGETXATTR: tp->fmt = "fi/{fsxattr}"; break;
		case FS_IOC_FSSETXATTR: tp->fmt = "fi{fsxattr}"; break;
		case FS_IOC_GETFLAGS:   tp->fmt = "fi/{longx}"; break;
		case FS_IOC_GETVERSION: tp->fmt = "fi/{long}"; break;
		case FS_IOC_SETFLAGS:   tp->fmt = "fi{long}"; break;
		case FS_IOC_SETVERSION: tp->fmt = "fi{long}"; break;
		case SIOCGIFADDR: case SIOCGIFBRDADDR: case SIOCGIFDSTADDR:
		case SIOCGIFFLAGS: case SIOCGIFHWADDR: case SIOCGIFMAP:
		case SIOCGIFMTU: case SIOCGIFNETMASK: case SIOCGIFTXQLEN:
			tp->fmt = "fi/{ifreq}"; break;
		case SIOCSIFADDR: case SIOCSIFBRDADDR: case SIOCSIFDSTADDR:
		case SIOCSIFFLAGS: case SIOCSIFHWADDR: case SIOCSIFMAP:
		case SIOCSIFMTU: case SIOCSIFNETMASK: case SIOCSIFTXQLEN:
			tp->fmt = "fi{ifreq}"; break;
		case TCGETS:     tp->fmt = "fi/{termios}"; break;
		case TCSETS:     tp->fmt = "fi{termios}"; break;
		case TIOCGWINSZ: tp->fmt = "fi/{winsize}"; break;
		case TIOCSWINSZ: tp->fmt = "fi{winsize}"; break;
		default:
			tp->fmt = (tp->regs[REG_ORDER[0]] & 1) ? "fip" : "fi/p";
			break;
		}
	} else switch (tp->syscall) {
#define SC(n, f) case __NR_##n: name = #n; tp->fmt = f; break
#ifdef __NR_access
		SC(access, "F|access|");
#endif
#ifdef __NR_arch_prctl
		SC(arch_prctl, "dp");
#endif
		SC(bind, "fAd");
		SC(brk, "p");
#ifdef __NR_clock_nanosleep
		SC(clock_nanosleep, "^clockid^d{timespec}/{timespec}");
#endif
		SC(clone, "xpppp");
		SC(close, "d");
		SC(connect, "fAd");
		SC(dup, "f");
#ifdef __NR_dup2
		SC(dup2, "ff");
#endif
		SC(dup3, "ff|open|");
		SC(execve, "FVp");
#ifdef __NR_execveat
		SC(execveat, "fFVpx");
#endif
		SC(exit_group, "d");
		SC(faccessat, "fF|access|");
#ifdef __NR_fcntl
		SC(fcntl, "f^fcntl^x");
#endif
#ifdef __NR_fstat
		SC(fstat, "f/{stat}");
#endif
		SC(futex, "pdxppx");
		SC(getcwd, "/Fz");
		SC(getdents64, "dpz");
		SC(getegid, "");
		SC(geteuid, "");
		SC(getpeername, "f/Ap");
#ifdef __NR_getrandom
		SC(getrandom, "pz|grnd|");
#endif
		SC(getsockname, "f/Ap");
		SC(getgid, "");
		SC(getuid, "");
		SC(getxattr, "Fspz");
		SC(lgetxattr, "Fspz");
		SC(fgetxattr, "fspz");
		SC(kill, "dS");
		SC(listen, "fd");
#ifdef __NR_lseek
		SC(lseek, "fo^seek^");
#endif
#ifdef __NR_lstat
		SC(lstat, "s/{stat}");
#endif
#ifdef __NR_mmap
		SC(mmap, "pz|prot||mmap|fx");
#endif
		SC(mprotect, "pz|prot|");
		SC(mremap, "pzzdp");
		SC(munmap, "pz");
#ifdef __NR_nanosleep
		SC(nanosleep, "{timespec}/{timespec}");
#endif
#ifdef __NR_newfstatat
		SC(newfstatat, "fF/{stat}d");
#endif
#ifdef __NR_open
		SC(open, "Fd|open|m");
#endif
		SC(openat, "fF|open|m");
#ifdef __NR_poll
		SC(poll, "pdd");
#endif
		SC(ppoll, "pz{timespec}p");
		SC(pread64, "d/Rzd");
#ifdef __NR_prlimit64
		SC(prlimit64, "d^rlimit^{rlimit}/{rlimit}");
#endif
		SC(pwrite64, "dBzd");
		SC(read, "d/Rz");
#ifdef __NR_readlink
		SC(readlink, "F/sz");
#endif
		SC(readlinkat, "fF/sz");
		SC(recvfrom, "d/RzpAp");
#ifdef __NR_rseq
		SC(rseq, "pzxx");
#endif
		SC(rt_sigaction, "Sppz");
		SC(rt_sigprocmask, "^sig^{sigset}/{sigset}z");
		SC(sendto, "dBzAd");
		SC(set_robust_list, "pd");
		SC(set_tid_address, "p");
		SC(socket, "^af^|socktype|d");
		SC(socketpair, "^af^|socktype|dp");
#ifdef __NR_stat
		SC(stat, "F/{stat}");
#endif
#ifdef __NR_statfs
		SC(statfs, "Fp");
#endif
#ifdef __NR_statx
		SC(statx, "fFxxp");
#endif
		SC(sysinfo, "p");
		SC(tgkill, "ddS");
		SC(umask, "m");
		SC(uname, "p");
		SC(wait4, "dpxp");
		SC(write, "dBz");
#undef SC
		default:
			if (tp->syscall >= 0 &&
			    (size_t)tp->syscall < ARRAY_SIZE(strace_sys_tbl) &&
			    strace_sys_tbl[tp->syscall].name) {
				static const char *const pfmts[7] = {
					"", "p", "pp", "ppp", "pppp", "ppppp", "pppppp"
				};
				unsigned nargs = strace_sys_tbl[tp->syscall].nargs;
				name = strace_sys_tbl[tp->syscall].name;
				tp->fmt = pfmts[(nargs <= 6) ? nargs : 6];
				break;
			}
			snprintf(g_st.buf, sizeof(g_st.buf), "SYS_%ld", tp->syscall);
			name = g_st.buf;
			tp->fmt = "pppppp";
			break;
	}

	tp->printing = (smallint)syscall_matches_filter(name, cat_flags);
	tp->arg = 0;
	if (!tp->printing)
		return;

	if (g_st.multi_pid_seen)
		fprintf(g_st.out, "[pid %d] ", (int)tp->pid);
	fprintf(g_st.out, "%s(", name);
	print_args(tp, 0);
}

static void print_exit(struct trace_proc *tp)
{
	long regs[256 / sizeof(long)];
	struct iovec v = { .iov_base = &regs, .iov_len = sizeof(regs) };
	long result;

#ifndef __NR_mmap
#define __NR_mmap __NR_mmap2
#endif

	if (!tp->printing)
		return;

	if (ptrace(PTRACE_GETREGSET, tp->pid, (void *)(long)NT_PRSTATUS, &v) != 0) {
		fprintf(g_st.out, ") = ?\n");
		fflush(g_st.out);
		return;
	}
	result = regs[REG_ORDER[7]];
	if (*tp->fmt)
		print_args(tp, result);
	fprintf(g_st.out, ") = ");
	if ((unsigned long)result >= (unsigned long)-4095L) {
		int err = (int)(-result);
		fprintf(g_st.out, "-1 %s (%s)", strerrno_name(err), strerror(err));
	} else if (tp->syscall == __NR_mmap || tp->syscall == __NR_brk) {
		print_ptr(result);
	} else {
		fprintf(g_st.out, "%ld", result);
	}
	fputc('\n', g_st.out);
	fflush(g_st.out);
}

static void strace_detach_all(int sig)
{
	int i;

	(void)sig;
	for (i = 0; i < g_st.num_procs; i++)
		ptrace(PTRACE_DETACH, g_st.procs[i].pid, 0, 0);
	_exit(1);
}

int strace_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int strace_main(int argc, char **argv)
{
	int opt;
	int attach_pid = 0;
	const char *out_path = NULL;
	pid_t root_pid;
	int status = 0;
	int root_exit_status = 0;
	long ptr_opts = PTRACE_O_TRACESYSGOOD;

	memset(&g_st, 0, sizeof(g_st));
	g_st.str_limit = 32;
	g_st.out = stderr;

	while ((opt = getopt(argc, argv, "+fvp:s:e:o:")) != -1) {
		switch (opt) {
		case 'f':
			g_st.follow_forks = 1;
			break;
		case 'v':
			g_st.verbose = 1;
			break;
		case 'p':
			attach_pid = xatoi_positive(optarg);
			break;
		case 's':
			g_st.str_limit = xatol_range(optarg, 0, 65536);
			break;
		case 'e':
			parse_trace_expr(optarg);
			break;
		case 'o':
			out_path = optarg;
			break;
		default:
			bb_show_usage();
		}
	}

	if (out_path)
		g_st.out = xfopen_for_write(out_path);

	if (g_st.follow_forks)
		ptr_opts |= PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;

	if (attach_pid > 0) {
		if (optind < argc)
			bb_show_usage();
		root_pid = (pid_t)attach_pid;
		signal(SIGINT, strace_detach_all);
		xptrace(PTRACE_ATTACH, root_pid, 0, 0);
	} else {
		if (optind >= argc)
			bb_show_usage();
		root_pid = xfork();
		if (root_pid == 0) {
			if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0)
				bb_perror_msg_and_die("PTRACE_TRACEME");
			raise(SIGSTOP);
			BB_EXECVP_or_die(argv + optind);
		}
	}

	do {
		if (waitpid(root_pid, &status, 0) < 0)
			bb_perror_msg_and_die("waitpid");
	} while (!WIFSTOPPED(status));

	xptrace(PTRACE_SETOPTIONS, root_pid, 0, (void *)ptr_opts);
	add_proc(root_pid);
	xptrace(PTRACE_SYSCALL, root_pid, 0, 0);

	while (g_st.num_procs > 0) {
		pid_t pid = waitpid(-1, &status, __WALL);
		struct trace_proc *tp;

		if (pid < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		tp = find_proc(pid);
		if (!tp) {
			/* New child from -f arrived before parent's PTRACE_EVENT_* */
			if (g_st.follow_forks && WIFSTOPPED(status)) {
				tp = add_proc(pid);
				if (tp) {
					ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)ptr_opts);
					ptrace(PTRACE_SYSCALL, pid, 0, 0);
				}
			}
			continue;
		}

		if (WIFEXITED(status) || WIFSIGNALED(status)) {
			if (tp->in_syscall && tp->printing) {
				fprintf(g_st.out, ") = ?\n");
				fflush(g_st.out);
			}
			if (pid == root_pid)
				root_exit_status = status;
			else if (g_st.multi_pid_seen) {
				fprintf(g_st.out, "[pid %d] +++ exited +++\n", (int)pid);
				fflush(g_st.out);
			}
			del_proc(pid);
			continue;
		}

		if (WIFSTOPPED(status)) {
			int sig = WSTOPSIG(status);
			int ev = (status >> 16) & 0xffff;

			if (sig & 0x80) {
				if (!tp->in_syscall) {
					tp->in_syscall = 1;
					print_enter(tp);
				} else {
					tp->in_syscall = 0;
					print_exit(tp);
				}
			} else if (ev == PTRACE_EVENT_FORK ||
				   ev == PTRACE_EVENT_VFORK ||
				   ev == PTRACE_EVENT_CLONE) {
				unsigned long new_pid = 0;
				if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_pid) == 0 && new_pid > 0) {
					if (!find_proc((pid_t)new_pid))
						add_proc((pid_t)new_pid);
				}
			} else if (sig != SIGTRAP && sig != SIGSTOP) {
				tp->inject_sig = sig;
				if (g_st.multi_pid_seen)
					fprintf(g_st.out, "[pid %d] ", (int)pid);
				fprintf(g_st.out, "--- SIG%s ---\n", get_signame(sig));
			}

			ptrace(PTRACE_SYSCALL, pid, 0, (void *)(long)tp->inject_sig);
			tp->inject_sig = 0;
		}
	}

	if (WIFEXITED(root_exit_status))
		fprintf(g_st.out, "+++ exited with %d +++\n", WEXITSTATUS(root_exit_status));
	else if (WIFSIGNALED(root_exit_status))
		fprintf(g_st.out, "+++ killed by SIG%s +++\n", get_signame(WTERMSIG(root_exit_status)));

	if (out_path && g_st.out != stderr)
		fclose(g_st.out);

	return EXIT_SUCCESS;
}
