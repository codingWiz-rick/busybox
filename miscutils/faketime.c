/* vi: set sw=4 ts=4: */
/*
 * faketime.c - Manipulate system time seen by a process and its children.
 *
 * Dual-mode architecture:
 *   1. Default ptrace mode (single-binary, zero .so dependencies, works on
 *      both 100% static musl-arm64 and dynamic glibc binaries). Strips
 *      AT_SYSINFO_EHDR from the tracee auxv on execve exit so libc falls
 *      back from vDSO to real clock_gettime/gettimeofday/time syscalls.
 *   2. Classic LD_PRELOAD mode (-l <libfaketime.so>) setting FAKETIME.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config FAKETIME
//config:	bool "faketime (Manipulate system time for a command)"
//config:	default y
//config:	help
//config:	  Run a command with a faked system clock. Uses ptrace by default
//config:	  (works on static and dynamic binaries), or LD_PRELOAD with -l.

//applet:IF_FAKETIME(APPLET(faketime, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_FAKETIME) += faketime.o

//usage:#define faketime_trivial_usage
//usage:       "[-f] [-m] [--freeze] [-p PID] [-l LIB] [--] TIMESTAMP COMMAND [ARGS...]"
//usage:#define faketime_full_usage "\n\n"
//usage:       "Run COMMAND with a faked system clock.\n"
//usage:     "\nOptions:"
//usage:     "\n	-f		Advanced timestamp spec (absolute freezes unless '@' prefix)"
//usage:     "\n	-m		Multi-threaded mode (ignored in ptrace; always enabled)"
//usage:     "\n	--freeze	Freeze clock at TIMESTAMP"
//usage:     "\n	--exclude-monotonic	Do not fake CLOCK_MONOTONIC"
//usage:     "\n	-p PID		Fake getpid() return value"
//usage:     "\n	-l LIB		Use LD_PRELOAD=LIB instead of ptrace"

#include "libbb.h"
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <elf.h>
#include <time.h>
#include <signal.h>

#ifndef PTRACE_O_TRACESYSGOOD
# define PTRACE_O_TRACESYSGOOD 0x00000001
#endif
#ifndef PTRACE_O_TRACEFORK
# define PTRACE_O_TRACEFORK    0x00000002
#endif
#ifndef PTRACE_O_TRACEVFORK
# define PTRACE_O_TRACEVFORK   0x00000004
#endif
#ifndef PTRACE_O_TRACECLONE
# define PTRACE_O_TRACECLONE   0x00000008
#endif
#ifndef PTRACE_O_TRACEEXEC
# define PTRACE_O_TRACEEXEC    0x00000010
#endif
#ifndef PTRACE_EVENT_FORK
# define PTRACE_EVENT_FORK     1
#endif
#ifndef PTRACE_EVENT_VFORK
# define PTRACE_EVENT_VFORK    2
#endif
#ifndef PTRACE_EVENT_CLONE
# define PTRACE_EVENT_CLONE    3
#endif
#ifndef PTRACE_EVENT_EXEC
# define PTRACE_EVENT_EXEC     4
#endif
#ifndef PTRACE_GETEVENTMSG
# define PTRACE_GETEVENTMSG    0x4201
#endif
#ifndef NT_ARM_SYSTEM_CALL
# define NT_ARM_SYSTEM_CALL    0x404
#endif
#ifndef PTRACE_SET_SYSCALL
# define PTRACE_SET_SYSCALL    23
#endif
#ifndef __WALL
# define __WALL                0x40000000
#endif
#ifndef AT_NULL
# define AT_NULL               0
#endif
#ifndef AT_IGNORE
# define AT_IGNORE             1
#endif
#ifndef AT_SYSINFO_EHDR
# define AT_SYSINFO_EHDR       33
#endif

/* =========================================================================
 * Architecture Register & Syscall Abstraction
 * ========================================================================= */

#if defined(__x86_64__)
struct ft_regs { struct user_regs_struct u; };
static int ft_getregs(pid_t pid, struct ft_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int ft_setregs(pid_t pid, struct ft_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long ft_scno(const struct ft_regs *r) { return (long)r->u.orig_rax; }
static long ft_ret(const struct ft_regs *r)  { return (long)r->u.rax; }
static void ft_set_ret(struct ft_regs *r, long v) { r->u.rax = (unsigned long)v; }
static unsigned long ft_sp(const struct ft_regs *r) { return (unsigned long)r->u.rsp; }
static unsigned long ft_arg(const struct ft_regs *r, int i)
{
	switch (i) {
	case 0: return r->u.rdi;
	case 1: return r->u.rsi;
	case 2: return r->u.rdx;
	default: return 0;
	}
}
static int ft_set_scno(pid_t pid, struct ft_regs *r, long scno)
{
	r->u.orig_rax = (unsigned long)scno;
	return ft_setregs(pid, r);
}
#elif defined(__aarch64__)
struct ft_regs { struct user_regs_struct u; };
static int ft_getregs(pid_t pid, struct ft_regs *r)
{
	struct iovec iov = { &r->u, sizeof(r->u) };
	return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
}
static int ft_setregs(pid_t pid, struct ft_regs *r)
{
	struct iovec iov = { &r->u, sizeof(r->u) };
	return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
}
static long ft_scno(const struct ft_regs *r) { return (long)r->u.regs[8]; }
static long ft_ret(const struct ft_regs *r)  { return (long)r->u.regs[0]; }
static void ft_set_ret(struct ft_regs *r, long v) { r->u.regs[0] = (unsigned long)v; }
static unsigned long ft_sp(const struct ft_regs *r) { return (unsigned long)r->u.sp; }
static unsigned long ft_arg(const struct ft_regs *r, int i)
{
	return (i >= 0 && i < 3) ? (unsigned long)r->u.regs[i] : 0;
}
static int ft_set_scno(pid_t pid, struct ft_regs *r, long scno)
{
	int s = (int)scno;
	struct iovec iov = { &s, sizeof(s) };
	if (ft_setregs(pid, r) < 0)
		return -1;
	return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_SYSTEM_CALL, &iov);
}
#elif defined(__arm__)
struct ft_regs { struct user_regs u; };
static int ft_getregs(pid_t pid, struct ft_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int ft_setregs(pid_t pid, struct ft_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long ft_scno(const struct ft_regs *r) { return (long)r->u.uregs[7]; }
static long ft_ret(const struct ft_regs *r)  { return (long)r->u.uregs[0]; }
static void ft_set_ret(struct ft_regs *r, long v) { r->u.uregs[0] = (unsigned long)v; }
static unsigned long ft_sp(const struct ft_regs *r) { return (unsigned long)r->u.uregs[13]; }
static unsigned long ft_arg(const struct ft_regs *r, int i)
{
	return (i >= 0 && i < 3) ? (unsigned long)r->u.uregs[i] : 0;
}
static int ft_set_scno(pid_t pid, struct ft_regs *r, long scno)
{
	if (ft_setregs(pid, r) < 0)
		return -1;
	return ptrace(PTRACE_SET_SYSCALL, pid, 0, (void *)scno);
}
#elif defined(__i386__)
struct ft_regs { struct user_regs_struct u; };
static int ft_getregs(pid_t pid, struct ft_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int ft_setregs(pid_t pid, struct ft_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long ft_scno(const struct ft_regs *r) { return (long)r->u.orig_eax; }
static long ft_ret(const struct ft_regs *r)  { return (long)r->u.eax; }
static void ft_set_ret(struct ft_regs *r, long v) { r->u.eax = (unsigned long)v; }
static unsigned long ft_sp(const struct ft_regs *r) { return (unsigned long)r->u.esp; }
static unsigned long ft_arg(const struct ft_regs *r, int i)
{
	switch (i) {
	case 0: return r->u.ebx;
	case 1: return r->u.ecx;
	case 2: return r->u.edx;
	default: return 0;
	}
}
static int ft_set_scno(pid_t pid, struct ft_regs *r, long scno)
{
	r->u.orig_eax = (unsigned long)scno;
	return ft_setregs(pid, r);
}
#else
# error "Unsupported architecture for ptrace faketime"
#endif

static int ft_read_mem(pid_t pid, unsigned long addr, void *buf, size_t len)
{
	unsigned char *out = (unsigned char *)buf;
	size_t i = 0;

	if (!addr)
		return -1;
	while (i < len) {
		unsigned long align = (addr + i) & (sizeof(long) - 1);
		unsigned long word;
		size_t chunk = sizeof(long) - align;
		if (chunk > len - i)
			chunk = len - i;
		errno = 0;
		word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + i - align), 0);
		if (errno)
			return -1;
		memcpy(out + i, ((unsigned char *)&word) + align, chunk);
		i += chunk;
	}
	return 0;
}

static int ft_write_mem(pid_t pid, unsigned long addr, const void *buf, size_t len)
{
	const unsigned char *in = (const unsigned char *)buf;
	size_t i = 0;

	if (!addr)
		return -1;
	while (i < len) {
		unsigned long align = (addr + i) & (sizeof(long) - 1);
		unsigned long word = 0;
		size_t chunk = sizeof(long) - align;
		if (chunk > len - i)
			chunk = len - i;
		if (align != 0 || chunk < sizeof(long)) {
			errno = 0;
			word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + i - align), 0);
			if (errno)
				return -1;
		}
		memcpy(((unsigned char *)&word) + align, in + i, chunk);
		if (ptrace(PTRACE_POKEDATA, pid, (void *)(addr + i - align), (void *)word) < 0)
			return -1;
		i += chunk;
	}
	return 0;
}

/* Strip AT_SYSINFO_EHDR from initial stack auxv so libc uses syscalls instead of vDSO */
static void ft_disable_vdso(pid_t pid)
{
	struct ft_regs r;
	unsigned long sp;
	unsigned long argc_val = 0;
	unsigned long ptr;
	int guard = 0;

	if (ft_getregs(pid, &r) < 0)
		return;
	sp = ft_sp(&r);
	if (ft_read_mem(pid, sp, &argc_val, sizeof(argc_val)) < 0)
		return;

	/* Skip argc + argv[argc] + NULL */
	ptr = sp + (1 + argc_val + 1) * sizeof(unsigned long);

	/* Skip envp[] until NULL */
	while (guard++ < 4096) {
		unsigned long val = 0;
		if (ft_read_mem(pid, ptr, &val, sizeof(val)) < 0)
			return;
		ptr += sizeof(unsigned long);
		if (val == 0)
			break;
	}

	/* Walk auxv[] pairs (a_type, a_val) */
	guard = 0;
	while (guard++ < 256) {
		unsigned long a_type = 0;
		if (ft_read_mem(pid, ptr, &a_type, sizeof(a_type)) < 0)
			return;
		if (a_type == AT_NULL)
			break;
		if (a_type == AT_SYSINFO_EHDR) {
			unsigned long ign = AT_IGNORE;
			ft_write_mem(pid, ptr, &ign, sizeof(ign));
			break;
		}
		ptr += 2 * sizeof(unsigned long);
	}
}

/* =========================================================================
 * Timestamp Specification & Virtual Clock Calculation
 * ========================================================================= */

struct ft_spec {
	int frozen;
	int exclude_monotonic;
	long fake_pid;
	double rate;
	struct timespec base_fake;
	struct timespec base_real;
};

static int ft_parse_ts(const char *s, struct ft_spec *spec, int adv_fmt)
{
	const char *p = s;
	struct tm tm;
	int tick_from = 0;
	double mult = 1.0;
	const char *sp;

	memset(spec, 0, sizeof(*spec));
	spec->rate = 1.0;
	clock_gettime(CLOCK_REALTIME, &spec->base_real);

	if (*p == '@') {
		tick_from = 1;
		p++;
	}

	/* Check optional speed factor "x<rate>" after space */
	sp = strstr(p, " x");
	if (sp)
		mult = strtod(sp + 2, NULL);

	if (*p == '+' || *p == '-') {
		char *end;
		double val = strtod(p, &end);
		long long delta_ns;
		double factor = 1.0;

		if (end == p)
			return -1;
		if (*end == 'y' || *end == 'Y')
			factor = 365.0 * 86400.0;
		else if (*end == 'd' || *end == 'D')
			factor = 86400.0;
		else if (*end == 'h' || *end == 'H')
			factor = 3600.0;
		else if (*end == 'm' || *end == 'M')
			factor = 60.0;
		delta_ns = (long long)(val * factor * 1000000000.0);
		spec->base_fake.tv_sec = spec->base_real.tv_sec + (time_t)(delta_ns / 1000000000LL);
		spec->base_fake.tv_nsec = spec->base_real.tv_nsec + (long)(delta_ns % 1000000000LL);
		if (spec->base_fake.tv_nsec < 0) {
			spec->base_fake.tv_sec -= 1;
			spec->base_fake.tv_nsec += 1000000000L;
		} else if (spec->base_fake.tv_nsec >= 1000000000L) {
			spec->base_fake.tv_sec += 1;
			spec->base_fake.tv_nsec -= 1000000000L;
		}
		spec->rate = mult;
		return 0;
	}

	memset(&tm, 0, sizeof(tm));
	tm.tm_isdst = -1;
	if (strptime(p, "%Y-%m-%d %H:%M:%S", &tm) != NULL ||
		strptime(p, "%Y-%m-%d", &tm) != NULL) {
		time_t t = mktime(&tm);
		if (t == (time_t)-1)
			return -1;
		spec->base_fake.tv_sec = t;
		spec->base_fake.tv_nsec = 0;
		spec->frozen = (adv_fmt && !tick_from) ? 1 : 0;
		spec->rate = mult;
		return 0;
	}

	/* Fallback: unix epoch seconds */
	{
		char *end;
		long long sec = strtoll(p, &end, 10);
		if (end != p && (*end == '\0' || *end == ' ')) {
			spec->base_fake.tv_sec = (time_t)sec;
			spec->base_fake.tv_nsec = 0;
			spec->frozen = (adv_fmt && !tick_from) ? 1 : 0;
			spec->rate = mult;
			return 0;
		}
	}

	return -1;
}

static void ft_compute_now(const struct ft_spec *spec, struct timespec *out)
{
	struct timespec real_now;
	double elapsed;
	long long add_ns;

	if (spec->frozen) {
		*out = spec->base_fake;
		return;
	}
	clock_gettime(CLOCK_REALTIME, &real_now);
	elapsed = (double)(real_now.tv_sec - spec->base_real.tv_sec) +
			  (double)(real_now.tv_nsec - spec->base_real.tv_nsec) / 1e9;
	elapsed *= spec->rate;
	add_ns = (long long)(elapsed * 1e9);
	out->tv_sec = spec->base_fake.tv_sec + (time_t)(add_ns / 1000000000LL);
	out->tv_nsec = spec->base_fake.tv_nsec + (long)(add_ns % 1000000000LL);
	if (out->tv_nsec < 0) {
		out->tv_sec -= 1;
		out->tv_nsec += 1000000000L;
	} else if (out->tv_nsec >= 1000000000L) {
		out->tv_sec += 1;
		out->tv_nsec -= 1000000000L;
	}
}

/* =========================================================================
 * Multi-Process ptrace Engine
 * ========================================================================= */

#define FT_MAX_PROCS 256

struct ft_proc {
	pid_t pid;
	int in_syscall;
	long scno;
	unsigned long args[3];
	int force_ret;
	long forced_ret_val;
};

static struct ft_proc ft_procs[FT_MAX_PROCS];

static struct ft_proc *ft_find_proc(pid_t pid)
{
	int i;
	for (i = 0; i < FT_MAX_PROCS; i++)
		if (ft_procs[i].pid == pid)
			return &ft_procs[i];
	return NULL;
}

static struct ft_proc *ft_add_proc(pid_t pid)
{
	int i;
	struct ft_proc *p = ft_find_proc(pid);
	if (p)
		return p;
	for (i = 0; i < FT_MAX_PROCS; i++) {
		if (ft_procs[i].pid == 0) {
			memset(&ft_procs[i], 0, sizeof(ft_procs[i]));
			ft_procs[i].pid = pid;
			return &ft_procs[i];
		}
	}
	return NULL;
}

static void ft_del_proc(pid_t pid)
{
	struct ft_proc *p = ft_find_proc(pid);
	if (p)
		p->pid = 0;
}

static int run_ptrace_faketime(const struct ft_spec *spec, char **cmd_argv)
{
	pid_t child;
	int status;
	int exit_code = 0;
	unsigned long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
						 PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE |
						 PTRACE_O_TRACEEXEC;

	child = fork();
	if (child < 0)
		bb_simple_perror_msg_and_die("fork");
	if (child == 0) {
		if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0)
			bb_simple_perror_msg_and_die("PTRACE_TRACEME");
		raise(SIGSTOP);
		execvp(cmd_argv[0], cmd_argv);
		bb_perror_msg_and_die("exec %s", cmd_argv[0]);
	}

	if (waitpid(child, &status, 0) < 0)
		bb_simple_perror_msg_and_die("waitpid");
	if (ptrace(PTRACE_SETOPTIONS, child, 0, (void *)opts) < 0)
		bb_simple_perror_msg_and_die("PTRACE_SETOPTIONS");
	ft_add_proc(child);
	ptrace(PTRACE_SYSCALL, child, 0, 0);

	for (;;) {
		pid_t pid = waitpid(-1, &status, __WALL);
		struct ft_proc *p;
		int sig;

		if (pid < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (WIFEXITED(status)) {
			if (pid == child)
				exit_code = WEXITSTATUS(status);
			ft_del_proc(pid);
			continue;
		}
		if (WIFSIGNALED(status)) {
			if (pid == child)
				exit_code = 128 + WTERMSIG(status);
			ft_del_proc(pid);
			continue;
		}
		if (!WIFSTOPPED(status))
			continue;

		sig = WSTOPSIG(status);
		p = ft_find_proc(pid);

		if (sig == (SIGTRAP | 0x80)) {
			struct ft_regs r;
			if (p && ft_getregs(pid, &r) == 0) {
				if (!p->in_syscall) {
					p->in_syscall = 1;
					p->scno = ft_scno(&r);
					p->args[0] = ft_arg(&r, 0);
					p->args[1] = ft_arg(&r, 1);
					p->args[2] = ft_arg(&r, 2);
					p->force_ret = 0;

					if (spec->fake_pid > 0 && p->scno == __NR_getpid) {
						p->force_ret = 1;
						p->forced_ret_val = spec->fake_pid;
						ft_set_scno(pid, &r, __NR_getppid);
					}
				} else {
					p->in_syscall = 0;
					if (p->force_ret) {
						ft_set_ret(&r, p->forced_ret_val);
						ft_setregs(pid, &r);
						p->force_ret = 0;
					} else if (ft_ret(&r) == 0) {
						struct timespec now;
						if (p->scno == __NR_clock_gettime) {
							clockid_t clk = (clockid_t)p->args[0];
							if (clk == CLOCK_REALTIME ||
#ifdef CLOCK_REALTIME_COARSE
								clk == CLOCK_REALTIME_COARSE ||
#endif
								(!spec->exclude_monotonic && clk == CLOCK_MONOTONIC)) {
								if (p->args[1]) {
									ft_compute_now(spec, &now);
									ft_write_mem(pid, p->args[1], &now, sizeof(now));
								}
							}
						} else if (p->scno == __NR_gettimeofday && p->args[0]) {
							struct timeval tv;
							ft_compute_now(spec, &now);
							tv.tv_sec = now.tv_sec;
							tv.tv_usec = now.tv_nsec / 1000;
							ft_write_mem(pid, p->args[0], &tv, sizeof(tv));
						}
#ifdef __NR_time
						else if (p->scno == __NR_time) {
							ft_compute_now(spec, &now);
							if (p->args[0])
								ft_write_mem(pid, p->args[0], &now.tv_sec, sizeof(time_t));
							ft_set_ret(&r, (long)now.tv_sec);
							ft_setregs(pid, &r);
						}
#endif
					}
				}
			}
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		if (sig == SIGTRAP) {
			unsigned int ev = (unsigned int)(status >> 16);
			if (ev == PTRACE_EVENT_EXEC) {
				ft_disable_vdso(pid);
			} else if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
				unsigned long new_pid = 0;
				if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_pid) == 0 && new_pid)
					ft_add_proc((pid_t)new_pid);
			}
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		if (sig == SIGSTOP && !p) {
			ft_add_proc(pid);
			ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)opts);
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		ptrace(PTRACE_SYSCALL, pid, 0, (void *)(long)sig);
	}

	return exit_code;
}

int faketime_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int faketime_main(int argc, char **argv)
{
	struct ft_spec spec;
	int adv_fmt = 0;
	int freeze = 0;
	int exclude_mono = 0;
	long fake_pid = 0;
	const char *lib_path = NULL;
	const char *ts_str;
	int i;

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "--") == 0) {
			i++;
			break;
		}
		if (a[0] != '-')
			break;
		if (strcmp(a, "-f") == 0) {
			adv_fmt = 1;
		} else if (strcmp(a, "-m") == 0) {
			/* Multi-threaded tracking is always enabled */
		} else if (strcmp(a, "--freeze") == 0) {
			freeze = 1;
		} else if (strcmp(a, "--exclude-monotonic") == 0) {
			exclude_mono = 1;
		} else if (strcmp(a, "-p") == 0 && i + 1 < argc) {
			fake_pid = xatol(argv[++i]);
		} else if (strcmp(a, "-l") == 0 && i + 1 < argc) {
			lib_path = argv[++i];
		} else if (strcmp(a, "--date-prog") == 0 && i + 1 < argc) {
			i++;
		} else if (strcmp(a, "--disable-shm") == 0) {
			/* No-op in ptrace mode */
		} else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			bb_show_usage();
		} else {
			bb_show_usage();
		}
	}

	if (i + 1 >= argc)
		bb_show_usage();

	ts_str = argv[i++];

	if (lib_path) {
		const char *old_preload = getenv("LD_PRELOAD");
		char *new_preload = (old_preload && *old_preload)
			? xasprintf("%s:%s", lib_path, old_preload)
			: xstrdup(lib_path);
		setenv("FAKETIME", ts_str, 1);
		setenv("LD_PRELOAD", new_preload, 1);
		execvp(argv[i], &argv[i]);
		bb_perror_msg_and_die("exec %s", argv[i]);
	}

	if (ft_parse_ts(ts_str, &spec, adv_fmt) < 0)
		bb_error_msg_and_die("invalid timestamp specification: %s", ts_str);

	if (freeze)
		spec.frozen = 1;
	spec.exclude_monotonic = exclude_mono;
	spec.fake_pid = fake_pid;

	return run_ptrace_faketime(&spec, &argv[i]);
}
