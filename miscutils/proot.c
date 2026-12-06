/* vi: set sw=4 ts=4: */
/*
 * proot.c - Userspace ptrace chroot, bind-mount, and ID/uname emulator.
 *
 * Emulates chroot (-r), bind mounts (-b), working directory (-w),
 * fake root/IDs (-0, -i uid:gid), kernel release override (-k),
 * and QEMU user-mode binfmt (-q) without root privileges.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config PROOT
//config:	bool "proot (Userspace chroot/bind-mount emulator via ptrace)"
//config:	default y
//config:	help
//config:	  Run a command inside a virtual rootfs (-r) with virtual bind
//config:	  mounts (-b) and optional fake root IDs (-0 / -i) using ptrace,
//config:	  without requiring root privileges or CAP_SYS_CHROOT.

//applet:IF_PROOT(APPLET(proot, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_PROOT) += proot.o

//usage:#define proot_trivial_usage
//usage:       "[-r ROOTFS] [-b SRC[:DST]] [-w PWD] [-0] [-i UID:GID] [-k VER] [-q QEMU] [--] [COMMAND [ARGS...]]"
//usage:#define proot_full_usage "\n\n"
//usage:       "Emulate chroot and bind mounts in userspace via ptrace.\n"
//usage:     "\nOptions:"
//usage:     "\n	-r PATH		Guest rootfs directory (default /)"
//usage:     "\n	-b SPEC		Bind mount SRC or SRC:DST into guest"
//usage:     "\n	-w PATH		Initial working directory inside guest (default /)"
//usage:     "\n	-0		Fake root UID/GID (0:0)"
//usage:     "\n	-i UID:GID	Fake specified UID:GID"
//usage:     "\n	-k VER		Override uname release string"
//usage:     "\n	-q CMD		Run guest binaries with QEMU user emulator"

#include "libbb.h"
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/sysmacros.h>
#include <elf.h>
#include <fcntl.h>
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
#ifndef PTRACE_EVENT_FORK
# define PTRACE_EVENT_FORK     1
#endif
#ifndef PTRACE_EVENT_VFORK
# define PTRACE_EVENT_VFORK    2
#endif
#ifndef PTRACE_EVENT_CLONE
# define PTRACE_EVENT_CLONE    3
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

/* =========================================================================
 * Architecture Register & Syscall Abstraction
 * ========================================================================= */

#if defined(__x86_64__)
struct pr_regs { struct user_regs_struct u; };
static int pr_getregs(pid_t pid, struct pr_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int pr_setregs(pid_t pid, struct pr_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long pr_scno(const struct pr_regs *r) { return (long)r->u.orig_rax; }
static long pr_ret(const struct pr_regs *r)  { return (long)r->u.rax; }
static void pr_set_ret(struct pr_regs *r, long v) { r->u.rax = (unsigned long)v; }
static unsigned long pr_sp(const struct pr_regs *r) { return (unsigned long)r->u.rsp; }
static unsigned long pr_arg(const struct pr_regs *r, int i)
{
	switch (i) {
	case 0: return r->u.rdi;
	case 1: return r->u.rsi;
	case 2: return r->u.rdx;
	case 3: return r->u.r10;
	case 4: return r->u.r8;
	case 5: return r->u.r9;
	default: return 0;
	}
}
static void pr_set_arg(struct pr_regs *r, int i, unsigned long v)
{
	switch (i) {
	case 0: r->u.rdi = v; break;
	case 1: r->u.rsi = v; break;
	case 2: r->u.rdx = v; break;
	case 3: r->u.r10 = v; break;
	case 4: r->u.r8  = v; break;
	case 5: r->u.r9  = v; break;
	}
}
static int pr_set_scno(pid_t pid, struct pr_regs *r, long scno)
{
	r->u.orig_rax = (unsigned long)scno;
	return pr_setregs(pid, r);
}
#elif defined(__aarch64__)
struct pr_regs { struct user_regs_struct u; };
static int pr_getregs(pid_t pid, struct pr_regs *r)
{
	struct iovec iov = { &r->u, sizeof(r->u) };
	return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
}
static int pr_setregs(pid_t pid, struct pr_regs *r)
{
	struct iovec iov = { &r->u, sizeof(r->u) };
	return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
}
static long pr_scno(const struct pr_regs *r) { return (long)r->u.regs[8]; }
static long pr_ret(const struct pr_regs *r)  { return (long)r->u.regs[0]; }
static void pr_set_ret(struct pr_regs *r, long v) { r->u.regs[0] = (unsigned long)v; }
static unsigned long pr_sp(const struct pr_regs *r) { return (unsigned long)r->u.sp; }
static unsigned long pr_arg(const struct pr_regs *r, int i)
{
	return (i >= 0 && i < 6) ? (unsigned long)r->u.regs[i] : 0;
}
static void pr_set_arg(struct pr_regs *r, int i, unsigned long v)
{
	if (i >= 0 && i < 6)
		r->u.regs[i] = v;
}
static int pr_set_scno(pid_t pid, struct pr_regs *r, long scno)
{
	int s = (int)scno;
	struct iovec iov = { &s, sizeof(s) };
	if (pr_setregs(pid, r) < 0)
		return -1;
	return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_SYSTEM_CALL, &iov);
}
#elif defined(__arm__)
struct pr_regs { struct user_regs u; };
static int pr_getregs(pid_t pid, struct pr_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int pr_setregs(pid_t pid, struct pr_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long pr_scno(const struct pr_regs *r) { return (long)r->u.uregs[7]; }
static long pr_ret(const struct pr_regs *r)  { return (long)r->u.uregs[0]; }
static void pr_set_ret(struct pr_regs *r, long v) { r->u.uregs[0] = (unsigned long)v; }
static unsigned long pr_sp(const struct pr_regs *r) { return (unsigned long)r->u.uregs[13]; }
static unsigned long pr_arg(const struct pr_regs *r, int i)
{
	return (i >= 0 && i < 6) ? (unsigned long)r->u.uregs[i] : 0;
}
static void pr_set_arg(struct pr_regs *r, int i, unsigned long v)
{
	if (i >= 0 && i < 6)
		r->u.uregs[i] = v;
}
static int pr_set_scno(pid_t pid, struct pr_regs *r, long scno)
{
	if (pr_setregs(pid, r) < 0)
		return -1;
	return ptrace(PTRACE_SET_SYSCALL, pid, 0, (void *)scno);
}
#elif defined(__i386__)
struct pr_regs { struct user_regs_struct u; };
static int pr_getregs(pid_t pid, struct pr_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int pr_setregs(pid_t pid, struct pr_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long pr_scno(const struct pr_regs *r) { return (long)r->u.orig_eax; }
static long pr_ret(const struct pr_regs *r)  { return (long)r->u.eax; }
static void pr_set_ret(struct pr_regs *r, long v) { r->u.eax = (unsigned long)v; }
static unsigned long pr_sp(const struct pr_regs *r) { return (unsigned long)r->u.esp; }
static unsigned long pr_arg(const struct pr_regs *r, int i)
{
	switch (i) {
	case 0: return r->u.ebx;
	case 1: return r->u.ecx;
	case 2: return r->u.edx;
	case 3: return r->u.esi;
	case 4: return r->u.edi;
	case 5: return r->u.ebp;
	default: return 0;
	}
}
static void pr_set_arg(struct pr_regs *r, int i, unsigned long v)
{
	switch (i) {
	case 0: r->u.ebx = v; break;
	case 1: r->u.ecx = v; break;
	case 2: r->u.edx = v; break;
	case 3: r->u.esi = v; break;
	case 4: r->u.edi = v; break;
	case 5: r->u.ebp = v; break;
	}
}
static int pr_set_scno(pid_t pid, struct pr_regs *r, long scno)
{
	r->u.orig_eax = (unsigned long)scno;
	return pr_setregs(pid, r);
}
#else
# error "Unsupported architecture for proot"
#endif

static int pr_read_mem(pid_t pid, unsigned long addr, void *buf, size_t len)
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

static int pr_write_mem(pid_t pid, unsigned long addr, const void *buf, size_t len)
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

static int pr_read_str(pid_t pid, unsigned long addr, char *buf, size_t max_len)
{
	size_t i = 0;

	if (!addr || max_len == 0)
		return -1;
	while (i + 1 < max_len) {
		unsigned long align = (addr + i) & (sizeof(long) - 1);
		unsigned long word;
		size_t j;
		errno = 0;
		word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + i - align), 0);
		if (errno)
			return -1;
		for (j = align; j < sizeof(long) && i + 1 < max_len; j++) {
			char c = (char)((word >> (j * 8)) & 0xff);
			buf[i++] = c;
			if (c == '\0')
				return 0;
		}
	}
	buf[max_len - 1] = '\0';
	return 0;
}

/* =========================================================================
 * Virtual Rootfs & Bind-Mount Path Translation
 * ========================================================================= */

#define PR_MAX_BINDS 64

struct pr_bind {
	char host[PATH_MAX];
	char guest[PATH_MAX];
	size_t host_len;
	size_t guest_len;
};

struct pr_cfg {
	char rootfs[PATH_MAX];
	size_t rootfs_len;
	char init_cwd[PATH_MAX];
	struct pr_bind binds[PR_MAX_BINDS];
	int n_binds;
	int fake_ids;
	uint32_t uid;
	uint32_t gid;
	const char *kernel_rel;
	const char *qemu_cmd;
};

static void pr_normalize_path(const char *in, char *out, size_t out_sz)
{
	const char *segs[256];
	int lens[256];
	int depth = 0;
	const char *p = in;
	size_t pos = 0;
	int i;

	while (*p) {
		while (*p == '/')
			p++;
		if (!*p)
			break;
		{
			const char *start = p;
			int len;
			while (*p && *p != '/')
				p++;
			len = (int)(p - start);
			if (len == 1 && start[0] == '.') {
				continue;
			} else if (len == 2 && start[0] == '.' && start[1] == '.') {
				if (depth > 0)
					depth--;
			} else if (depth < 256) {
				segs[depth] = start;
				lens[depth] = len;
				depth++;
			}
		}
	}

	if (depth == 0) {
		snprintf(out, out_sz, "/");
		return;
	}
	for (i = 0; i < depth; i++) {
		if (pos + 1 + (size_t)lens[i] + 1 > out_sz)
			break;
		out[pos++] = '/';
		memcpy(out + pos, segs[i], (size_t)lens[i]);
		pos += (size_t)lens[i];
	}
	out[pos] = '\0';
}

static int pr_match_prefix(const char *path, const char *prefix, size_t plen)
{
	if (plen == 1 && prefix[0] == '/')
		return path[0] == '/';
	if (strncmp(path, prefix, plen) != 0)
		return 0;
	return path[plen] == '\0' || path[plen] == '/';
}

static void pr_guest_to_host(const struct pr_cfg *cfg, const char *guest_abs,
							 char *host_out, size_t out_sz)
{
	int best = -1;
	size_t best_len = 0;
	int i;

	for (i = 0; i < cfg->n_binds; i++) {
		if (pr_match_prefix(guest_abs, cfg->binds[i].guest, cfg->binds[i].guest_len)) {
			if (cfg->binds[i].guest_len >= best_len) {
				best = i;
				best_len = cfg->binds[i].guest_len;
			}
		}
	}

	if (best >= 0) {
		const char *rest = guest_abs + cfg->binds[best].guest_len;
		if (cfg->binds[best].host_len == 1 && cfg->binds[best].host[0] == '/')
			snprintf(host_out, out_sz, "%s", *rest ? rest : "/");
		else
			snprintf(host_out, out_sz, "%s%s", cfg->binds[best].host, rest);
		return;
	}

	if (cfg->rootfs_len == 1 && cfg->rootfs[0] == '/') {
		snprintf(host_out, out_sz, "%s", guest_abs);
	} else if (strcmp(guest_abs, "/") == 0) {
		snprintf(host_out, out_sz, "%s", cfg->rootfs);
	} else {
		snprintf(host_out, out_sz, "%s%s", cfg->rootfs, guest_abs);
	}
}

static void pr_host_to_guest(const struct pr_cfg *cfg, const char *host_path,
							 char *guest_out, size_t out_sz)
{
	int best = -1;
	size_t best_len = 0;
	int i;

	for (i = 0; i < cfg->n_binds; i++) {
		if (pr_match_prefix(host_path, cfg->binds[i].host, cfg->binds[i].host_len)) {
			if (cfg->binds[i].host_len >= best_len) {
				best = i;
				best_len = cfg->binds[i].host_len;
			}
		}
	}

	if (best >= 0) {
		const char *rest = host_path + cfg->binds[best].host_len;
		if (cfg->binds[best].guest_len == 1 && cfg->binds[best].guest[0] == '/')
			snprintf(guest_out, out_sz, "%s", *rest ? rest : "/");
		else
			snprintf(guest_out, out_sz, "%s%s", cfg->binds[best].guest, rest);
		return;
	}

	if (!(cfg->rootfs_len == 1 && cfg->rootfs[0] == '/') &&
		pr_match_prefix(host_path, cfg->rootfs, cfg->rootfs_len)) {
		const char *rest = host_path + cfg->rootfs_len;
		snprintf(guest_out, out_sz, "%s", *rest ? rest : "/");
		return;
	}

	snprintf(guest_out, out_sz, "%s", host_path);
}

/* Resolve symlinks within guest rootfs/bind mounts so absolute symlinks don't escape to host */
static void pr_resolve_guest_symlinks(const struct pr_cfg *cfg, const char *guest_abs_in,
									  char *guest_abs_out, char *host_out, size_t out_sz)
{
	char cur_guest[PATH_MAX];
	char cur_host[PATH_MAX];
	int hops = 0;

	snprintf(cur_guest, sizeof(cur_guest), "%s", guest_abs_in);
	pr_guest_to_host(cfg, cur_guest, cur_host, sizeof(cur_host));

	while (hops++ < 16) {
		struct stat st;
		char link_buf[PATH_MAX];
		char next_guest[PATH_MAX * 2];
		ssize_t n;

		if (lstat(cur_host, &st) < 0 || !S_ISLNK(st.st_mode))
			break;
		n = readlink(cur_host, link_buf, sizeof(link_buf) - 1);
		if (n <= 0)
			break;
		link_buf[n] = '\0';
		if (link_buf[0] == '/') {
			pr_normalize_path(link_buf, cur_guest, sizeof(cur_guest));
		} else {
			char *slash = strrchr(cur_guest, '/');
			if (slash && slash != cur_guest) {
				size_t dlen = (size_t)(slash - cur_guest);
				snprintf(next_guest, sizeof(next_guest), "%.*s/%s", (int)dlen, cur_guest, link_buf);
			} else {
				snprintf(next_guest, sizeof(next_guest), "/%s", link_buf);
			}
			pr_normalize_path(next_guest, cur_guest, sizeof(cur_guest));
		}
		pr_guest_to_host(cfg, cur_guest, cur_host, sizeof(cur_host));
	}

	snprintf(guest_abs_out, out_sz, "%s", cur_guest);
	snprintf(host_out, out_sz, "%s", cur_host);
}

static int pr_read_elf_interp(const char *host_path, char *interp_out, size_t out_sz)
{
	int fd = open(host_path, O_RDONLY);
	unsigned char e_ident[EI_NIDENT];
	int i;

	if (fd < 0)
		return 0;
	if (read(fd, e_ident, sizeof(e_ident)) != sizeof(e_ident) ||
		memcmp(e_ident, ELFMAG, SELFMAG) != 0) {
		close(fd);
		return 0;
	}

	if (e_ident[EI_CLASS] == ELFCLASS64) {
		Elf64_Ehdr eh;
		if (pread(fd, &eh, sizeof(eh), 0) != sizeof(eh)) {
			close(fd);
			return 0;
		}
		for (i = 0; i < eh.e_phnum && i < 64; i++) {
			Elf64_Phdr ph;
			off_t off = (off_t)eh.e_phoff + (off_t)i * eh.e_phentsize;
			if (pread(fd, &ph, sizeof(ph), off) != sizeof(ph))
				break;
			if (ph.p_type == PT_INTERP && ph.p_filesz > 1 && ph.p_filesz < out_sz) {
				ssize_t r = pread(fd, interp_out, ph.p_filesz, (off_t)ph.p_offset);
				close(fd);
				if (r > 0) {
					interp_out[r < (ssize_t)out_sz ? r : (ssize_t)out_sz - 1] = '\0';
					return 1;
				}
				return 0;
			}
		}
	} else if (e_ident[EI_CLASS] == ELFCLASS32) {
		Elf32_Ehdr eh;
		if (pread(fd, &eh, sizeof(eh), 0) != sizeof(eh)) {
			close(fd);
			return 0;
		}
		for (i = 0; i < eh.e_phnum && i < 64; i++) {
			Elf32_Phdr ph;
			off_t off = (off_t)eh.e_phoff + (off_t)i * eh.e_phentsize;
			if (pread(fd, &ph, sizeof(ph), off) != sizeof(ph))
				break;
			if (ph.p_type == PT_INTERP && ph.p_filesz > 1 && ph.p_filesz < out_sz) {
				ssize_t r = pread(fd, interp_out, ph.p_filesz, (off_t)ph.p_offset);
				close(fd);
				if (r > 0) {
					interp_out[r < (ssize_t)out_sz ? r : (ssize_t)out_sz - 1] = '\0';
					return 1;
				}
				return 0;
			}
		}
	}
	close(fd);
	return 0;
}

static int pr_read_shebang(const char *host_path, char *interp_out, size_t out_sz,
						   char *opt_out, size_t opt_sz)
{
	int fd = open(host_path, O_RDONLY);
	char buf[256];
	ssize_t n;
	char *p, *end;

	opt_out[0] = '\0';
	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n < 3 || buf[0] != '#' || buf[1] != '!')
		return 0;
	buf[n] = '\0';
	end = strpbrk(buf, "\r\n");
	if (end)
		*end = '\0';
	p = buf + 2;
	while (*p == ' ' || *p == '\t')
		p++;
	if (!*p)
		return 0;
	{
		char *sp = strpbrk(p, " \t");
		if (sp) {
			*sp++ = '\0';
			while (*sp == ' ' || *sp == '\t')
				sp++;
			if (*sp)
				snprintf(opt_out, opt_sz, "%s", sp);
		}
	}
	snprintf(interp_out, out_sz, "%s", p);
	return 1;
}

/* =========================================================================
 * Per-Tracee State & Syscall Translation
 * ========================================================================= */

#define PR_MAX_PROCS 256

struct pr_proc {
	pid_t pid;
	int in_syscall;
	long scno;
	unsigned long orig_args[6];
	int restore_arg_idx;
	int restore_arg2_idx;
	int force_ret;
	long forced_ret_val;
	char guest_cwd[PATH_MAX];
};

static struct pr_proc pr_procs[PR_MAX_PROCS];

static struct pr_proc *pr_find_proc(pid_t pid)
{
	int i;
	for (i = 0; i < PR_MAX_PROCS; i++)
		if (pr_procs[i].pid == pid)
			return &pr_procs[i];
	return NULL;
}

static struct pr_proc *pr_add_proc(pid_t pid, const struct pr_proc *parent, const char *init_cwd)
{
	int i;
	struct pr_proc *p = pr_find_proc(pid);
	if (p)
		return p;
	for (i = 0; i < PR_MAX_PROCS; i++) {
		if (pr_procs[i].pid == 0) {
			memset(&pr_procs[i], 0, sizeof(pr_procs[i]));
			pr_procs[i].pid = pid;
			pr_procs[i].restore_arg_idx = -1;
			pr_procs[i].restore_arg2_idx = -1;
			snprintf(pr_procs[i].guest_cwd, sizeof(pr_procs[i].guest_cwd), "%s",
					 parent ? parent->guest_cwd : init_cwd);
			return &pr_procs[i];
		}
	}
	return NULL;
}

static void pr_del_proc(pid_t pid)
{
	struct pr_proc *p = pr_find_proc(pid);
	if (p)
		p->pid = 0;
}

static int pr_translate_arg(const struct pr_cfg *cfg, struct pr_proc *p,
							struct pr_regs *r, int dirfd_idx, int path_idx,
							int slot, int *restore_slot, int follow_links)
{
	char raw[PATH_MAX];
	char combined[PATH_MAX * 2];
	char guest_abs[PATH_MAX];
	char host_path[PATH_MAX];
	unsigned long path_ptr = p->orig_args[path_idx];
	unsigned long scratch;

	if (!path_ptr)
		return 0;
	if (pr_read_str(p->pid, path_ptr, raw, sizeof(raw)) < 0)
		return 0;
	if (raw[0] == '\0')
		return 0;

	if (raw[0] == '/') {
		pr_normalize_path(raw, guest_abs, sizeof(guest_abs));
	} else {
		char base_guest[PATH_MAX];
		int dirfd = (dirfd_idx >= 0) ? (int)p->orig_args[dirfd_idx] : AT_FDCWD;

		if (dirfd == AT_FDCWD) {
			snprintf(base_guest, sizeof(base_guest), "%s", p->guest_cwd);
		} else {
			char fdlink[64];
			char host_dir[PATH_MAX];
			ssize_t n;
			snprintf(fdlink, sizeof(fdlink), "/proc/%d/fd/%d", (int)p->pid, dirfd);
			n = readlink(fdlink, host_dir, sizeof(host_dir) - 1);
			if (n < 0)
				return 0;
			host_dir[n] = '\0';
			pr_host_to_guest(cfg, host_dir, base_guest, sizeof(base_guest));
		}
		snprintf(combined, sizeof(combined), "%s/%s", base_guest, raw);
		pr_normalize_path(combined, guest_abs, sizeof(guest_abs));
	}

	if (follow_links)
		pr_resolve_guest_symlinks(cfg, guest_abs, guest_abs, host_path, sizeof(host_path));
	else
		pr_guest_to_host(cfg, guest_abs, host_path, sizeof(host_path));
	if (strcmp(host_path, raw) == 0)
		return 0;

	/* Write translated host path below stack redzone (sp - 4352 / sp - 8448) */
	scratch = (pr_sp(r) - (unsigned long)(4352 * (slot + 1))) & ~15UL;
	if (pr_write_mem(p->pid, scratch, host_path, strlen(host_path) + 1) < 0)
		return 0;

	pr_set_arg(r, path_idx, scratch);
	*restore_slot = path_idx;
	return 1;
}

static int pr_handle_execve(const struct pr_cfg *cfg, struct pr_proc *p,
							struct pr_regs *r, int dirfd_idx, int path_idx, int argv_idx)
{
	char raw[PATH_MAX];
	char combined[PATH_MAX * 2];
	char guest_abs[PATH_MAX];
	char host_path[PATH_MAX];
	char interp_guest[PATH_MAX];
	char interp_opt[256];
	char ld_guest[PATH_MAX];
	char ld_host[PATH_MAX];
	char final_exec[PATH_MAX];
	unsigned long path_ptr = p->orig_args[path_idx];
	unsigned long argv_ptr = p->orig_args[argv_idx];
	unsigned long orig_ptrs[128];
	unsigned long new_ptrs[134];
	unsigned long scratch;
	unsigned long str_cur;
	int orig_cnt = 0;
	int new_cnt = 0;
	int has_shebang = 0;
	int has_elf_interp = 0;
	int i;

	if (!path_ptr || pr_read_str(p->pid, path_ptr, raw, sizeof(raw)) < 0 || !raw[0])
		return 0;

	if (raw[0] == '/') {
		pr_normalize_path(raw, guest_abs, sizeof(guest_abs));
	} else {
		char base_guest[PATH_MAX];
		int dirfd = (dirfd_idx >= 0) ? (int)p->orig_args[dirfd_idx] : AT_FDCWD;
		if (dirfd == AT_FDCWD) {
			snprintf(base_guest, sizeof(base_guest), "%s", p->guest_cwd);
		} else {
			char fdlink[64], host_dir[PATH_MAX];
			ssize_t n;
			snprintf(fdlink, sizeof(fdlink), "/proc/%d/fd/%d", (int)p->pid, dirfd);
			n = readlink(fdlink, host_dir, sizeof(host_dir) - 1);
			if (n < 0)
				return 0;
			host_dir[n] = '\0';
			pr_host_to_guest(cfg, host_dir, base_guest, sizeof(base_guest));
		}
		snprintf(combined, sizeof(combined), "%s/%s", base_guest, raw);
		pr_normalize_path(combined, guest_abs, sizeof(guest_abs));
	}

	pr_resolve_guest_symlinks(cfg, guest_abs, guest_abs, host_path, sizeof(host_path));

	has_shebang = pr_read_shebang(host_path, interp_guest, sizeof(interp_guest),
								  interp_opt, sizeof(interp_opt));
	if (has_shebang) {
		char norm_interp[PATH_MAX];
		char host_interp[PATH_MAX];
		pr_normalize_path(interp_guest, norm_interp, sizeof(norm_interp));
		pr_resolve_guest_symlinks(cfg, norm_interp, norm_interp, host_interp, sizeof(host_interp));
		has_elf_interp = pr_read_elf_interp(host_interp, ld_guest, sizeof(ld_guest));
		if (has_elf_interp) {
			char norm_ld[PATH_MAX];
			pr_normalize_path(ld_guest, norm_ld, sizeof(norm_ld));
			pr_resolve_guest_symlinks(cfg, norm_ld, norm_ld, ld_host, sizeof(ld_host));
			snprintf(final_exec, sizeof(final_exec), "%s", ld_host);
		} else {
			snprintf(final_exec, sizeof(final_exec), "%s", host_interp);
		}
	} else {
		has_elf_interp = pr_read_elf_interp(host_path, ld_guest, sizeof(ld_guest));
		if (has_elf_interp) {
			char norm_ld[PATH_MAX];
			pr_normalize_path(ld_guest, norm_ld, sizeof(norm_ld));
			pr_resolve_guest_symlinks(cfg, norm_ld, norm_ld, ld_host, sizeof(ld_host));
			snprintf(final_exec, sizeof(final_exec), "%s", ld_host);
		} else {
			snprintf(final_exec, sizeof(final_exec), "%s", host_path);
		}
	}

	/* If neither shebang nor PT_INTERP needs argv rewriting, only translate path if changed */
	if (!has_shebang && (!has_elf_interp || strcmp(ld_host, ld_guest) == 0)) {
		if (strcmp(host_path, raw) == 0)
			return 0;
		scratch = (pr_sp(r) - 4352UL) & ~15UL;
		if (pr_write_mem(p->pid, scratch, host_path, strlen(host_path) + 1) < 0)
			return 0;
		pr_set_arg(r, path_idx, scratch);
		p->restore_arg_idx = path_idx;
		return 1;
	}

	/* Read original argv pointers */
	if (argv_ptr) {
		while (orig_cnt < 127) {
			unsigned long ptr = 0;
			if (pr_read_mem(p->pid, argv_ptr + (unsigned long)orig_cnt * sizeof(unsigned long),
							&ptr, sizeof(ptr)) < 0)
				break;
			if (!ptr)
				break;
			orig_ptrs[orig_cnt++] = ptr;
		}
	}

	/* Allocate scratch space below stack redzone (sp - 24576) */
	scratch = (pr_sp(r) - 24576UL) & ~15UL;
	str_cur = scratch + 136UL * sizeof(unsigned long);

	/* Write final_exec string */
	if (pr_write_mem(p->pid, str_cur, final_exec, strlen(final_exec) + 1) < 0)
		return 0;
	{
		unsigned long exec_str_addr = str_cur;
		str_cur += strlen(final_exec) + 1;

		new_ptrs[new_cnt++] = exec_str_addr;

		if (has_elf_interp) {
			static const char argv0_flag[] = "--argv0";
			unsigned long flag_addr = str_cur;
			if (pr_write_mem(p->pid, flag_addr, argv0_flag, sizeof(argv0_flag)) < 0)
				return 0;
			str_cur += sizeof(argv0_flag);
			new_ptrs[new_cnt++] = flag_addr;
			if (has_shebang) {
				char norm_interp[PATH_MAX];
				unsigned long interp_addr = str_cur;
				pr_normalize_path(interp_guest, norm_interp, sizeof(norm_interp));
				if (pr_write_mem(p->pid, interp_addr, norm_interp, strlen(norm_interp) + 1) < 0)
					return 0;
				str_cur += strlen(norm_interp) + 1;
				new_ptrs[new_cnt++] = interp_addr;
				new_ptrs[new_cnt++] = interp_addr;
			} else {
				new_ptrs[new_cnt++] = (orig_cnt > 0) ? orig_ptrs[0] : exec_str_addr;
			}
		}

		if (has_shebang) {
			if (interp_opt[0]) {
				if (pr_write_mem(p->pid, str_cur, interp_opt, strlen(interp_opt) + 1) < 0)
					return 0;
				new_ptrs[new_cnt++] = str_cur;
				str_cur += strlen(interp_opt) + 1;
			}
			if (pr_write_mem(p->pid, str_cur, guest_abs, strlen(guest_abs) + 1) < 0)
				return 0;
			new_ptrs[new_cnt++] = str_cur;
			str_cur += strlen(guest_abs) + 1;
			for (i = 1; i < orig_cnt && new_cnt < 133; i++)
				new_ptrs[new_cnt++] = orig_ptrs[i];
		} else {
			/* Dynamic ELF: ld.so --argv0 <orig0> <guest_abs> [orig1..] */
			if (pr_write_mem(p->pid, str_cur, guest_abs, strlen(guest_abs) + 1) < 0)
				return 0;
			new_ptrs[new_cnt++] = str_cur;
			str_cur += strlen(guest_abs) + 1;
			for (i = 1; i < orig_cnt && new_cnt < 133; i++)
				new_ptrs[new_cnt++] = orig_ptrs[i];
		}
		new_ptrs[new_cnt] = 0;

		if (pr_write_mem(p->pid, scratch, new_ptrs,
						 (size_t)(new_cnt + 1) * sizeof(unsigned long)) < 0)
			return 0;

		pr_set_arg(r, path_idx, exec_str_addr);
		pr_set_arg(r, argv_idx, scratch);
		p->restore_arg_idx = path_idx;
		p->restore_arg2_idx = argv_idx;
		return 1;
	}
}

static void pr_handle_enter(const struct pr_cfg *cfg, struct pr_proc *p, struct pr_regs *r)
{
	long sc = pr_scno(r);
	int i;
	int dirty = 0;

	p->scno = sc;
	p->restore_arg_idx = -1;
	p->restore_arg2_idx = -1;
	p->force_ret = 0;
	for (i = 0; i < 6; i++)
		p->orig_args[i] = pr_arg(r, i);

	if (cfg->fake_ids) {
		if (sc == __NR_getuid
#ifdef __NR_getuid32
		 || sc == __NR_getuid32
#endif
		 || sc == __NR_geteuid
#ifdef __NR_geteuid32
		 || sc == __NR_geteuid32
#endif
		) {
			p->force_ret = 1;
			p->forced_ret_val = (long)cfg->uid;
			pr_set_scno(p->pid, r, __NR_getpid);
			return;
		}
		if (sc == __NR_getgid
#ifdef __NR_getgid32
		 || sc == __NR_getgid32
#endif
		 || sc == __NR_getegid
#ifdef __NR_getegid32
		 || sc == __NR_getegid32
#endif
		) {
			p->force_ret = 1;
			p->forced_ret_val = (long)cfg->gid;
			pr_set_scno(p->pid, r, __NR_getpid);
			return;
		}
	}

	/* execve / execveat (PT_INTERP + shebang + guest symlink resolution) */
	if (sc == __NR_execve) {
		dirty |= pr_handle_execve(cfg, p, r, -1, 0, 1);
	} else if (sc == __NR_execveat) {
		dirty |= pr_handle_execve(cfg, p, r, 0, 1, 2);
	}
	/* Single-path *at(dirfd, path, ...) syscalls */
	else if (sc == __NR_openat) {
		int nofollow = ((int)p->orig_args[2] & O_NOFOLLOW) != 0;
		dirty |= pr_translate_arg(cfg, p, r, 0, 1, 0, &p->restore_arg_idx, !nofollow);
	} else if (sc == __NR_newfstatat || sc == __NR_faccessat ||
#ifdef __NR_faccessat2
		sc == __NR_faccessat2 ||
#endif
		sc == __NR_fchownat || sc == __NR_utimensat || sc == __NR_statx) {
		int flags_idx = (sc == __NR_fchownat || sc == __NR_utimensat) ? 4 :
						(sc == __NR_newfstatat) ? 3 : 2;
		int nofollow = (sc == __NR_newfstatat || sc == __NR_fchownat || sc == __NR_utimensat ||
						sc == __NR_statx) && ((int)p->orig_args[flags_idx] & AT_SYMLINK_NOFOLLOW);
		dirty |= pr_translate_arg(cfg, p, r, 0, 1, 0, &p->restore_arg_idx, !nofollow);
	} else if (sc == __NR_mkdirat || sc == __NR_mknodat ||
		sc == __NR_fchmodat || sc == __NR_unlinkat || sc == __NR_readlinkat) {
		dirty |= pr_translate_arg(cfg, p, r, 0, 1, 0, &p->restore_arg_idx, 0);
	}
	/* Single-path legacy syscalls (arg0 = path) */
	else if (
#ifdef __NR_open
		sc == __NR_open || sc == __NR_stat || sc == __NR_access ||
		sc == __NR_chmod || sc == __NR_chown || sc == __NR_mknod ||
#endif
		sc == __NR_chdir || sc == __NR_truncate || sc == __NR_statfs) {
		dirty |= pr_translate_arg(cfg, p, r, -1, 0, 0, &p->restore_arg_idx, 1);
	}
	else if (
#ifdef __NR_lstat
		sc == __NR_lstat || sc == __NR_mkdir || sc == __NR_rmdir ||
		sc == __NR_unlink || sc == __NR_lchown || sc == __NR_readlink ||
#endif
		0) {
		dirty |= pr_translate_arg(cfg, p, r, -1, 0, 0, &p->restore_arg_idx, 0);
	}
	/* Two-path *at syscalls */
	else if (sc == __NR_renameat || sc == __NR_renameat2 || sc == __NR_linkat) {
		dirty |= pr_translate_arg(cfg, p, r, 0, 1, 0, &p->restore_arg_idx, 0);
		dirty |= pr_translate_arg(cfg, p, r, 2, 3, 1, &p->restore_arg2_idx, 0);
	} else if (sc == __NR_symlinkat) {
		dirty |= pr_translate_arg(cfg, p, r, 1, 2, 0, &p->restore_arg_idx, 0);
	} else if (sc == __NR_chroot) {
		/* Emulate nested chroot virtually */
		char raw[PATH_MAX];
		if (pr_read_str(p->pid, p->orig_args[0], raw, sizeof(raw)) == 0) {
			p->force_ret = 1;
			p->forced_ret_val = 0;
			pr_set_scno(p->pid, r, __NR_getpid);
			return;
		}
	}

	if (dirty)
		pr_setregs(p->pid, r);
}

static void pr_handle_exit(const struct pr_cfg *cfg, struct pr_proc *p, struct pr_regs *r)
{
	long sc = p->scno;
	long ret = pr_ret(r);
	int dirty = 0;

	if (p->restore_arg_idx >= 0) {
		pr_set_arg(r, p->restore_arg_idx, p->orig_args[p->restore_arg_idx]);
		p->restore_arg_idx = -1;
		dirty = 1;
	}
	if (p->restore_arg2_idx >= 0) {
		pr_set_arg(r, p->restore_arg2_idx, p->orig_args[p->restore_arg2_idx]);
		p->restore_arg2_idx = -1;
		dirty = 1;
	}

	if (p->force_ret) {
		pr_set_ret(r, p->forced_ret_val);
		pr_setregs(p->pid, r);
		p->force_ret = 0;
		return;
	}

	if (dirty)
		pr_setregs(p->pid, r);

	if (ret >= 0 && (sc == __NR_chdir || sc == __NR_fchdir)) {
		char proc_cwd[64];
		char host_cwd[PATH_MAX];
		ssize_t n;
		snprintf(proc_cwd, sizeof(proc_cwd), "/proc/%d/cwd", (int)p->pid);
		n = readlink(proc_cwd, host_cwd, sizeof(host_cwd) - 1);
		if (n >= 0) {
			host_cwd[n] = '\0';
			pr_host_to_guest(cfg, host_cwd, p->guest_cwd, sizeof(p->guest_cwd));
		}
	} else if (ret > 0 && sc == __NR_getcwd && p->orig_args[0]) {
		size_t sz = (size_t)p->orig_args[1];
		size_t glen = strlen(p->guest_cwd) + 1;
		if (glen <= sz) {
			pr_write_mem(p->pid, p->orig_args[0], p->guest_cwd, glen);
			pr_set_ret(r, (long)glen);
			pr_setregs(p->pid, r);
		}
	} else if (ret == 0 && sc == __NR_uname && cfg->kernel_rel && p->orig_args[0]) {
		struct utsname uts;
		if (pr_read_mem(p->pid, p->orig_args[0], &uts, sizeof(uts)) == 0) {
			snprintf(uts.release, sizeof(uts.release), "%s", cfg->kernel_rel);
			pr_write_mem(p->pid, p->orig_args[0], &uts, sizeof(uts));
		}
	}
}

static int run_proot(const struct pr_cfg *cfg, char **cmd_argv)
{
	pid_t child;
	int status;
	int exit_code = 0;
	unsigned long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
						 PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;

	child = fork();
	if (child < 0)
		bb_simple_perror_msg_and_die("fork");
	if (child == 0) {
		char host_cwd[PATH_MAX];
		pr_guest_to_host(cfg, cfg->init_cwd, host_cwd, sizeof(host_cwd));
		if (chdir(host_cwd) < 0)
			chdir(cfg->rootfs);
		if (strcmp(cfg->rootfs, "/") != 0) {
			const char *cur_path = getenv("PATH");
			if (!cur_path || !strstr(cur_path, "/usr/bin"))
				setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
		}
		if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0)
			bb_simple_perror_msg_and_die("PTRACE_TRACEME");
		raise(SIGSTOP);

		if (cfg->qemu_cmd) {
			int ac = 0, i = 0;
			char **qargv;
			while (cmd_argv[ac]) ac++;
			qargv = xmalloc((size_t)(ac + 2) * sizeof(char *));
			qargv[0] = (char *)cfg->qemu_cmd;
			for (i = 0; i <= ac; i++)
				qargv[i + 1] = cmd_argv[i];
			execvp(qargv[0], qargv);
			bb_perror_msg_and_die("exec %s", qargv[0]);
		} else {
			execvp(cmd_argv[0], cmd_argv);
			bb_perror_msg_and_die("exec %s", cmd_argv[0]);
		}
	}

	if (waitpid(child, &status, 0) < 0)
		bb_simple_perror_msg_and_die("waitpid");
	if (ptrace(PTRACE_SETOPTIONS, child, 0, (void *)opts) < 0)
		bb_simple_perror_msg_and_die("PTRACE_SETOPTIONS");
	pr_add_proc(child, NULL, cfg->init_cwd);
	ptrace(PTRACE_SYSCALL, child, 0, 0);

	for (;;) {
		pid_t pid = waitpid(-1, &status, __WALL);
		struct pr_proc *p;
		int sig;

		if (pid < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (WIFEXITED(status)) {
			if (pid == child)
				exit_code = WEXITSTATUS(status);
			pr_del_proc(pid);
			continue;
		}
		if (WIFSIGNALED(status)) {
			if (pid == child)
				exit_code = 128 + WTERMSIG(status);
			pr_del_proc(pid);
			continue;
		}
		if (!WIFSTOPPED(status))
			continue;

		sig = WSTOPSIG(status);
		p = pr_find_proc(pid);

		if (sig == (SIGTRAP | 0x80)) {
			struct pr_regs r;
			if (p && pr_getregs(pid, &r) == 0) {
				if (!p->in_syscall) {
					p->in_syscall = 1;
					pr_handle_enter(cfg, p, &r);
				} else {
					p->in_syscall = 0;
					pr_handle_exit(cfg, p, &r);
				}
			}
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		if (sig == SIGTRAP) {
			unsigned int ev = (unsigned int)(status >> 16);
			if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
				unsigned long new_pid = 0;
				if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_pid) == 0 && new_pid)
					pr_add_proc((pid_t)new_pid, p, cfg->init_cwd);
			}
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		if (sig == SIGSTOP && !p) {
			pr_add_proc(pid, NULL, cfg->init_cwd);
			ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)opts);
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		ptrace(PTRACE_SYSCALL, pid, 0, (void *)(long)sig);
	}

	return exit_code;
}

static void pr_add_bind(struct pr_cfg *cfg, const char *spec)
{
	struct pr_bind *b;
	const char *colon;
	char raw_host[PATH_MAX];
	char raw_guest[PATH_MAX];
	char *resolved;

	if (cfg->n_binds >= PR_MAX_BINDS)
		bb_simple_error_msg_and_die("too many -b bind mounts");
	b = &cfg->binds[cfg->n_binds];

	colon = strchr(spec, ':');
	if (colon) {
		size_t hlen = (size_t)(colon - spec);
		if (hlen >= sizeof(raw_host))
			hlen = sizeof(raw_host) - 1;
		memcpy(raw_host, spec, hlen);
		raw_host[hlen] = '\0';
		snprintf(raw_guest, sizeof(raw_guest), "%s", colon + 1);
	} else {
		snprintf(raw_host, sizeof(raw_host), "%s", spec);
		snprintf(raw_guest, sizeof(raw_guest), "%s", spec);
	}

	resolved = realpath(raw_host, NULL);
	if (resolved) {
		snprintf(b->host, sizeof(b->host), "%s", resolved);
		free(resolved);
	} else {
		pr_normalize_path(raw_host, b->host, sizeof(b->host));
	}
	pr_normalize_path(raw_guest, b->guest, sizeof(b->guest));
	b->host_len = strlen(b->host);
	b->guest_len = strlen(b->guest);
	cfg->n_binds++;
}

int proot_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int proot_main(int argc, char **argv)
{
	struct pr_cfg cfg;
	char *default_cmd[2];
	char **cmd_argv;
	char *resolved_root;
	int i;

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.rootfs, sizeof(cfg.rootfs), "/");
	cfg.rootfs_len = 1;
	snprintf(cfg.init_cwd, sizeof(cfg.init_cwd), "/");

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "--") == 0) {
			i++;
			break;
		}
		if (a[0] != '-')
			break;
		if ((strcmp(a, "-r") == 0 || strcmp(a, "--rootfs") == 0) && i + 1 < argc) {
			snprintf(cfg.rootfs, sizeof(cfg.rootfs), "%s", argv[++i]);
		} else if ((strcmp(a, "-b") == 0 || strcmp(a, "--bind") == 0) && i + 1 < argc) {
			pr_add_bind(&cfg, argv[++i]);
		} else if ((strcmp(a, "-w") == 0 || strcmp(a, "--pwd") == 0) && i + 1 < argc) {
			pr_normalize_path(argv[++i], cfg.init_cwd, sizeof(cfg.init_cwd));
		} else if (strcmp(a, "-0") == 0 || strcmp(a, "--root-id") == 0) {
			cfg.fake_ids = 1;
			cfg.uid = 0;
			cfg.gid = 0;
		} else if ((strcmp(a, "-i") == 0 || strcmp(a, "--change-id") == 0) && i + 1 < argc) {
			const char *id = argv[++i];
			const char *c = strchr(id, ':');
			cfg.fake_ids = 1;
			cfg.uid = (uint32_t)atoi(id);
			cfg.gid = c ? (uint32_t)atoi(c + 1) : cfg.uid;
		} else if ((strcmp(a, "-k") == 0 || strcmp(a, "--kernel-release") == 0) && i + 1 < argc) {
			cfg.kernel_rel = argv[++i];
		} else if ((strcmp(a, "-q") == 0 || strcmp(a, "--qemu") == 0) && i + 1 < argc) {
			cfg.qemu_cmd = argv[++i];
		} else if (strcmp(a, "-l") == 0 || strcmp(a, "-L") == 0 ||
				   strcmp(a, "--link2symlink") == 0) {
			/* Accepted for Termux proot compatibility */
		} else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			bb_show_usage();
		} else {
			bb_show_usage();
		}
	}

	resolved_root = realpath(cfg.rootfs, NULL);
	if (!resolved_root)
		bb_perror_msg_and_die("rootfs %s", cfg.rootfs);
	snprintf(cfg.rootfs, sizeof(cfg.rootfs), "%s", resolved_root);
	free(resolved_root);
	cfg.rootfs_len = strlen(cfg.rootfs);

	if (i < argc) {
		cmd_argv = &argv[i];
	} else {
		default_cmd[0] = (char *)"/bin/sh";
		default_cmd[1] = NULL;
		cmd_argv = default_cmd;
	}

	return run_proot(&cfg, cmd_argv);
}
