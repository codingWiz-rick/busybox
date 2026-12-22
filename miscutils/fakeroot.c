/* vi: set sw=4 ts=4: */
/*
 * fakeroot.c - Run commands in a fake root environment + faked SysV IPC daemon.
 *
 * Dual-mode architecture:
 *   1. Default ptrace mode (single-binary, zero .so dependencies, works on
 *      100% statically linked binaries such as BusyBox musl-arm64 as well
 *      as dynamic binaries).
 *   2. Classic LD_PRELOAD + faked SysV IPC daemon mode (-l <libfakeroot.so>
 *      or standalone `faked` applet, wire-compatible with GNU fakeroot 1.37.2).
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config FAKEROOT
//config:	bool "fakeroot (Run command in fake root environment)"
//config:	default y
//config:	help
//config:	  Run a command in an environment where it appears to have root
//config:	  privileges for file manipulation. Uses ptrace by default (works on
//config:	  static and dynamic binaries), and supports -l <lib> with faked.
//config:
//config:config FAKED
//config:	bool "faked (Daemon for LD_PRELOAD fakeroot)"
//config:	default y
//config:	help
//config:	  Daemon that remembers fake ownership/permissions of files
//config:	  manipulated by libfakeroot.so over SysV IPC message queues.

//applet:IF_FAKEROOT(APPLET(fakeroot, BB_DIR_USR_BIN, BB_SUID_DROP))
//applet:IF_FAKED(APPLET(faked, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_FAKEROOT) += fakeroot.o
//kbuild:lib-$(CONFIG_FAKED) += fakeroot.o

//usage:#define fakeroot_trivial_usage
//usage:       "[-l LIB] [--faked PATH] [-s SAVE] [-i LOAD] [-u] [--] [COMMAND [ARGS...]]"
//usage:#define fakeroot_full_usage "\n\n"
//usage:       "Run a command in a fake root environment.\n"
//usage:     "\nOptions:"
//usage:     "\n	-l LIB		Use LD_PRELOAD=LIB with faked instead of ptrace"
//usage:     "\n	--faked PATH	Path to faked binary (with -l)"
//usage:     "\n	-s FILE		Save fake ownership database to FILE on exit"
//usage:     "\n	-i FILE		Load fake ownership database from FILE on startup"
//usage:     "\n	-u		Unknown files keep real uid/gid instead of 0:0"
//usage:     "\n	-b FD		FD base (ignored in ptrace mode)"
//usage:
//usage:#define faked_trivial_usage
//usage:       "[--debug] [--foreground] [--cleanup] [--key KEY] [--save-file FILE] [--load] [--unknown-is-real]"
//usage:#define faked_full_usage "\n\n"
//usage:       "Daemon that tracks fake file ownership/modes over SysV IPC.\n"

#include "libbb.h"
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sysmacros.h>
#include <elf.h>
#ifndef STATX_BASIC_STATS
# include <linux/stat.h>
#endif
#include <fcntl.h>
#include <endian.h>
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
 * Shared Virtual Filesystem Metadata Store (dev, ino) -> (uid, gid, mode)
 * ========================================================================= */

struct fake_entry {
	uint64_t dev;
	uint64_t ino;
	uint64_t rdev;
	uint32_t uid;
	uint32_t gid;
	uint32_t mode;
	uint32_t nlink;
	unsigned char mode_valid;
	struct fake_entry *next;
};

#define FAKE_HASH_BUCKETS 1024

struct fake_db {
	struct fake_entry *buckets[FAKE_HASH_BUCKETS];
	int unknown_is_real;
	const char *save_file;
};

static unsigned fake_hash(uint64_t dev, uint64_t ino)
{
	uint64_t h = dev * 11400714819323198485ULL ^ ino * 14029467366897019727ULL;
	return (unsigned)((h ^ (h >> 32)) & (FAKE_HASH_BUCKETS - 1));
}

static struct fake_entry *fake_db_find(struct fake_db *db, uint64_t dev, uint64_t ino)
{
	struct fake_entry *e = db->buckets[fake_hash(dev, ino)];
	while (e) {
		if (e->dev == dev && e->ino == ino)
			return e;
		e = e->next;
	}
	return NULL;
}

static struct fake_entry *fake_db_get_or_create(struct fake_db *db, uint64_t dev, uint64_t ino)
{
	struct fake_entry *e = fake_db_find(db, dev, ino);
	unsigned b;
	if (e)
		return e;
	e = xzalloc(sizeof(*e));
	e->dev = dev;
	e->ino = ino;
	e->uid = 0;
	e->gid = 0;
	e->nlink = 1;
	b = fake_hash(dev, ino);
	e->next = db->buckets[b];
	db->buckets[b] = e;
	return e;
}

static void fake_db_remove(struct fake_db *db, uint64_t dev, uint64_t ino)
{
	unsigned b = fake_hash(dev, ino);
	struct fake_entry **pp = &db->buckets[b];
	while (*pp) {
		struct fake_entry *e = *pp;
		if (e->dev == dev && e->ino == ino) {
			*pp = e->next;
			free(e);
			return;
		}
		pp = &e->next;
	}
}

static void fake_db_free(struct fake_db *db)
{
	int i;
	for (i = 0; i < FAKE_HASH_BUCKETS; i++) {
		struct fake_entry *e = db->buckets[i];
		while (e) {
			struct fake_entry *n = e->next;
			free(e);
			e = n;
		}
		db->buckets[i] = NULL;
	}
}

static void fake_db_load(struct fake_db *db, const char *path)
{
	FILE *fp;
	char line[512];

	if (!path || !*path)
		return;
	fp = fopen(path, "r");
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		unsigned long long dev = 0, ino = 0, rdev = 0;
		unsigned int mode = 0, uid = 0, gid = 0, nlink = 1;
		struct fake_entry *e;

		if (sscanf(line, "dev=%llx,ino=%llx,mode=%o,uid=%u,gid=%u,nlink=%u,rdev=%llx",
				   &dev, &ino, &mode, &uid, &gid, &nlink, &rdev) >= 5) {
			e = fake_db_get_or_create(db, (uint64_t)dev, (uint64_t)ino);
			e->mode = mode;
			e->mode_valid = 1;
			e->uid = uid;
			e->gid = gid;
			e->nlink = nlink;
			e->rdev = (uint64_t)rdev;
		}
	}
	fclose(fp);
}

static void fake_db_save(struct fake_db *db, const char *path)
{
	FILE *fp;
	int i;

	if (!path || !*path)
		return;
	fp = fopen(path, "w");
	if (!fp) {
		bb_perror_msg("cannot save %s", path);
		return;
	}
	for (i = 0; i < FAKE_HASH_BUCKETS; i++) {
		struct fake_entry *e = db->buckets[i];
		while (e) {
			fprintf(fp, "dev=%llx,ino=%llx,mode=%o,uid=%u,gid=%u,nlink=%u,rdev=%llx\n",
					(unsigned long long)e->dev,
					(unsigned long long)e->ino,
					e->mode_valid ? e->mode : 0100644,
					e->uid, e->gid, e->nlink ? e->nlink : 1,
					(unsigned long long)e->rdev);
			e = e->next;
		}
	}
	fclose(fp);
}

/* =========================================================================
 * GNU fakeroot 1.37.2 Wire-Compatible SysV IPC Daemon (`faked`)
 * ========================================================================= */

#define FAKEROOT_MAGIC_LE 0x78787878U
#define FAKEROOT_MAGIC_BE 0x75757575U
#define MAX_IPC_BUFFER_SIZE 1024

enum {
	FR_CHOWN_FUNC = 0,
	FR_CHMOD_FUNC = 1,
	FR_MKNOD_FUNC = 2,
	FR_STAT_FUNC = 3,
	FR_UNLINK_FUNC = 4,
	FR_DEBUGDATA_FUNC = 5,
	FR_REQOPTIONS_FUNC = 6,
	FR_LISTXATTR_FUNC = 7,
	FR_GETXATTR_FUNC = 8,
	FR_SETXATTR_FUNC = 9,
	FR_REMOVEXATTR_FUNC = 10
};

struct fakestat_wire {
	uint32_t uid;
	uint32_t gid;
	uint64_t ino;
	uint64_t dev;
	uint64_t rdev;
	uint32_t mode;
	uint32_t nlink;
} __attribute__((packed));

struct fakexattr_wire {
	uint32_t buffersize;
	char buf[MAX_IPC_BUFFER_SIZE];
	int32_t flags_rc;
} __attribute__((packed));

struct fake_msg_wire {
	uint32_t magic;
	uint32_t id;
	pid_t pid;
	int32_t serial;
	struct fakestat_wire st;
	struct fakexattr_wire xattr;
	uint32_t remote;
} __attribute__((packed));

struct fake_msg_buf_wire {
	long mtype;
	char msg[sizeof(struct fake_msg_wire)];
};

static volatile sig_atomic_t faked_terminate;
static int faked_msg_get = -1;
static int faked_msg_snd = -1;
static struct fake_db *faked_db_ptr;

static void faked_sig_handler(int sig UNUSED_PARAM)
{
	faked_terminate = 1;
}

static void faked_cleanup(void)
{
	if (faked_msg_get >= 0)
		msgctl(faked_msg_get, IPC_RMID, NULL);
	if (faked_msg_snd >= 0 && faked_msg_snd != faked_msg_get)
		msgctl(faked_msg_snd, IPC_RMID, NULL);
}

static void faked_handle_msg(struct fake_db *db, struct fake_msg_buf_wire *mbuf)
{
	struct fake_msg_wire m;
	struct fake_entry *e;
	int send_reply = 0;

	memcpy(&m, mbuf->msg, sizeof(m));

	switch (m.id) {
	case FR_CHOWN_FUNC:
		e = fake_db_get_or_create(db, m.st.dev, m.st.ino);
		if (m.st.uid != (uint32_t)-1)
			e->uid = m.st.uid;
		if (m.st.gid != (uint32_t)-1)
			e->gid = m.st.gid;
		if (!e->mode_valid) {
			e->mode = m.st.mode;
			e->mode_valid = 1;
		}
		break;
	case FR_CHMOD_FUNC:
		e = fake_db_get_or_create(db, m.st.dev, m.st.ino);
		e->mode = m.st.mode;
		e->mode_valid = 1;
		break;
	case FR_MKNOD_FUNC:
		e = fake_db_get_or_create(db, m.st.dev, m.st.ino);
		e->mode = m.st.mode;
		e->mode_valid = 1;
		e->rdev = m.st.rdev;
		break;
	case FR_UNLINK_FUNC:
		fake_db_remove(db, m.st.dev, m.st.ino);
		break;
	case FR_STAT_FUNC:
		e = fake_db_find(db, m.st.dev, m.st.ino);
		if (e) {
			m.st.uid = e->uid;
			m.st.gid = e->gid;
			if (e->mode_valid) {
				/* Preserve file type bits unless mknod overrode them */
				if (S_ISCHR(e->mode) || S_ISBLK(e->mode) || S_ISFIFO(e->mode)) {
					m.st.mode = e->mode;
					m.st.rdev = e->rdev;
				} else {
					m.st.mode = (m.st.mode & S_IFMT) | (e->mode & ~S_IFMT);
				}
			}
		} else if (!db->unknown_is_real) {
			m.st.uid = 0;
			m.st.gid = 0;
		}
		send_reply = 1;
		break;
	case FR_REQOPTIONS_FUNC:
		m.xattr.flags_rc = db->unknown_is_real ? 1 : 0;
		send_reply = 1;
		break;
	case FR_LISTXATTR_FUNC:
	case FR_GETXATTR_FUNC:
	case FR_SETXATTR_FUNC:
	case FR_REMOVEXATTR_FUNC:
		m.xattr.buffersize = 0;
		m.xattr.flags_rc = -ENODATA;
		send_reply = 1;
		break;
	default:
		break;
	}

	if (send_reply) {
		mbuf->mtype = (long)m.pid;
		memcpy(mbuf->msg, &m, sizeof(m));
		msgsnd(faked_msg_snd, mbuf, sizeof(struct fake_msg_wire), 0);
	}
}

int faked_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int faked_main(int argc, char **argv)
{
	struct fake_db db;
	key_t msg_key = 0;
	int foreground = 0;
	int cleanup_only = 0;
	int load_on_start = 0;
	int i;
	struct sigaction sa;

	memset(&db, 0, sizeof(db));
	faked_db_ptr = &db;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--foreground") == 0)
			foreground = 1;
		else if (strcmp(argv[i], "--debug") == 0)
			foreground = 1;
		else if (strcmp(argv[i], "--cleanup") == 0)
			cleanup_only = 1;
		else if (strcmp(argv[i], "--load") == 0)
			load_on_start = 1;
		else if (strcmp(argv[i], "--unknown-is-real") == 0 || strcmp(argv[i], "-u") == 0)
			db.unknown_is_real = 1;
		else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc)
			msg_key = (key_t)xatoi(argv[++i]);
		else if (strncmp(argv[i], "--key=", 6) == 0)
			msg_key = (key_t)xatoi(argv[i] + 6);
		else if (strcmp(argv[i], "--save-file") == 0 && i + 1 < argc)
			db.save_file = argv[++i];
		else if (strncmp(argv[i], "--save-file=", 12) == 0)
			db.save_file = argv[i] + 12;
		else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc)
			i++;
	}

	if (!msg_key)
		msg_key = (key_t)((getpid() & 0xffff) | 0x46520000);

	if (cleanup_only) {
		int q1 = msgget(msg_key, 0);
		int q2 = msgget(msg_key + 1, 0);
		if (q1 >= 0) msgctl(q1, IPC_RMID, NULL);
		if (q2 >= 0) msgctl(q2, IPC_RMID, NULL);
		return 0;
	}

	faked_msg_get = msgget(msg_key, IPC_CREAT | 0600);
	faked_msg_snd = msgget(msg_key + 1, IPC_CREAT | 0600);
	if (faked_msg_get < 0 || faked_msg_snd < 0)
		bb_simple_perror_msg_and_die("msgget");

	if (load_on_start && db.save_file)
		fake_db_load(&db, db.save_file);

	if (!foreground) {
		pid_t pid = fork();
		if (pid < 0)
			bb_simple_perror_msg_and_die("fork");
		if (pid > 0) {
			printf("%lu:%d\n", (unsigned long)msg_key, (int)pid);
			fflush(stdout);
			return 0;
		}
		setsid();
		{
			int devnull = open("/dev/null", O_RDWR);
			if (devnull >= 0) {
				dup2(devnull, STDIN_FILENO);
				dup2(devnull, STDOUT_FILENO);
				dup2(devnull, STDERR_FILENO);
				if (devnull > STDERR_FILENO)
					close(devnull);
			}
		}
	} else {
		printf("%lu:%d\n", (unsigned long)msg_key, (int)getpid());
		fflush(stdout);
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = faked_sig_handler;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGQUIT, &sa, NULL);

	while (!faked_terminate) {
		struct fake_msg_buf_wire mbuf;
		ssize_t r = msgrcv(faked_msg_get, &mbuf, sizeof(struct fake_msg_wire), 0, 0);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		faked_handle_msg(&db, &mbuf);
	}

	if (db.save_file)
		fake_db_save(&db, db.save_file);
	faked_cleanup();
	fake_db_free(&db);
	return 0;
}

/* =========================================================================
 * Architecture Register & Syscall Abstraction for ptrace Mode
 * ========================================================================= */

#if defined(__x86_64__)
struct fr_regs {
	struct user_regs_struct u;
};
static int fr_getregs(pid_t pid, struct fr_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int fr_setregs(pid_t pid, struct fr_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long fr_scno(const struct fr_regs *r) { return (long)r->u.orig_rax; }
static long fr_ret(const struct fr_regs *r)  { return (long)r->u.rax; }
static void fr_set_ret(struct fr_regs *r, long v) { r->u.rax = (unsigned long)v; }
static unsigned long fr_arg(const struct fr_regs *r, int i)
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
static void fr_set_arg(struct fr_regs *r, int i, unsigned long v)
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
static int fr_set_scno(pid_t pid, struct fr_regs *r, long scno)
{
	r->u.orig_rax = (unsigned long)scno;
	return fr_setregs(pid, r);
}
#elif defined(__aarch64__)
struct fr_regs {
	struct user_regs_struct u;
};
static int fr_getregs(pid_t pid, struct fr_regs *r)
{
	struct iovec iov = { &r->u, sizeof(r->u) };
	return ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
}
static int fr_setregs(pid_t pid, struct fr_regs *r)
{
	struct iovec iov = { &r->u, sizeof(r->u) };
	return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
}
static long fr_scno(const struct fr_regs *r) { return (long)r->u.regs[8]; }
static long fr_ret(const struct fr_regs *r)  { return (long)r->u.regs[0]; }
static void fr_set_ret(struct fr_regs *r, long v) { r->u.regs[0] = (unsigned long)v; }
static unsigned long fr_arg(const struct fr_regs *r, int i)
{
	return (i >= 0 && i < 6) ? (unsigned long)r->u.regs[i] : 0;
}
static void fr_set_arg(struct fr_regs *r, int i, unsigned long v)
{
	if (i >= 0 && i < 6)
		r->u.regs[i] = v;
}
static int fr_set_scno(pid_t pid, struct fr_regs *r, long scno)
{
	int s = (int)scno;
	struct iovec iov = { &s, sizeof(s) };
	if (fr_setregs(pid, r) < 0)
		return -1;
	return ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_ARM_SYSTEM_CALL, &iov);
}
#elif defined(__arm__)
struct fr_regs {
	struct user_regs u;
};
static int fr_getregs(pid_t pid, struct fr_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int fr_setregs(pid_t pid, struct fr_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long fr_scno(const struct fr_regs *r) { return (long)r->u.uregs[7]; }
static long fr_ret(const struct fr_regs *r)  { return (long)r->u.uregs[0]; }
static void fr_set_ret(struct fr_regs *r, long v) { r->u.uregs[0] = (unsigned long)v; }
static unsigned long fr_arg(const struct fr_regs *r, int i)
{
	return (i >= 0 && i < 6) ? (unsigned long)r->u.uregs[i] : 0;
}
static void fr_set_arg(struct fr_regs *r, int i, unsigned long v)
{
	if (i >= 0 && i < 6)
		r->u.uregs[i] = v;
}
static int fr_set_scno(pid_t pid, struct fr_regs *r, long scno)
{
	if (fr_setregs(pid, r) < 0)
		return -1;
	return ptrace(PTRACE_SET_SYSCALL, pid, 0, (void *)scno);
}
#elif defined(__i386__)
struct fr_regs {
	struct user_regs_struct u;
};
static int fr_getregs(pid_t pid, struct fr_regs *r)
{
	return ptrace(PTRACE_GETREGS, pid, 0, &r->u);
}
static int fr_setregs(pid_t pid, struct fr_regs *r)
{
	return ptrace(PTRACE_SETREGS, pid, 0, &r->u);
}
static long fr_scno(const struct fr_regs *r) { return (long)r->u.orig_eax; }
static long fr_ret(const struct fr_regs *r)  { return (long)r->u.eax; }
static void fr_set_ret(struct fr_regs *r, long v) { r->u.eax = (unsigned long)v; }
static unsigned long fr_arg(const struct fr_regs *r, int i)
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
static void fr_set_arg(struct fr_regs *r, int i, unsigned long v)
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
static int fr_set_scno(pid_t pid, struct fr_regs *r, long scno)
{
	r->u.orig_eax = (unsigned long)scno;
	return fr_setregs(pid, r);
}
#else
# error "Unsupported architecture for ptrace fakeroot"
#endif

/* =========================================================================
 * Tracee Memory & Path Resolution Helpers
 * ========================================================================= */

static int ptrace_read_mem(pid_t pid, unsigned long addr, void *buf, size_t len)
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

static int ptrace_write_mem(pid_t pid, unsigned long addr, const void *buf, size_t len)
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

static int ptrace_read_str(pid_t pid, unsigned long addr, char *buf, size_t max_len)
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

static int resolve_tracee_path(pid_t pid, int dirfd, unsigned long user_path,
							   char *out, size_t out_sz)
{
	char rel[PATH_MAX];
	char proc_link[64];
	char base[PATH_MAX];
	ssize_t n;

	if (ptrace_read_str(pid, user_path, rel, sizeof(rel)) < 0)
		return -1;
	if (rel[0] == '/') {
		snprintf(out, out_sz, "%s", rel);
		return 0;
	}
	if (dirfd == AT_FDCWD)
		snprintf(proc_link, sizeof(proc_link), "/proc/%d/cwd", (int)pid);
	else
		snprintf(proc_link, sizeof(proc_link), "/proc/%d/fd/%d", (int)pid, dirfd);

	n = readlink(proc_link, base, sizeof(base) - 1);
	if (n < 0)
		return -1;
	base[n] = '\0';
	{
		size_t blen = (size_t)n;
		size_t rlen = strlen(rel);

		if (blen + 1 + rlen >= out_sz)
			return -1;
		memcpy(out, base, blen);
		out[blen] = '/';
		memcpy(out + blen + 1, rel, rlen + 1);
	}
	return 0;
}

/* =========================================================================
 * Per-Tracee State & Syscall Interception Engine
 * ========================================================================= */

#define FR_MAX_PROCS 256

struct fr_proc {
	pid_t pid;
	int in_syscall;
	long orig_scno;
	unsigned long args[6];
	int force_ret;
	long forced_ret_val;
	int pending_unlink;
	uint64_t unlink_dev;
	uint64_t unlink_ino;
	int pending_mknod;
	char mknod_path[PATH_MAX];
	uint32_t mknod_mode;
	uint64_t mknod_rdev;
	uint32_t uid, euid, suid, fsuid;
	uint32_t gid, egid, sgid, fsgid;
};

static struct fr_proc fr_procs[FR_MAX_PROCS];

static struct fr_proc *fr_find_proc(pid_t pid)
{
	int i;
	for (i = 0; i < FR_MAX_PROCS; i++)
		if (fr_procs[i].pid == pid)
			return &fr_procs[i];
	return NULL;
}

static struct fr_proc *fr_add_proc(pid_t pid, const struct fr_proc *parent)
{
	int i;
	struct fr_proc *p = fr_find_proc(pid);
	if (p)
		return p;
	for (i = 0; i < FR_MAX_PROCS; i++) {
		if (fr_procs[i].pid == 0) {
			memset(&fr_procs[i], 0, sizeof(fr_procs[i]));
			fr_procs[i].pid = pid;
			if (parent) {
				fr_procs[i].uid = parent->uid;
				fr_procs[i].euid = parent->euid;
				fr_procs[i].suid = parent->suid;
				fr_procs[i].fsuid = parent->fsuid;
				fr_procs[i].gid = parent->gid;
				fr_procs[i].egid = parent->egid;
				fr_procs[i].sgid = parent->sgid;
				fr_procs[i].fsgid = parent->fsgid;
			}
			return &fr_procs[i];
		}
	}
	return NULL;
}

static void fr_del_proc(pid_t pid)
{
	struct fr_proc *p = fr_find_proc(pid);
	if (p)
		p->pid = 0;
}

static void fr_neutralize_syscall(pid_t pid, struct fr_proc *p, struct fr_regs *r, long ret_val)
{
	p->force_ret = 1;
	p->forced_ret_val = ret_val;
	fr_set_scno(pid, r, __NR_getpid);
}

static void fr_record_chown(struct fake_db *db, const char *path, int follow,
							uint32_t uid, uint32_t gid)
{
	struct stat st;
	struct fake_entry *e;
	if ((follow ? stat(path, &st) : lstat(path, &st)) < 0)
		return;
	e = fake_db_get_or_create(db, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
	if (uid != (uint32_t)-1)
		e->uid = uid;
	if (gid != (uint32_t)-1)
		e->gid = gid;
	if (!e->mode_valid) {
		e->mode = (uint32_t)st.st_mode;
		e->mode_valid = 1;
	}
}

static void fr_patch_stat_buf(struct fake_db *db, struct stat *st)
{
	struct fake_entry *e = fake_db_find(db, (uint64_t)st->st_dev, (uint64_t)st->st_ino);
	if (e) {
		st->st_uid = (uid_t)e->uid;
		st->st_gid = (gid_t)e->gid;
		if (e->mode_valid) {
			if (S_ISCHR(e->mode) || S_ISBLK(e->mode) || S_ISFIFO(e->mode)) {
				st->st_mode = (mode_t)e->mode;
				st->st_rdev = (dev_t)e->rdev;
			} else {
				st->st_mode = (st->st_mode & S_IFMT) | (e->mode & ~S_IFMT);
			}
		}
	} else if (!db->unknown_is_real) {
		st->st_uid = 0;
		st->st_gid = 0;
	}
}

static void fr_patch_statx_buf(struct fake_db *db, struct statx *sx)
{
	uint64_t dev = (uint64_t)makedev(sx->stx_dev_major, sx->stx_dev_minor);
	struct fake_entry *e = fake_db_find(db, dev, (uint64_t)sx->stx_ino);
	if (e) {
		sx->stx_uid = e->uid;
		sx->stx_gid = e->gid;
		if (e->mode_valid) {
			if (S_ISCHR(e->mode) || S_ISBLK(e->mode) || S_ISFIFO(e->mode)) {
				sx->stx_mode = (uint16_t)e->mode;
				sx->stx_rdev_major = major((dev_t)e->rdev);
				sx->stx_rdev_minor = minor((dev_t)e->rdev);
			} else {
				sx->stx_mode = (uint16_t)((sx->stx_mode & S_IFMT) | (e->mode & ~S_IFMT));
			}
		}
	} else if (!db->unknown_is_real) {
		sx->stx_uid = 0;
		sx->stx_gid = 0;
	}
}

static void fr_handle_syscall_enter(struct fake_db *db, struct fr_proc *p, struct fr_regs *r)
{
	long sc = fr_scno(r);
	int i;
	char path[PATH_MAX];

	p->orig_scno = sc;
	p->force_ret = 0;
	p->pending_unlink = 0;
	p->pending_mknod = 0;
	for (i = 0; i < 6; i++)
		p->args[i] = fr_arg(r, i);

	/* UID/GID getters */
	if (sc == __NR_getuid
#ifdef __NR_getuid32
	 || sc == __NR_getuid32
#endif
	) {
		fr_neutralize_syscall(p->pid, p, r, (long)p->uid);
		return;
	}
	if (sc == __NR_geteuid
#ifdef __NR_geteuid32
	 || sc == __NR_geteuid32
#endif
	) {
		fr_neutralize_syscall(p->pid, p, r, (long)p->euid);
		return;
	}
	if (sc == __NR_getgid
#ifdef __NR_getgid32
	 || sc == __NR_getgid32
#endif
	) {
		fr_neutralize_syscall(p->pid, p, r, (long)p->gid);
		return;
	}
	if (sc == __NR_getegid
#ifdef __NR_getegid32
	 || sc == __NR_getegid32
#endif
	) {
		fr_neutralize_syscall(p->pid, p, r, (long)p->egid);
		return;
	}
	if (sc == __NR_getresuid
#ifdef __NR_getresuid32
	 || sc == __NR_getresuid32
#endif
	) {
		uid_t u[3] = { (uid_t)p->uid, (uid_t)p->euid, (uid_t)p->suid };
		if (p->args[0]) ptrace_write_mem(p->pid, p->args[0], &u[0], sizeof(uid_t));
		if (p->args[1]) ptrace_write_mem(p->pid, p->args[1], &u[1], sizeof(uid_t));
		if (p->args[2]) ptrace_write_mem(p->pid, p->args[2], &u[2], sizeof(uid_t));
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_getresgid
#ifdef __NR_getresgid32
	 || sc == __NR_getresgid32
#endif
	) {
		gid_t g[3] = { (gid_t)p->gid, (gid_t)p->egid, (gid_t)p->sgid };
		if (p->args[0]) ptrace_write_mem(p->pid, p->args[0], &g[0], sizeof(gid_t));
		if (p->args[1]) ptrace_write_mem(p->pid, p->args[1], &g[1], sizeof(gid_t));
		if (p->args[2]) ptrace_write_mem(p->pid, p->args[2], &g[2], sizeof(gid_t));
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}

	/* UID/GID setters */
	if (sc == __NR_setuid
#ifdef __NR_setuid32
	 || sc == __NR_setuid32
#endif
	) {
		p->uid = p->euid = p->suid = p->fsuid = (uint32_t)p->args[0];
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_setgid
#ifdef __NR_setgid32
	 || sc == __NR_setgid32
#endif
	) {
		p->gid = p->egid = p->sgid = p->fsgid = (uint32_t)p->args[0];
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_setreuid
#ifdef __NR_setreuid32
	 || sc == __NR_setreuid32
#endif
	) {
		if ((int)p->args[0] != -1) p->uid = (uint32_t)p->args[0];
		if ((int)p->args[1] != -1) p->euid = p->fsuid = (uint32_t)p->args[1];
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_setregid
#ifdef __NR_setregid32
	 || sc == __NR_setregid32
#endif
	) {
		if ((int)p->args[0] != -1) p->gid = (uint32_t)p->args[0];
		if ((int)p->args[1] != -1) p->egid = p->fsgid = (uint32_t)p->args[1];
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_setresuid
#ifdef __NR_setresuid32
	 || sc == __NR_setresuid32
#endif
	) {
		if ((int)p->args[0] != -1) p->uid = (uint32_t)p->args[0];
		if ((int)p->args[1] != -1) p->euid = p->fsuid = (uint32_t)p->args[1];
		if ((int)p->args[2] != -1) p->suid = (uint32_t)p->args[2];
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_setresgid
#ifdef __NR_setresgid32
	 || sc == __NR_setresgid32
#endif
	) {
		if ((int)p->args[0] != -1) p->gid = (uint32_t)p->args[0];
		if ((int)p->args[1] != -1) p->egid = p->fsgid = (uint32_t)p->args[1];
		if ((int)p->args[2] != -1) p->sgid = (uint32_t)p->args[2];
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_setfsuid
#ifdef __NR_setfsuid32
	 || sc == __NR_setfsuid32
#endif
	) {
		uint32_t old = p->fsuid;
		p->fsuid = (uint32_t)p->args[0];
		fr_neutralize_syscall(p->pid, p, r, (long)old);
		return;
	}
	if (sc == __NR_setfsgid
#ifdef __NR_setfsgid32
	 || sc == __NR_setfsgid32
#endif
	) {
		uint32_t old = p->fsgid;
		p->fsgid = (uint32_t)p->args[0];
		fr_neutralize_syscall(p->pid, p, r, (long)old);
		return;
	}

	/* Ownership changes: chown / lchown / fchown / fchownat */
#ifdef __NR_chown
	if (sc == __NR_chown) {
		if (resolve_tracee_path(p->pid, AT_FDCWD, p->args[0], path, sizeof(path)) == 0)
			fr_record_chown(db, path, 1, (uint32_t)p->args[1], (uint32_t)p->args[2]);
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
#endif
#ifdef __NR_lchown
	if (sc == __NR_lchown) {
		if (resolve_tracee_path(p->pid, AT_FDCWD, p->args[0], path, sizeof(path)) == 0)
			fr_record_chown(db, path, 0, (uint32_t)p->args[1], (uint32_t)p->args[2]);
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
#endif
	if (sc == __NR_fchown) {
		char fdpath[64];
		snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd/%d", (int)p->pid, (int)p->args[0]);
		fr_record_chown(db, fdpath, 1, (uint32_t)p->args[1], (uint32_t)p->args[2]);
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}
	if (sc == __NR_fchownat) {
		int follow = !((int)p->args[4] & AT_SYMLINK_NOFOLLOW);
		if (resolve_tracee_path(p->pid, (int)p->args[0], p->args[1], path, sizeof(path)) == 0)
			fr_record_chown(db, path, follow, (uint32_t)p->args[2], (uint32_t)p->args[3]);
		fr_neutralize_syscall(p->pid, p, r, 0);
		return;
	}

	/* Device node creation: rewrite S_IFCHR/S_IFBLK to S_IFREG so kernel succeeds */
#ifdef __NR_mknod
	if (sc == __NR_mknod) {
		mode_t mode = (mode_t)p->args[1];
		if ((S_ISCHR(mode) || S_ISBLK(mode)) &&
			resolve_tracee_path(p->pid, AT_FDCWD, p->args[0], path, sizeof(path)) == 0) {
			p->pending_mknod = 1;
			snprintf(p->mknod_path, sizeof(p->mknod_path), "%s", path);
			p->mknod_mode = (uint32_t)mode;
			p->mknod_rdev = (uint64_t)p->args[2];
			fr_set_arg(r, 1, (unsigned long)(S_IFREG | (mode & 0777)));
			fr_set_arg(r, 2, 0);
			fr_setregs(p->pid, r);
		}
		return;
	}
#endif
	if (sc == __NR_mknodat) {
		mode_t mode = (mode_t)p->args[2];
		if ((S_ISCHR(mode) || S_ISBLK(mode)) &&
			resolve_tracee_path(p->pid, (int)p->args[0], p->args[1], path, sizeof(path)) == 0) {
			p->pending_mknod = 1;
			snprintf(p->mknod_path, sizeof(p->mknod_path), "%s", path);
			p->mknod_mode = (uint32_t)mode;
			p->mknod_rdev = (uint64_t)p->args[3];
			fr_set_arg(r, 2, (unsigned long)(S_IFREG | (mode & 0777)));
			fr_set_arg(r, 3, 0);
			fr_setregs(p->pid, r);
		}
		return;
	}

	/* Unlink/rmdir: snapshot (dev, ino) before deletion */
#ifdef __NR_unlink
	if (sc == __NR_unlink || sc == __NR_rmdir) {
		struct stat st;
		if (resolve_tracee_path(p->pid, AT_FDCWD, p->args[0], path, sizeof(path)) == 0 &&
			lstat(path, &st) == 0) {
			p->pending_unlink = 1;
			p->unlink_dev = (uint64_t)st.st_dev;
			p->unlink_ino = (uint64_t)st.st_ino;
		}
		return;
	}
#endif
	if (sc == __NR_unlinkat) {
		struct stat st;
		if (resolve_tracee_path(p->pid, (int)p->args[0], p->args[1], path, sizeof(path)) == 0 &&
			lstat(path, &st) == 0) {
			p->pending_unlink = 1;
			p->unlink_dev = (uint64_t)st.st_dev;
			p->unlink_ino = (uint64_t)st.st_ino;
		}
		return;
	}
}

static void fr_handle_syscall_exit(struct fake_db *db, struct fr_proc *p, struct fr_regs *r)
{
	long sc = p->orig_scno;
	long ret = fr_ret(r);
	char path[PATH_MAX];

	if (p->force_ret) {
		fr_set_ret(r, p->forced_ret_val);
		fr_setregs(p->pid, r);
		p->force_ret = 0;
		return;
	}

	if (p->pending_unlink && ret == 0) {
		fake_db_remove(db, p->unlink_dev, p->unlink_ino);
		p->pending_unlink = 0;
		return;
	}

	if (p->pending_mknod && ret == 0) {
		struct stat st;
		if (lstat(p->mknod_path, &st) == 0) {
			struct fake_entry *e = fake_db_get_or_create(db, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
			e->mode = p->mknod_mode;
			e->mode_valid = 1;
			e->rdev = p->mknod_rdev;
		}
		p->pending_mknod = 0;
		return;
	}

	if (ret != 0)
		return;

	/* chmod / fchmod / fchmodat: record special bits (setuid/setgid/sticky) */
#ifdef __NR_chmod
	if (sc == __NR_chmod) {
		struct stat st;
		if (resolve_tracee_path(p->pid, AT_FDCWD, p->args[0], path, sizeof(path)) == 0 &&
			stat(path, &st) == 0) {
			struct fake_entry *e = fake_db_get_or_create(db, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
			e->mode = (uint32_t)((st.st_mode & S_IFMT) | (p->args[1] & 07777));
			e->mode_valid = 1;
		}
		return;
	}
#endif
	if (sc == __NR_fchmod) {
		char fdpath[64];
		struct stat st;
		snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd/%d", (int)p->pid, (int)p->args[0]);
		if (stat(fdpath, &st) == 0) {
			struct fake_entry *e = fake_db_get_or_create(db, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
			e->mode = (uint32_t)((st.st_mode & S_IFMT) | (p->args[1] & 07777));
			e->mode_valid = 1;
		}
		return;
	}
	if (sc == __NR_fchmodat) {
		struct stat st;
		if (resolve_tracee_path(p->pid, (int)p->args[0], p->args[1], path, sizeof(path)) == 0 &&
			lstat(path, &st) == 0) {
			struct fake_entry *e = fake_db_get_or_create(db, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
			e->mode = (uint32_t)((st.st_mode & S_IFMT) | (p->args[2] & 07777));
			e->mode_valid = 1;
		}
		return;
	}

	/* stat / lstat / fstat / newfstatat */
#ifdef __NR_stat
	if (sc == __NR_stat || sc == __NR_lstat) {
		struct stat st;
		if (p->args[1] && ptrace_read_mem(p->pid, p->args[1], &st, sizeof(st)) == 0) {
			fr_patch_stat_buf(db, &st);
			ptrace_write_mem(p->pid, p->args[1], &st, sizeof(st));
		}
		return;
	}
#endif
	if (sc == __NR_fstat) {
		struct stat st;
		if (p->args[1] && ptrace_read_mem(p->pid, p->args[1], &st, sizeof(st)) == 0) {
			fr_patch_stat_buf(db, &st);
			ptrace_write_mem(p->pid, p->args[1], &st, sizeof(st));
		}
		return;
	}
#ifdef __NR_newfstatat
	if (sc == __NR_newfstatat) {
		struct stat st;
		if (p->args[2] && ptrace_read_mem(p->pid, p->args[2], &st, sizeof(st)) == 0) {
			fr_patch_stat_buf(db, &st);
			ptrace_write_mem(p->pid, p->args[2], &st, sizeof(st));
		}
		return;
	}
#endif
#ifdef __NR_statx
	if (sc == __NR_statx) {
		struct statx sx;
		if (p->args[4] && ptrace_read_mem(p->pid, p->args[4], &sx, sizeof(sx)) == 0) {
			fr_patch_statx_buf(db, &sx);
			ptrace_write_mem(p->pid, p->args[4], &sx, sizeof(sx));
		}
		return;
	}
#endif
}

static int run_ptrace_fakeroot(struct fake_db *db, char **cmd_argv)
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
		setenv("FAKEROOT_PTRACE", "1", 1);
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
	fr_add_proc(child, NULL);
	ptrace(PTRACE_SYSCALL, child, 0, 0);

	for (;;) {
		pid_t pid = waitpid(-1, &status, __WALL);
		struct fr_proc *p;
		int sig = 0;

		if (pid < 0) {
			if (errno == EINTR)
				continue;
			if (errno == ECHILD)
				break;
			break;
		}

		if (WIFEXITED(status)) {
			if (pid == child)
				exit_code = WEXITSTATUS(status);
			fr_del_proc(pid);
			continue;
		}
		if (WIFSIGNALED(status)) {
			if (pid == child)
				exit_code = 128 + WTERMSIG(status);
			fr_del_proc(pid);
			continue;
		}
		if (!WIFSTOPPED(status))
			continue;

		sig = WSTOPSIG(status);
		p = fr_find_proc(pid);

		/* Syscall entry/exit stop */
		if (sig == (SIGTRAP | 0x80)) {
			struct fr_regs r;
			if (p && fr_getregs(pid, &r) == 0) {
				if (!p->in_syscall) {
					p->in_syscall = 1;
					fr_handle_syscall_enter(db, p, &r);
				} else {
					p->in_syscall = 0;
					fr_handle_syscall_exit(db, p, &r);
				}
			}
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		/* Fork/vfork/clone event */
		if (sig == SIGTRAP) {
			unsigned int ev = (unsigned int)(status >> 16);
			if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
				unsigned long new_pid = 0;
				if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_pid) == 0 && new_pid)
					fr_add_proc((pid_t)new_pid, p);
			}
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		/* Initial SIGSTOP for newly spawned clone/fork child */
		if (sig == SIGSTOP && !p) {
			fr_add_proc(pid, NULL);
			ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)opts);
			ptrace(PTRACE_SYSCALL, pid, 0, 0);
			continue;
		}

		/* Forward all other signals (including SIGILL CPUID probes on arm64) */
		ptrace(PTRACE_SYSCALL, pid, 0, (void *)(long)sig);
	}

	return exit_code;
}

/* =========================================================================
 * LD_PRELOAD + faked Mode
 * ========================================================================= */

static int run_preload_fakeroot(const char *lib_path, const char *faked_path,
								const char *save_file, const char *load_file,
								int unknown_is_real, char **cmd_argv)
{
	int pfd[2];
	pid_t faked_pid = -1;
	pid_t child;
	char key_buf[64] = {0};
	char faked_self[PATH_MAX];
	const char *faked_bin = faked_path;
	char *faked_argv[10];
	int ac = 0;
	int status = 0;
	ssize_t n;
	char *colon;

	if (!faked_bin) {
		ssize_t rl = readlink("/proc/self/exe", faked_self, sizeof(faked_self) - 1);
		if (rl > 0) {
			faked_self[rl] = '\0';
			faked_bin = faked_self;
		} else {
			faked_bin = "faked";
		}
	}

	if (pipe(pfd) < 0)
		bb_simple_perror_msg_and_die("pipe");

	faked_pid = fork();
	if (faked_pid < 0)
		bb_simple_perror_msg_and_die("fork");
	if (faked_pid == 0) {
		close(pfd[0]);
		dup2(pfd[1], STDOUT_FILENO);
		close(pfd[1]);
		faked_argv[ac++] = (char *)"faked";
		if (unknown_is_real)
			faked_argv[ac++] = (char *)"--unknown-is-real";
		if (save_file) {
			faked_argv[ac++] = (char *)"--save-file";
			faked_argv[ac++] = (char *)save_file;
		} else if (load_file) {
			faked_argv[ac++] = (char *)"--save-file";
			faked_argv[ac++] = (char *)load_file;
		}
		if (load_file)
			faked_argv[ac++] = (char *)"--load";
		faked_argv[ac] = NULL;
		execvp(faked_bin, faked_argv);
		_exit(127);
	}

	close(pfd[1]);
	n = read(pfd[0], key_buf, sizeof(key_buf) - 1);
	close(pfd[0]);
	waitpid(faked_pid, &status, 0);

	if (n <= 0)
		bb_simple_error_msg_and_die("faked failed to start");
	key_buf[n] = '\0';
	colon = strchr(key_buf, ':');
	if (!colon)
		bb_simple_error_msg_and_die("invalid faked output");
	*colon = '\0';
	faked_pid = (pid_t)atoi(colon + 1);

	child = fork();
	if (child < 0) {
		kill(faked_pid, SIGTERM);
		bb_simple_perror_msg_and_die("fork");
	}
	if (child == 0) {
		const char *old_preload = getenv("LD_PRELOAD");
		char *new_preload;
		if (old_preload && *old_preload)
			new_preload = xasprintf("%s:%s", lib_path, old_preload);
		else
			new_preload = xstrdup(lib_path);
		setenv("FAKEROOTKEY", key_buf, 1);
		setenv("LD_PRELOAD", new_preload, 1);
		execvp(cmd_argv[0], cmd_argv);
		bb_perror_msg_and_die("exec %s", cmd_argv[0]);
	}

	waitpid(child, &status, 0);
	if (faked_pid > 0)
		kill(faked_pid, SIGTERM);

	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	return 1;
}

/* =========================================================================
 * Main Entry (`fakeroot`)
 * ========================================================================= */

int fakeroot_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int fakeroot_main(int argc, char **argv)
{
	struct fake_db db;
	const char *lib_path = NULL;
	const char *faked_path = NULL;
	const char *load_file = NULL;
	char *default_cmd[2];
	char **cmd_argv;
	int i;
	int rc;

	memset(&db, 0, sizeof(db));

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "--") == 0) {
			i++;
			break;
		}
		if (a[0] != '-')
			break;
		if ((strcmp(a, "-l") == 0 || strcmp(a, "--lib") == 0) && i + 1 < argc) {
			lib_path = argv[++i];
		} else if (strcmp(a, "--faked") == 0 && i + 1 < argc) {
			faked_path = argv[++i];
		} else if ((strcmp(a, "-s") == 0 || strcmp(a, "--save-file") == 0) && i + 1 < argc) {
			db.save_file = argv[++i];
		} else if ((strcmp(a, "-i") == 0) && i + 1 < argc) {
			load_file = argv[++i];
		} else if (strcmp(a, "-u") == 0 || strcmp(a, "--unknown-is-real") == 0) {
			db.unknown_is_real = 1;
		} else if (strcmp(a, "-b") == 0 && i + 1 < argc) {
			i++;
		} else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			bb_show_usage();
		} else if (strcmp(a, "-v") == 0 || strcmp(a, "--version") == 0) {
			printf("fakeroot (BusyBox) 1.37.2-compat\n");
			return 0;
		} else {
			bb_show_usage();
		}
	}

	if (i < argc) {
		cmd_argv = &argv[i];
	} else {
		const char *sh = getenv("SHELL");
		default_cmd[0] = (char *)(sh && *sh ? sh : "/bin/sh");
		default_cmd[1] = NULL;
		cmd_argv = default_cmd;
	}

	if (lib_path) {
		return run_preload_fakeroot(lib_path, faked_path,
									db.save_file, load_file,
									db.unknown_is_real, cmd_argv);
	}

	if (load_file)
		fake_db_load(&db, load_file);
	rc = run_ptrace_fakeroot(&db, cmd_argv);
	if (db.save_file)
		fake_db_save(&db, db.save_file);
	fake_db_free(&db);
	return rc;
}
