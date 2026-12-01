/* vi: set sw=4 ts=4: */
/*
 * nspawn - minimal native Linux container runner for BusyBox
 *
 * Built directly from Linux kernel container primitives:
 * clone / unshare namespaces, mount propagation & virtual filesystems,
 * overlayfs ephemeral snapshots, pivot_root with chroot fallback,
 * chown / setresuid / setresgid identity switching, and PTY proxy.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config NSPAWN
//config:	bool "nspawn (minimal Linux namespace container runner)"
//config:	default y
//config:	help
//config:	  Run commands or init inside isolated Linux namespaces using
//config:	  clone/unshare, mount, pivot_root, chown, and chroot.

//applet:IF_NSPAWN(APPLET(nspawn, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_NSPAWN) += nspawn.o

//usage:#define nspawn_trivial_usage
//usage:       "[-D DIR] [-b|-a] [-x] [-r] [-U] [-P] [-q] [-M NAME] [-u USER]\n"
//usage:       "	[-E VAR=VAL] [--bind=SRC[:DST]] [CMD [ARGS...]]\n"
//usage:       "   or: nspawn --enter NAME [-u USER] [-C DIR] [-E VAR=VAL] [CMD [ARGS...]]\n"
//usage:       "   or: nspawn --list"
//usage:#define nspawn_full_usage "\n\n"
//usage:       "Run or enter minimal Linux namespace containers\n"
//usage:     "\n	-D, --directory=PATH	Container rootfs directory (default: .)"
//usage:     "\n	-b, --boot		Boot init inside container"
//usage:     "\n	-a, --as-pid2		Run PID 1 reaper and payload as child"
//usage:     "\n	-x, --ephemeral		Run over temporary overlayfs snapshot"
//usage:     "\n	-r, --read-only		Remount container root read-only"
//usage:     "\n	-U, --private-users	Enable user namespace UID/GID mapping"
//usage:     "\n	--private-network	Isolate network namespace (loopback only)"
//usage:     "\n	-M, --machine=NAME	Container machine name and hostname"
//usage:     "\n	--hostname=NAME		Override container UTS hostname"
//usage:     "\n	--enter=NAME		Enter running container namespaces by machine name"
//usage:     "\n	--list			List running containers"
//usage:     "\n	-u, --user=USER		Run command as container user or UID"
//usage:     "\n	--chown=UID[:GID]	Apply chown to container root / target"
//usage:     "\n	-C, --chdir=PATH	Working directory inside container"
//usage:     "\n	-E, --setenv=VAR[=VAL]	Pass environment variable to container"
//usage:     "\n	--bind=SRC[:DST]	Bind-mount host path read-write"
//usage:     "\n	--bind-ro=SRC[:DST]	Bind-mount host path read-only"
//usage:     "\n	--tmpfs=DST		Mount empty tmpfs inside container"
//usage:     "\n	-P, --pipe		Inherit stdio instead of allocating PTY"
//usage:     "\n	-q, --quiet		Suppress informational messages"

#include "libbb.h"
#include <getopt.h>
#include <net/if.h>
#include <pty.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>

#ifndef MS_REC
# define MS_REC     16384
#endif
#ifndef MS_PRIVATE
# define MS_PRIVATE (1U << 18)
#endif
#ifndef MS_SLAVE
# define MS_SLAVE   (1U << 19)
#endif
#ifndef CLONE_NEWCGROUP
# define CLONE_NEWCGROUP 0x02000000
#endif

#define MAX_EXTRA_MOUNTS 64
#define MAX_EXTRA_ENVS   64
#define CHILD_STACK_SZ   (512 * 1024)

enum mnt_type {
	MNT_BIND_RW = 0,
	MNT_BIND_RO,
	MNT_TMPFS
};

struct extra_mount {
	enum mnt_type kind;
	char *src;
	char *dst;
};

struct nspawn_cfg {
	const char *dir;
	const char *machine;
	const char *hostname;
	const char *enter_machine;
	const char *user_spec;
	const char *chdir_path;
	const char *chown_spec;
	bool boot;
	bool as_pid2;
	bool ephemeral;
	bool read_only;
	bool private_users;
	bool private_net;
	bool pipe_io;
	bool quiet;
	bool list_only;
	bool has_chown;
	uid_t chown_uid;
	gid_t chown_gid;
	struct extra_mount mounts[MAX_EXTRA_MOUNTS];
	int n_mounts;
	const char *envs[MAX_EXTRA_ENVS];
	int n_envs;
	int cmd_argc;
	char **cmd_argv;
	/* Resolved runtime state */
	char rootfs[PATH_MAX];
	char stage_dir[PATH_MAX];
	char cg_dir[PATH_MAX];
	char pid_file[PATH_MAX];
	int pty_master;
	int pty_slave;
	int sync_p2c[2];
	int sync_c2p[2];
};

static volatile sig_atomic_t g_leader_pid = 0;
static volatile sig_atomic_t g_pid2_pid = 0;
static volatile sig_atomic_t g_winch_flag = 0;
static volatile sig_atomic_t g_boot_mode = 0;

static void parent_sighandler(int sig)
{
	int fwd = sig;

	if (sig == SIGWINCH) {
		g_winch_flag = 1;
		return;
	}
	/* Translate SIGTERM -> SIGRTMIN+4 so systemd PID 1 powers off cleanly */
	if (g_boot_mode && sig == SIGTERM)
		fwd = SIGRTMIN + 4;
	if (g_leader_pid > 1)
		kill((pid_t)g_leader_pid, fwd);
}

static void pid1_sighandler(int sig)
{
	if (g_pid2_pid > 0)
		kill((pid_t)g_pid2_pid, sig);
}

static void mkpath(const char *path, mode_t mode)
{
	char *copy, *p;

	if (!path || !*path)
		return;
	copy = xstrdup(path);
	for (p = copy + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(copy, mode);
			*p = '/';
		}
	}
	mkdir(copy, mode);
	free(copy);
}

static void mkparent(const char *path)
{
	char *copy, *sl;

	copy = xstrdup(path);
	sl = strrchr(copy, '/');
	if (sl && sl != copy) {
		*sl = '\0';
		mkpath(copy, 0755);
	}
	free(copy);
}

static void add_mount_spec(struct nspawn_cfg *cfg, enum mnt_type kind, const char *spec)
{
	struct extra_mount *m;
	const char *colon;

	if (cfg->n_mounts >= MAX_EXTRA_MOUNTS || !spec || !*spec)
		return;
	m = &cfg->mounts[cfg->n_mounts++];
	m->kind = kind;
	if (kind == MNT_TMPFS) {
		m->src = NULL;
		m->dst = xstrdup(spec);
		return;
	}
	colon = strchr(spec, ':');
	if (colon) {
		m->src = xstrndup(spec, (size_t)(colon - spec));
		m->dst = xstrdup(colon + 1);
	} else {
		m->src = xstrdup(spec);
		m->dst = xstrdup(spec);
	}
}

static int parse_uid_gid(const char *spec, uid_t *uid_out, gid_t *gid_out)
{
	char *copy = xstrdup(spec);
	char *colon = strchr(copy, ':');
	unsigned long u = 0, g = 0;

	if (colon)
		*colon++ = '\0';
	u = strtoul(copy, NULL, 10);
	g = colon && *colon ? strtoul(colon, NULL, 10) : u;
	*uid_out = (uid_t)u;
	*gid_out = (gid_t)g;
	free(copy);
	return 0;
}

static void bring_up_lo(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq ifr;

	if (fd < 0)
		return;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
		ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
		ioctl(fd, SIOCSIFFLAGS, &ifr);
	}
	close(fd);
}

static void dev_node(const char *devdir, const char *name, mode_t mode, dev_t devno)
{
	char *dst = xasprintf("%s/%s", devdir, name);
	char *src;
	mode_t old_mask;
	int fd, rc;

	/* Ensure 0666 device permissions are not stripped by caller umask */
	old_mask = umask(0);
	rc = mknod(dst, mode, devno);
	umask(old_mask);
	if (rc == 0) {
		free(dst);
		return;
	}
	/* Restricted/userns fallback: bind host node */
	src = xasprintf("/dev/%s", name);
	fd = open(dst, O_WRONLY | O_CREAT | O_CLOEXEC, 0666);
	if (fd >= 0)
		close(fd);
	mount(src, dst, NULL, MS_BIND, NULL);
	free(src);
	free(dst);
}

static void apply_mounts(const struct nspawn_cfg *cfg)
{
	const char *r = cfg->rootfs;
	char *p, *devdir, *pts, *shm, *sub;
	int i;

	/* Stop mount propagation back to host */
	mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL);
	mount(r, r, NULL, MS_BIND | MS_REC, NULL);

	p = xasprintf("%s/proc", r);
	mkpath(p, 0555);
	mount("proc", p, "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
	free(p);

	p = xasprintf("%s/sys", r);
	mkpath(p, 0555);
	mount("sysfs", p, "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV | MS_RDONLY, NULL);
	free(p);

	p = xasprintf("%s/sys/fs/cgroup", r);
	mkpath(p, 0755);
	if (mount("cgroup2", p, "cgroup2", MS_NOSUID | MS_NOEXEC | MS_NODEV, "nsdelegate") < 0)
		mount("cgroup2", p, "cgroup2", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
	free(p);

	devdir = xasprintf("%s/dev", r);
	mkpath(devdir, 0755);
	mount("tmpfs", devdir, "tmpfs", MS_NOSUID | MS_STRICTATIME, "mode=0755,size=65536k");

	pts = xasprintf("%s/pts", devdir);
	mkpath(pts, 0755);
	mount("devpts", pts, "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620");
	free(pts);

	shm = xasprintf("%s/shm", devdir);
	mkpath(shm, 01777);
	mount("tmpfs", shm, "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
	free(shm);

	dev_node(devdir, "null",    S_IFCHR | 0666, makedev(1, 3));
	dev_node(devdir, "zero",    S_IFCHR | 0666, makedev(1, 5));
	dev_node(devdir, "full",    S_IFCHR | 0666, makedev(1, 7));
	dev_node(devdir, "random",  S_IFCHR | 0666, makedev(1, 8));
	dev_node(devdir, "urandom", S_IFCHR | 0666, makedev(1, 9));
	dev_node(devdir, "tty",     S_IFCHR | 0666, makedev(5, 0));

	sub = xasprintf("%s/ptmx", devdir);
	unlink(sub);
	symlink("pts/ptmx", sub);
	free(sub);

	sub = xasprintf("%s/fd", devdir);
	symlink("/proc/self/fd", sub);
	free(sub);

	sub = xasprintf("%s/stdin", devdir);
	symlink("/proc/self/fd/0", sub);
	free(sub);

	sub = xasprintf("%s/stdout", devdir);
	symlink("/proc/self/fd/1", sub);
	free(sub);

	sub = xasprintf("%s/stderr", devdir);
	symlink("/proc/self/fd/2", sub);
	free(sub);

	if (cfg->pty_slave >= 0) {
		char pts_name[128] = { 0 };
		if (ttyname_r(cfg->pty_slave, pts_name, sizeof(pts_name)) == 0 && pts_name[0]) {
			int cfd;
			sub = xasprintf("%s/console", devdir);
			cfd = open(sub, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
			if (cfd >= 0)
				close(cfd);
			mount(pts_name, sub, NULL, MS_BIND, NULL);
			free(sub);
		}
	}
	free(devdir);

	p = xasprintf("%s/run", r);
	mkpath(p, 0755);
	mount("tmpfs", p, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
	free(p);

	p = xasprintf("%s/tmp", r);
	mkpath(p, 01777);
	mount("tmpfs", p, "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
	free(p);

	for (i = 0; i < cfg->n_mounts; i++) {
		const struct extra_mount *m = &cfg->mounts[i];
		const char *rel = (m->dst[0] == '/') ? m->dst + 1 : m->dst;
		char *target = xasprintf("%s/%s", r, rel);

		if (m->kind == MNT_TMPFS) {
			mkpath(target, 0755);
			mount("tmpfs", target, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
		} else {
			struct stat st;
			if (stat(m->src, &st) == 0) {
				if (S_ISDIR(st.st_mode)) {
					mkpath(target, 0755);
				} else {
					int fd;
					mkparent(target);
					fd = open(target, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
					if (fd >= 0)
						close(fd);
				}
				if (mount(m->src, target, NULL, MS_BIND | MS_REC, NULL) == 0 &&
				    m->kind == MNT_BIND_RO) {
					mount(NULL, target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
				}
			}
		}
		free(target);
	}
}

static void switch_container_root(const char *rootfs)
{
	char *oldroot;

	if (chdir(rootfs) < 0)
		bb_perror_msg_and_die("chdir(%s)", rootfs);

	oldroot = xasprintf("%s/.oldroot", rootfs);
	mkpath(oldroot, 0755);
	if (syscall(SYS_pivot_root, rootfs, oldroot) == 0) {
		if (chdir("/") == 0) {
			umount2("/.oldroot", MNT_DETACH);
			rmdir("/.oldroot");
		}
		free(oldroot);
		return;
	}
	rmdir(oldroot);
	free(oldroot);

	/* Fallback when host root is initramfs/rootfs where pivot_root is disallowed */
	if (chroot(rootfs) < 0 || chdir("/") < 0)
		bb_perror_msg_and_die("pivot_root/chroot(%s)", rootfs);
}

static int run_as_pid2(const char *prog, char *const argv[])
{
	struct sigaction sa;
	pid_t child;
	int exit_rc = 0;

	child = fork();
	if (child < 0)
		return 127;
	if (child == 0) {
		execvp(prog, argv);
		_exit(errno == ENOENT ? 127 : 126);
	}

	g_pid2_pid = child;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = pid1_sighandler;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);

	for (;;) {
		int st = 0;
		pid_t w = waitpid(-1, &st, 0);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (w == child) {
			if (WIFEXITED(st))
				exit_rc = WEXITSTATUS(st);
			else if (WIFSIGNALED(st))
				exit_rc = 128 + WTERMSIG(st);
			break;
		}
	}
	return exit_rc;
}

static int wait_child_status(pid_t pid)
{
	int st = 0;

	while (waitpid(pid, &st, 0) < 0) {
		if (errno != EINTR)
			return 127;
	}
	if (WIFEXITED(st))
		return WEXITSTATUS(st);
	if (WIFSIGNALED(st))
		return 128 + WTERMSIG(st);
	return 0;
}

/* Resolve -u identity inside container root, chdir, and drop privileges */
static void setup_container_user(const struct nspawn_cfg *cfg,
				 const char **home_out, const char **user_out)
{
	uid_t t_uid = 0;
	gid_t t_gid = 0;
	const char *t_home = "/root";
	const char *t_user = "root";

	if (cfg->user_spec && *cfg->user_spec) {
		struct passwd *pw = getpwnam(cfg->user_spec);
		if (pw) {
			t_uid = pw->pw_uid;
			t_gid = pw->pw_gid;
			t_home = pw->pw_dir;
			t_user = pw->pw_name;
		} else {
			t_uid = (uid_t)strtoul(cfg->user_spec, NULL, 10);
			t_user = cfg->user_spec;
		}
	}

	if (cfg->chdir_path && *cfg->chdir_path) {
		if (chdir(cfg->chdir_path) < 0)
			chdir("/");
	} else if (chdir(t_home) < 0) {
		chdir("/");
	}

	if (t_uid != 0 || t_gid != 0) {
		setgroups(0, NULL);
		if (t_gid != 0)
			setresgid(t_gid, t_gid, t_gid);
		if (t_uid != 0)
			setresuid(t_uid, t_uid, t_uid);
	}

	*home_out = t_home;
	*user_out = t_user;
}

static void setup_container_env(const struct nspawn_cfg *cfg,
				const char *t_home, const char *t_user)
{
	char *term_copy = getenv("TERM") ? xstrdup(getenv("TERM")) : NULL;
	char *pass_vals[MAX_EXTRA_ENVS];
	int i;

	memset(pass_vals, 0, sizeof(pass_vals));
	for (i = 0; i < cfg->n_envs; i++) {
		if (!strchr(cfg->envs[i], '=')) {
			const char *val = getenv(cfg->envs[i]);
			if (val)
				pass_vals[i] = xstrdup(val);
		}
	}

	clearenv();
	setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
	setenv("HOME", t_home, 1);
	setenv("USER", t_user, 1);
	setenv("LOGNAME", t_user, 1);
	setenv("TERM", (term_copy && *term_copy) ? term_copy : "xterm-256color", 1);
	/* systemd detect_container() checks exact known tokens such as "systemd-nspawn" */
	setenv("container", "systemd-nspawn", 1);
	free(term_copy);

	for (i = 0; i < cfg->n_envs; i++) {
		if (strchr(cfg->envs[i], '=')) {
			putenv((char *)cfg->envs[i]);
		} else if (pass_vals[i]) {
			setenv(cfg->envs[i], pass_vals[i], 1);
			free(pass_vals[i]);
		}
	}
}

static int exec_container_payload(const struct nspawn_cfg *cfg, bool allow_pid2)
{
	if (cfg->cmd_argc > 0 && cfg->cmd_argv) {
		if (allow_pid2 && cfg->as_pid2)
			return run_as_pid2(cfg->cmd_argv[0], cfg->cmd_argv);
		execvp(cfg->cmd_argv[0], cfg->cmd_argv);
		_exit(errno == ENOENT ? 127 : 126);
	} else {
		const char *sh = (access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "/bin/sh";
		char *sh_argv[2];

		sh_argv[0] = (char *)sh;
		sh_argv[1] = NULL;
		if (allow_pid2 && cfg->as_pid2)
			return run_as_pid2(sh, sh_argv);
		execv(sh, sh_argv);
		_exit(127);
	}
}

static int container_child(void *arg)
{
	struct nspawn_cfg *cfg = (struct nspawn_cfg *)arg;
	char sync_ch = 'R';
	const char *hn;
	const char *t_home = "/root";
	const char *t_user = "root";
	int i;

	if (cfg->sync_p2c[1] >= 0) close(cfg->sync_p2c[1]);
	if (cfg->sync_c2p[0] >= 0) close(cfg->sync_c2p[0]);

	if (cfg->sync_c2p[1] >= 0) {
		write(cfg->sync_c2p[1], &sync_ch, 1);
		close(cfg->sync_c2p[1]);
	}
	if (cfg->sync_p2c[0] >= 0) {
		read(cfg->sync_p2c[0], &sync_ch, 1);
		close(cfg->sync_p2c[0]);
	}

	if (cfg->pty_master >= 0)
		close(cfg->pty_master);

	if (cfg->private_net)
		bring_up_lo();

	hn = cfg->hostname ? cfg->hostname : cfg->machine;
	if (hn && *hn)
		sethostname(hn, strlen(hn));

	apply_mounts(cfg);
	switch_container_root(cfg->rootfs);

	if (cfg->has_chown)
		chown("/", cfg->chown_uid, cfg->chown_gid);

	if (cfg->read_only)
		mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY, NULL);

	setup_container_user(cfg, &t_home, &t_user);

	if (cfg->pty_slave >= 0) {
		setsid();
		ioctl(cfg->pty_slave, TIOCSCTTY, 1);
		dup2(cfg->pty_slave, STDIN_FILENO);
		dup2(cfg->pty_slave, STDOUT_FILENO);
		dup2(cfg->pty_slave, STDERR_FILENO);
		if (cfg->pty_slave > 2)
			close(cfg->pty_slave);
	}

	setup_container_env(cfg, t_home, t_user);

	if (cfg->boot) {
		/* Check systemd before /sbin/init so argv[0] reflects systemd for ps/pidof */
		static const char *const init_bins[] = {
			"/lib/systemd/systemd", "/usr/lib/systemd/systemd",
			"/sbin/init", "/etc/init", "/bin/init", "/bin/sh"
		};
		const char *chosen = "/bin/sh";
		char *boot_argv[64];
		int k = 0;

		for (i = 0; i < (int)ARRAY_SIZE(init_bins); i++) {
			if (access(init_bins[i], X_OK) == 0) {
				chosen = init_bins[i];
				break;
			}
		}
		boot_argv[k++] = (char *)chosen;
		for (i = 0; i < cfg->cmd_argc && k < 62; i++)
			boot_argv[k++] = cfg->cmd_argv[i];
		boot_argv[k] = NULL;
		execv(chosen, boot_argv);
		_exit(127);
	}

	return exec_container_payload(cfg, true);
}

static void proxy_pty(int master_fd, pid_t cpid)
{
	struct termios orig_tio, raw_tio;
	bool raw_ok = false;
	struct winsize ws;

	if (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &orig_tio) == 0) {
		raw_tio = orig_tio;
		cfmakeraw(&raw_tio);
		if (tcsetattr(STDIN_FILENO, TCSANOW, &raw_tio) == 0)
			raw_ok = true;
	}
	if (isatty(STDIN_FILENO) && ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0)
		ioctl(master_fd, TIOCSWINSZ, &ws);

	for (;;) {
		struct pollfd pfds[2];
		int nfds = 1;
		int r;

		if (g_winch_flag) {
			g_winch_flag = 0;
			if (isatty(STDIN_FILENO) && ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0)
				ioctl(master_fd, TIOCSWINSZ, &ws);
		}

		pfds[0].fd = master_fd;
		pfds[0].events = POLLIN;
		if (!feof(stdin)) {
			pfds[1].fd = STDIN_FILENO;
			pfds[1].events = POLLIN;
			nfds = 2;
		}

		r = poll(pfds, (nfds_t)nfds, 100);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pfds[0].revents & POLLIN) {
			char buf[4096];
			ssize_t n = read(master_fd, buf, sizeof(buf));
			if (n <= 0)
				break;
			full_write(STDOUT_FILENO, buf, (size_t)n);
		} else if (pfds[0].revents & (POLLHUP | POLLERR)) {
			break;
		}
		if (nfds == 2 && (pfds[1].revents & POLLIN)) {
			char buf[4096];
			ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
			if (n <= 0)
				break;
			full_write(master_fd, buf, (size_t)n);
		}
		if (waitpid(cpid, NULL, WNOHANG) == cpid) {
			char buf[4096];
			ssize_t n;
			while ((n = read(master_fd, buf, sizeof(buf))) > 0)
				full_write(STDOUT_FILENO, buf, (size_t)n);
			break;
		}
	}

	if (raw_ok)
		tcsetattr(STDIN_FILENO, TCSANOW, &orig_tio);
}

static int setup_ephemeral(const char *lower, char *stage_dir, char *merged_out, size_t cap)
{
	char *upper, *work, *mnt_opts;
	int rc;

	mkpath(stage_dir, 0755);
	mount("tmpfs", stage_dir, "tmpfs", 0, "mode=0755");
	upper = xasprintf("%s/upper", stage_dir);
	work = xasprintf("%s/work", stage_dir);
	snprintf(merged_out, cap, "%.*s/merged", (int)(cap > 16 ? cap - 8 : 0), stage_dir);
	mkpath(upper, 0755);
	mkpath(work, 0755);
	mkpath(merged_out, 0755);

	mnt_opts = xasprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work);
	rc = mount("overlay", merged_out, "overlay", 0, mnt_opts);
	free(mnt_opts);
	free(work);
	free(upper);
	return rc;
}

static void cleanup_stage(const struct nspawn_cfg *cfg)
{
	char *sub;

	if (cfg->pid_file[0])
		unlink(cfg->pid_file);

	if (!cfg->stage_dir[0])
		goto out_cg;
	sub = xasprintf("%s/merged", cfg->stage_dir);
	umount2(sub, MNT_DETACH);
	free(sub);
	umount2(cfg->stage_dir, MNT_DETACH);
	rmdir(cfg->stage_dir);
out_cg:
	if (cfg->cg_dir[0]) {
		int fd = open("/sys/fs/cgroup/cgroup.procs", O_WRONLY | O_CLOEXEC);
		if (fd >= 0) {
			char pbuf[32];
			int n = snprintf(pbuf, sizeof(pbuf), "%d\n", (int)getpid());
			write(fd, pbuf, (size_t)n);
			close(fd);
		}
		rmdir(cfg->cg_dir);
	}
}

static bool is_valid_machine_name(const char *name)
{
	const char *p;
	size_t len;

	if (!name || !*name)
		return false;
	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
		return false;
	len = strlen(name);
	if (len >= 128)
		return false;
	for (p = name; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == '/' || c <= 0x20 || c >= 0x7f)
			return false;
	}
	return true;
}

static const char *resolve_machine_name(const struct nspawn_cfg *cfg)
{
	const char *cand = NULL;

	if (cfg->machine && *cfg->machine)
		cand = cfg->machine;
	else if (cfg->hostname && *cfg->hostname)
		cand = cfg->hostname;
	else if (cfg->rootfs[0])
		cand = bb_basename(cfg->rootfs);

	return (cand && is_valid_machine_name(cand)) ? cand : NULL;
}

static int pick_state_dir(char *out, size_t cap, bool create)
{
	static const char *const candidates[] = {
		"/run/nspawn", "/tmp/.bb_nspawn", "/dev/.bb_nspawn"
	};
	static const char *const bases[] = {
		"/run", "/tmp", "/dev"
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(candidates); i++) {
		struct stat st;
		if (stat(candidates[i], &st) == 0 && S_ISDIR(st.st_mode)) {
			if (!create || access(candidates[i], W_OK | X_OK) == 0) {
				snprintf(out, cap, "%s", candidates[i]);
				return 0;
			}
		}
	}
	if (!create)
		return -1;

	for (i = 0; i < ARRAY_SIZE(bases); i++) {
		struct stat st;
		if (stat(bases[i], &st) == 0 && S_ISDIR(st.st_mode) &&
		    access(bases[i], W_OK | X_OK) == 0) {
			mode_t old_mask = umask(022);
			int rc = mkdir(candidates[i], 0755);
			umask(old_mask);
			if (rc == 0 || errno == EEXIST) {
				snprintf(out, cap, "%s", candidates[i]);
				return 0;
			}
		}
	}
	return -1;
}

static void register_machine_state(struct nspawn_cfg *cfg, pid_t cpid)
{
	const char *mname = resolve_machine_name(cfg);
	char state_dir[64];
	mode_t old_mask;
	int fd;

	if (!mname || pick_state_dir(state_dir, sizeof(state_dir), true) < 0)
		return;

	snprintf(cfg->pid_file, sizeof(cfg->pid_file), "%s/%s.pid", state_dir, mname);
	old_mask = umask(022);
	fd = open(cfg->pid_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	umask(old_mask);
	if (fd >= 0) {
		char *line = xasprintf("%d %d %s\n", (int)cpid, (int)getpid(), cfg->rootfs);
		full_write(fd, line, strlen(line));
		free(line);
		close(fd);
	} else {
		cfg->pid_file[0] = '\0';
	}
}

static bool pid_is_alive(pid_t pid)
{
	return pid > 1 && (kill(pid, 0) == 0 || errno == EPERM);
}

static bool parse_state_file(const char *path, pid_t *cpid_out, pid_t *sup_out,
			     char *rootfs_out, size_t rcap)
{
	char buf[PATH_MAX + 64];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;
	char *p, *end;
	long cpid, sup = 0;

	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';

	cpid = strtol(buf, &end, 10);
	if (end == buf || cpid <= 1)
		return false;
	p = end;
	while (*p == ' ' || *p == '\t')
		p++;
	if (isdigit((unsigned char)*p)) {
		sup = strtol(p, &end, 10);
		p = end;
		while (*p == ' ' || *p == '\t')
			p++;
	}
	if (rootfs_out && rcap > 0) {
		size_t rlen = strcspn(p, "\r\n");
		if (rlen >= rcap)
			rlen = rcap - 1;
		memcpy(rootfs_out, p, rlen);
		rootfs_out[rlen] = '\0';
	}
	if (!pid_is_alive((pid_t)cpid))
		return false;

	*cpid_out = (pid_t)cpid;
	if (sup_out)
		*sup_out = (pid_t)sup;
	return true;
}

static pid_t find_first_child_pid(pid_t sup_pid)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	pid_t found = -1;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		char stat_path[64], buf[512];
		char *rparen;
		int fd, ppid = 0;
		ssize_t n;
		pid_t pid;

		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		pid = (pid_t)atoi(de->d_name);
		if (pid <= 1 || pid == getpid())
			continue;
		snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", (int)pid);
		fd = open(stat_path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n <= 0)
			continue;
		buf[n] = '\0';
		rparen = strrchr(buf, ')');
		if (!rparen || sscanf(rparen + 2, "%*c %d", &ppid) != 1)
			continue;
		if ((pid_t)ppid == sup_pid) {
			found = pid;
			break;
		}
	}
	closedir(d);
	return found;
}

/* Parse /proc/<pid>/cmdline to check if pid is an nspawn supervisor and extract metadata */
static bool inspect_nspawn_cmdline(pid_t pid, char *name_out, size_t ncap,
				   char *dir_out, size_t dcap)
{
	char path[64], buf[4096];
	const char *args[128];
	int fd, n_args = 0, idx = 0, i;
	ssize_t n, pos = 0;
	const char *machine = NULL, *dir = NULL, *resolved;

	snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';

	while (pos < n && n_args < (int)ARRAY_SIZE(args)) {
		args[n_args++] = buf + pos;
		pos += (ssize_t)strlen(buf + pos) + 1;
	}
	if (n_args == 0)
		return false;

	if (strcmp(bb_basename(args[0]), "nspawn") == 0) {
		idx = 1;
	} else if (n_args >= 2 && strcmp(bb_basename(args[0]), "busybox") == 0 &&
		   strcmp(args[1], "nspawn") == 0) {
		idx = 2;
	} else {
		return false;
	}

	for (i = idx; i < n_args; i++) {
		const char *a = args[i];
		if ((strcmp(a, "--enter") == 0 || strncmp(a, "--enter=", 8) == 0 ||
		     strcmp(a, "--list") == 0)) {
			return false;
		} else if ((strcmp(a, "-M") == 0 || strcmp(a, "--machine") == 0) && i + 1 < n_args) {
			machine = args[++i];
		} else if (strncmp(a, "--machine=", 10) == 0) {
			machine = a + 10;
		} else if ((strcmp(a, "-D") == 0 || strcmp(a, "--directory") == 0) && i + 1 < n_args) {
			dir = args[++i];
		} else if (strncmp(a, "--directory=", 12) == 0) {
			dir = a + 12;
		}
	}

	resolved = (machine && *machine) ? machine : (dir && *dir ? bb_basename(dir) : NULL);
	if (!resolved || !is_valid_machine_name(resolved))
		return false;
	if (name_out && ncap > 0)
		snprintf(name_out, ncap, "%s", resolved);
	if (dir_out && dcap > 0)
		snprintf(dir_out, dcap, "%s", (dir && *dir) ? dir : "-");
	return true;
}

static pid_t find_machine_from_proc(const char *target, pid_t *sup_out)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	pid_t found = -1;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		char mname[128], rdir[PATH_MAX];
		pid_t sup, cpid;

		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		sup = (pid_t)atoi(de->d_name);
		if (sup <= 1 || sup == getpid())
			continue;
		if (!inspect_nspawn_cmdline(sup, mname, sizeof(mname), rdir, sizeof(rdir)))
			continue;
		if (strcmp(mname, target) != 0)
			continue;
		cpid = find_first_child_pid(sup);
		if (pid_is_alive(cpid)) {
			found = cpid;
			if (sup_out)
				*sup_out = sup;
			break;
		}
	}
	closedir(d);
	return found;
}

static pid_t resolve_machine_pid(const char *machine, pid_t *sup_out)
{
	char state_dir[64];
	pid_t cpid = -1, sup = 0;

	if (!is_valid_machine_name(machine))
		return -1;

	if (pick_state_dir(state_dir, sizeof(state_dir), false) == 0) {
		char *pfile = xasprintf("%s/%s.pid", state_dir, machine);
		if (parse_state_file(pfile, &cpid, &sup, NULL, 0)) {
			if (sup_out)
				*sup_out = sup;
			free(pfile);
			return cpid;
		}
		unlink(pfile);
		free(pfile);
	}

	return find_machine_from_proc(machine, sup_out);
}

static int list_machines(void)
{
	char state_dir[64];
	pid_t seen_sups[64];
	int n_seen = 0;
	bool header_printed = false;
	DIR *d;

	if (pick_state_dir(state_dir, sizeof(state_dir), false) == 0) {
		d = opendir(state_dir);
		if (d) {
			struct dirent *de;
			while ((de = readdir(d)) != NULL) {
				size_t len = strlen(de->d_name);
				char mname[128], rdir[PATH_MAX];
				char *pfile;
				pid_t cpid = -1, sup = 0;

				if (len <= 4 || strcmp(de->d_name + len - 4, ".pid") != 0)
					continue;
				if (len - 4 >= sizeof(mname))
					continue;
				memcpy(mname, de->d_name, len - 4);
				mname[len - 4] = '\0';
				pfile = xasprintf("%s/%s", state_dir, de->d_name);
				if (parse_state_file(pfile, &cpid, &sup, rdir, sizeof(rdir))) {
					if (!header_printed) {
						printf("%-20s %-8s %-10s %s\n", "MACHINE", "PID", "SUPERVISOR", "ROOTFS");
						header_printed = true;
					}
					printf("%-20s %-8d %-10d %s\n",
					       mname, (int)cpid, (int)sup, rdir[0] ? rdir : "-");
					if (sup > 0 && n_seen < (int)ARRAY_SIZE(seen_sups))
						seen_sups[n_seen++] = sup;
				}
				free(pfile);
			}
			closedir(d);
		}
	}

	d = opendir("/proc");
	if (d) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			char mname[128], rdir[PATH_MAX];
			pid_t sup, cpid;
			int i;
			bool seen = false;

			if (!isdigit((unsigned char)de->d_name[0]))
				continue;
			sup = (pid_t)atoi(de->d_name);
			for (i = 0; i < n_seen; i++) {
				if (seen_sups[i] == sup) {
					seen = true;
					break;
				}
			}
			if (seen || !inspect_nspawn_cmdline(sup, mname, sizeof(mname), rdir, sizeof(rdir)))
				continue;
			cpid = find_first_child_pid(sup);
			if (!pid_is_alive(cpid))
				continue;
			if (!header_printed) {
				printf("%-20s %-8s %-10s %s\n", "MACHINE", "PID", "SUPERVISOR", "ROOTFS");
				header_printed = true;
			}
			printf("%-20s %-8d %-10d %s\n", mname, (int)cpid, (int)sup, rdir);
		}
		closedir(d);
	}

	if (!header_printed)
		printf("No running containers found.\n");
	return 0;
}

static int enter_container(const struct nspawn_cfg *cfg)
{
	static const struct {
		const char *name;
		int flag;
		bool required_if_diff;
	} enter_ns[] = {
		{ "user",   CLONE_NEWUSER,   true  },
		{ "ipc",    CLONE_NEWIPC,    true  },
		{ "uts",    CLONE_NEWUTS,    true  },
		{ "net",    CLONE_NEWNET,    true  },
		{ "pid",    CLONE_NEWPID,    true  },
		{ "cgroup", CLONE_NEWCGROUP, false },
		{ "mnt",    CLONE_NEWNS,     true  },
	};
	int ns_fds[ARRAY_SIZE(enter_ns)];
	pid_t target_pid;
	char root_path[64];
	int root_fd, i;
	bool entered_pid = false;
	const char *t_home = "/root";
	const char *t_user = "root";

	if (!is_valid_machine_name(cfg->enter_machine))
		bb_error_msg_and_die("invalid machine name '%s'", cfg->enter_machine);

	target_pid = resolve_machine_pid(cfg->enter_machine, NULL);
	if (target_pid <= 1)
		bb_error_msg_and_die("container '%s' is not running", cfg->enter_machine);

	snprintf(root_path, sizeof(root_path), "/proc/%d/root", (int)target_pid);
	root_fd = open(root_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (root_fd < 0)
		bb_perror_msg_and_die("cannot open %s", root_path);

	for (i = 0; i < (int)ARRAY_SIZE(enter_ns); i++) {
		char self_ns[64], tgt_ns[64];
		char self_link[128], tgt_link[128];
		ssize_t sl, tl;

		ns_fds[i] = -1;
		snprintf(self_ns, sizeof(self_ns), "/proc/self/ns/%s", enter_ns[i].name);
		snprintf(tgt_ns, sizeof(tgt_ns), "/proc/%d/ns/%s", (int)target_pid, enter_ns[i].name);

		sl = readlink(self_ns, self_link, sizeof(self_link) - 1);
		tl = readlink(tgt_ns, tgt_link, sizeof(tgt_link) - 1);
		if (sl <= 0 || tl <= 0)
			continue;
		self_link[sl] = '\0';
		tgt_link[tl] = '\0';
		if (strcmp(self_link, tgt_link) == 0)
			continue;

		ns_fds[i] = open(tgt_ns, O_RDONLY | O_CLOEXEC);
		if (ns_fds[i] < 0 && enter_ns[i].required_if_diff) {
			int saved = errno;
			close(root_fd);
			while (--i >= 0) {
				if (ns_fds[i] >= 0)
					close(ns_fds[i]);
			}
			errno = saved;
			bb_perror_msg_and_die("cannot open %s", tgt_ns);
		}
	}

	for (i = 0; i < (int)ARRAY_SIZE(enter_ns); i++) {
		if (ns_fds[i] < 0)
			continue;
		if (setns(ns_fds[i], enter_ns[i].flag) < 0) {
			if (enter_ns[i].required_if_diff) {
				const char *bad_ns = enter_ns[i].name;
				int saved = errno;
				int j;
				close(ns_fds[i]);
				close(root_fd);
				for (j = i + 1; j < (int)ARRAY_SIZE(enter_ns); j++) {
					if (ns_fds[j] >= 0)
						close(ns_fds[j]);
				}
				errno = saved;
				bb_perror_msg_and_die("setns(%s)", bad_ns);
			}
		} else if (enter_ns[i].flag == CLONE_NEWPID) {
			entered_pid = true;
		}
		close(ns_fds[i]);
	}

	xfchdir(root_fd);
	xchroot(".");
	close(root_fd);

	if (entered_pid) {
		pid_t child = fork();
		if (child < 0)
			bb_perror_msg_and_die("fork");
		if (child > 0)
			return wait_child_status(child);
	}

	setup_container_user(cfg, &t_home, &t_user);
	setup_container_env(cfg, t_home, t_user);
	return exec_container_payload(cfg, false);
}

static void setup_container_cgroup(struct nspawn_cfg *cfg)
{
	char *procs_path;
	char pid_str[32];
	int fd;

	if (access("/sys/fs/cgroup/cgroup.procs", W_OK) != 0)
		return;
	snprintf(cfg->cg_dir, sizeof(cfg->cg_dir), "/sys/fs/cgroup/nspawn_%d", (int)getpid());
	if (mkdir(cfg->cg_dir, 0755) < 0 && errno != EEXIST) {
		cfg->cg_dir[0] = '\0';
		return;
	}
	procs_path = xasprintf("%s/cgroup.procs", cfg->cg_dir);
	fd = open(procs_path, O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		int n = snprintf(pid_str, sizeof(pid_str), "%d\n", (int)getpid());
		write(fd, pid_str, (size_t)n);
		close(fd);
	}
	free(procs_path);
}

static void write_proc_file(pid_t cpid, const char *leaf, const char *val)
{
	char *path = xasprintf("/proc/%d/%s", (int)cpid, leaf);
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	if (fd >= 0) {
		write(fd, val, strlen(val));
		close(fd);
	}
	free(path);
}

int nspawn_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int nspawn_main(int argc, char **argv)
{
	struct nspawn_cfg cfg;
	int ch, longidx = 0;
	int ns_flags = SIGCHLD;
	char *stack = NULL;
	pid_t cpid;
	char ready = 'G';
	int exit_rc = 0;
	struct sigaction sa;
	bool use_pty;

	enum {
		OPT_HOSTNAME = 256,
		OPT_ENTER,
		OPT_LIST,
		OPT_PRIV_NET,
		OPT_BIND,
		OPT_BIND_RO,
		OPT_TMPFS,
		OPT_CHOWN
	};

	static const struct option long_opts[] = {
		{ "directory",       required_argument, NULL, 'D' },
		{ "boot",            no_argument,       NULL, 'b' },
		{ "as-pid2",         no_argument,       NULL, 'a' },
		{ "ephemeral",       no_argument,       NULL, 'x' },
		{ "read-only",       no_argument,       NULL, 'r' },
		{ "private-users",   no_argument,       NULL, 'U' },
		{ "private-network", no_argument,       NULL, OPT_PRIV_NET },
		{ "machine",         required_argument, NULL, 'M' },
		{ "hostname",        required_argument, NULL, OPT_HOSTNAME },
		{ "enter",           required_argument, NULL, OPT_ENTER },
		{ "list",            no_argument,       NULL, OPT_LIST },
		{ "user",            required_argument, NULL, 'u' },
		{ "chown",           required_argument, NULL, OPT_CHOWN },
		{ "chdir",           required_argument, NULL, 'C' },
		{ "setenv",          required_argument, NULL, 'E' },
		{ "bind",            required_argument, NULL, OPT_BIND },
		{ "bind-ro",         required_argument, NULL, OPT_BIND_RO },
		{ "tmpfs",           required_argument, NULL, OPT_TMPFS },
		{ "pipe",            no_argument,       NULL, 'P' },
		{ "quiet",           no_argument,       NULL, 'q' },
		{ NULL, 0, NULL, 0 }
	};

	static const int ns_drop_order[] = {
		CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWPID, CLONE_NEWUTS, CLONE_NEWUSER, CLONE_NEWNET, CLONE_NEWNS
	};

	memset(&cfg, 0, sizeof(cfg));
	cfg.pty_master = -1;
	cfg.pty_slave = -1;
	cfg.sync_p2c[0] = cfg.sync_p2c[1] = -1;
	cfg.sync_c2p[0] = cfg.sync_c2p[1] = -1;
	cfg.pipe_io = !isatty(STDIN_FILENO);

	optind = 1;
	while ((ch = getopt_long(argc, argv, "+D:baxrUM:u:C:E:Pq", long_opts, &longidx)) != -1) {
		switch (ch) {
		case 'D': cfg.dir = optarg; break;
		case 'b': cfg.boot = true; break;
		case 'a': cfg.as_pid2 = true; break;
		case 'x': cfg.ephemeral = true; break;
		case 'r': cfg.read_only = true; break;
		case 'U': cfg.private_users = true; break;
		case OPT_PRIV_NET: cfg.private_net = true; break;
		case 'M': cfg.machine = optarg; break;
		case OPT_HOSTNAME: cfg.hostname = optarg; break;
		case OPT_ENTER: cfg.enter_machine = optarg; break;
		case OPT_LIST: cfg.list_only = true; break;
		case 'u': cfg.user_spec = optarg; break;
		case OPT_CHOWN:
			parse_uid_gid(optarg, &cfg.chown_uid, &cfg.chown_gid);
			cfg.has_chown = true;
			break;
		case 'C': cfg.chdir_path = optarg; break;
		case 'E':
			if (cfg.n_envs < MAX_EXTRA_ENVS)
				cfg.envs[cfg.n_envs++] = optarg;
			break;
		case OPT_BIND: add_mount_spec(&cfg, MNT_BIND_RW, optarg); break;
		case OPT_BIND_RO: add_mount_spec(&cfg, MNT_BIND_RO, optarg); break;
		case OPT_TMPFS: add_mount_spec(&cfg, MNT_TMPFS, optarg); break;
		case 'P': cfg.pipe_io = true; break;
		case 'q': cfg.quiet = true; break;
		default: bb_show_usage();
		}
	}

	if (optind < argc) {
		cfg.cmd_argc = argc - optind;
		cfg.cmd_argv = argv + optind;
	}

	if (cfg.list_only)
		return list_machines();

	if (cfg.enter_machine)
		return enter_container(&cfg);

	if (!cfg.dir)
		cfg.dir = ".";

	if (!realpath(cfg.dir, cfg.rootfs))
		bb_perror_msg_and_die("realpath(%s)", cfg.dir);

	if (cfg.ephemeral) {
		char lower[PATH_MAX];
		snprintf(lower, sizeof(lower), "%s", cfg.rootfs);
		snprintf(cfg.stage_dir, sizeof(cfg.stage_dir), "/tmp/.bb_nspawn_%d", (int)getpid());
		if (setup_ephemeral(lower, cfg.stage_dir, cfg.rootfs, sizeof(cfg.rootfs)) < 0)
			bb_perror_msg_and_die("ephemeral overlayfs");
	}

	use_pty = !cfg.pipe_io;
	if (use_pty && openpty(&cfg.pty_master, &cfg.pty_slave, NULL, NULL, NULL) < 0) {
		cfg.pty_master = -1;
		cfg.pty_slave = -1;
		use_pty = false;
	}

	if (pipe2(cfg.sync_p2c, O_CLOEXEC) < 0 || pipe2(cfg.sync_c2p, O_CLOEXEC) < 0) {
		cleanup_stage(&cfg);
		bb_perror_msg_and_die("pipe2");
	}

	g_boot_mode = cfg.boot ? 1 : 0;
	setup_container_cgroup(&cfg);

	/*
	 * Request all desired namespaces directly without gating on /proc/self/ns/,
	 * so in-kernel polyfills (e.g. kroot unshare hooks) are exercised.
	 * Unsupported flags are stripped one by one on EINVAL.
	 */
	ns_flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP;
	if (cfg.private_net)
		ns_flags |= CLONE_NEWNET;
	if (cfg.private_users)
		ns_flags |= CLONE_NEWUSER;

	if (!cfg.private_users) {
		size_t d;
		int urc = unshare(ns_flags);

		for (d = 0; urc < 0 && (errno == EINVAL || errno == ENOSYS) && d < ARRAY_SIZE(ns_drop_order); d++) {
			if (ns_flags & ns_drop_order[d]) {
				ns_flags &= ~ns_drop_order[d];
				urc = ns_flags ? unshare(ns_flags) : 0;
			}
		}
		cpid = fork();
		if (cpid == 0)
			_exit(container_child(&cfg));
		if (cpid < 0) {
			cleanup_stage(&cfg);
			bb_perror_msg_and_die("fork");
		}
	} else {
		size_t d;
		int cflags = SIGCHLD | ns_flags;

		stack = xmalloc(CHILD_STACK_SZ);
		cpid = clone(container_child, stack + CHILD_STACK_SZ, cflags, &cfg);
		for (d = 0; cpid < 0 && errno == EINVAL && d < ARRAY_SIZE(ns_drop_order); d++) {
			if (cflags & ns_drop_order[d]) {
				cflags &= ~ns_drop_order[d];
				cpid = clone(container_child, stack + CHILD_STACK_SZ, cflags, &cfg);
			}
		}
		ns_flags = cflags;
		if (cpid < 0) {
			free(stack);
			cleanup_stage(&cfg);
			bb_perror_msg_and_die("clone");
		}
	}

	close(cfg.sync_p2c[0]);
	close(cfg.sync_c2p[1]);
	if (cfg.pty_slave >= 0) {
		close(cfg.pty_slave);
		cfg.pty_slave = -1;
	}

	read(cfg.sync_c2p[0], &ready, 1);
	close(cfg.sync_c2p[0]);

	if ((ns_flags & CLONE_NEWUSER) && cfg.private_users) {
		char *umap = xasprintf("0 %u 1\n", (unsigned)getuid());
		char *gmap = xasprintf("0 %u 1\n", (unsigned)getgid());
		write_proc_file(cpid, "setgroups", "deny\n");
		write_proc_file(cpid, "uid_map", umap);
		write_proc_file(cpid, "gid_map", gmap);
		free(gmap);
		free(umap);
	}

	g_leader_pid = cpid;
	register_machine_state(&cfg, cpid);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = parent_sighandler;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGWINCH, &sa, NULL);

	write(cfg.sync_p2c[1], &ready, 1);
	close(cfg.sync_p2c[1]);

	if (use_pty && cfg.pty_master >= 0) {
		proxy_pty(cfg.pty_master, cpid);
		close(cfg.pty_master);
		cfg.pty_master = -1;
	}

	exit_rc = wait_child_status(cpid);

	g_leader_pid = 0;
	free(stack);
	cleanup_stage(&cfg);

	for (ch = 0; ch < cfg.n_mounts; ch++) {
		free(cfg.mounts[ch].src);
		free(cfg.mounts[ch].dst);
	}

	return exit_rc;
}
