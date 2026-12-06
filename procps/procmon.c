/* vi: set sw=4 ts=4: */
/*
 * procmon - Plug-and-play Netlink Process Event Monitor & OOM Immunity Daemon
 *
 * Subscribes to NETLINK_CONNECTOR (CN_IDX_PROC / CN_VAL_PROC) for real-time
 * kernel / kroot PROC_EVENT_FORK and PROC_EVENT_EXEC notifications, plus an
 * initial /proc scan on startup. Designed to absorb static shell OOM scripts
 * (e.g. oom_protect.sh) by dynamically granting oom_score_adj immunity the
 * instant target daemons or nspawn containers spawn or exec.
 *
 * Licensed under GPLv2 or later.
 */

//config:config PROCMON
//config:	bool "procmon (Netlink proc-events monitor & OOM immunity daemon)"
//config:	default y
//config:	help
//config:	  Monitors NETLINK_CONNECTOR (cn_proc) for fork/exec/exit process
//config:	  events, dynamically applies /proc/<pid>/oom_score_adj immunity to
//config:	  matched processes (-p) and busybox nspawn containers (-C), and
//config:	  optionally invokes hook commands on matching events.

//applet:IF_PROCMON(APPLET(procmon, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_PROCMON) += procmon.o

//usage:#define procmon_trivial_usage
//usage:       "[-1eCjq] [-p NAMES] [-k NAMES] [-P PARENTS] [-O SCORE] [-b KB] [PROG ARGS...]"
//usage:#define procmon_full_usage "\n\n"
//usage:       "Monitor netlink process events, grant OOM immunity, and kill rogue execs.\n"
//usage:     "\nOptions:"
//usage:     "\n	-p NAMES	Comma-separated (or repeatable) process/applet names to protect"
//usage:     "\n	-k NAMES	Comma-separated denied child names to SIGKILL (RCE watchdog)"
//usage:     "\n	-P PARENTS	Restrict -k kills to children of these parent comm names"
//usage:     "\n	-C		Auto-protect busybox nspawn supervisors & container PID 1"
//usage:     "\n	-O SCORE	Write SCORE to /proc/<pid>/oom_score_adj (default -1000)"
//usage:     "\n	-e		Also print/emit PROC_EVENT_EXIT events"
//usage:     "\n	-1		Perform initial /proc scan, apply -O, and exit"
//usage:     "\n	-j		Output one JSON object per line"
//usage:     "\n	-q		Quiet (suppress stdout event logging)"
//usage:     "\n	-b KB		Netlink socket receive buffer size in KiB"
//usage:     "\n"
//usage:     "\nHook:"
//usage:     "\n	If PROG [ARGS...] is given, runs it per matched event with:"
//usage:     "\n	PROCMON_EVENT, PROCMON_PID, PROCMON_TGID, PROCMON_PPID, PROCMON_COMM"

#include "libbb.h"

#include <dirent.h>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define MAX_PROCMON_NAMES 64

struct procmon_cfg {
	const char *names[MAX_PROCMON_NAMES];
	int num_names;
	const char *kill_names[MAX_PROCMON_NAMES];
	int num_kill;
	const char *parent_names[MAX_PROCMON_NAMES];
	int num_parents;
	int oom_score;
	smallint apply_oom;
	smallint protect_containers;
	smallint show_exit;
	smallint one_shot;
	smallint json_out;
	smallint quiet;
	int rcvbuf_kb;
	char **hook_argv;
};

static volatile smallint g_stop;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void add_name_list(const char **dst, int *cnt, char *arg, const char *flag)
{
	char *tok;
	char *save = NULL;

	for (tok = strtok_r(arg, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		if (!tok[0])
			continue;
		if (*cnt >= MAX_PROCMON_NAMES)
			bb_error_msg_and_die("procmon: too many %s names (max %d)", flag, MAX_PROCMON_NAMES);
		dst[(*cnt)++] = tok;
	}
}

/*
 * Read /proc/<pid>/comm (falling back to /proc/<pid>/cmdline argv[0] basename),
 * and when the binary is busybox, also extract argv[1] (the applet name, e.g.
 * "ipmon" or "nspawn") so `-p ipmon` and `-C` match busybox applets directly.
 */
static int read_proc_identity(pid_t pid, char *comm, size_t comm_sz,
			      char *applet, size_t app_sz)
{
	char path[64];
	char buf[512];
	ssize_t n;
	int fd;

	comm[0] = '\0';
	applet[0] = '\0';

	snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		n = safe_read(fd, comm, comm_sz - 1);
		close(fd);
		if (n > 0) {
			comm[n] = '\0';
			comm[strcspn(comm, "\r\n")] = '\0';
		}
	}

	snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		n = safe_read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n > 0) {
			buf[n] = '\0';
			if (!comm[0]) {
				const char *base = bb_basename(buf);
				snprintf(comm, comm_sz, "%.*s", (int)(comm_sz - 1), base);
			}
			if (strcmp(comm, "busybox") == 0) {
				size_t len0 = strlen(buf);
				if ((ssize_t)(len0 + 1) < n) {
					const char *arg1 = bb_basename(buf + len0 + 1);
					snprintf(applet, app_sz, "%.*s", (int)(app_sz - 1), arg1);
				}
			}
		}
	}

	return comm[0] ? 0 : -1;
}

static int match_name_list(const char *const *list, int cnt,
			   const char *comm, const char *applet)
{
	int i;

	for (i = 0; i < cnt; i++) {
		const char *pat = list[i];
		if (comm[0] && strcmp(comm, pat) == 0)
			return 1;
		if (applet[0] && strcmp(applet, pat) == 0)
			return 1;
	}
	return 0;
}

static pid_t read_ppid_from_proc(pid_t pid)
{
	char path[64], buf[512];
	char *line;
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	n = safe_read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';

	line = strstr(buf, "\nPPid:");
	if (!line && strncmp(buf, "PPid:", 5) == 0)
		line = buf;
	else if (line)
		line++;
	if (!line)
		return 0;
	return (pid_t)strtol(line + 5, NULL, 10);
}

/*
 * Check if pid is an nspawn supervisor (busybox nspawn ...) or a container PID 1
 * registered under /sys/fs/cgroup/nspawn_<spid>/init.scope/cgroup.procs.
 */
static int is_nspawn_pid(pid_t pid, const char *comm, const char *applet,
			 pid_t *out_child_pid)
{
	char path[128];
	char buf[64];
	int fd;
	ssize_t n;

	if (out_child_pid)
		*out_child_pid = 0;

	if (strcmp(comm, "busybox") == 0 && strcmp(applet, "nspawn") == 0) {
		if (out_child_pid) {
			snprintf(path, sizeof(path),
				 "/sys/fs/cgroup/nspawn_%d/init.scope/cgroup.procs", (int)pid);
			fd = open(path, O_RDONLY);
			if (fd >= 0) {
				n = safe_read(fd, buf, sizeof(buf) - 1);
				close(fd);
				if (n > 0) {
					buf[n] = '\0';
					*out_child_pid = (pid_t)atoi(buf);
				}
			}
		}
		return 1;
	}
	return 0;
}

static int apply_oom_score(pid_t pid, int score)
{
	char path[64];
	char val[32];
	int fd;
	int len;
	ssize_t wr;

	snprintf(path, sizeof(path), "/proc/%d/oom_score_adj", (int)pid);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -1;

	len = snprintf(val, sizeof(val), "%d\n", score);
	wr = full_write(fd, val, (size_t)len);
	close(fd);
	return (wr == len) ? 0 : -1;
}

static void emit_event(const struct procmon_cfg *cfg, const char *ev,
		       pid_t pid, pid_t tgid, pid_t ppid,
		       const char *comm, int oom_applied)
{
	if (!cfg->quiet) {
		if (cfg->json_out) {
			printf("{\"event\":\"%s\",\"pid\":%d,\"tgid\":%d,\"ppid\":%d,\"comm\":\"%s\",\"oom_score_adj\":%d}\n",
			       ev, (int)pid, (int)tgid, (int)ppid, comm[0] ? comm : "",
			       oom_applied ? cfg->oom_score : 0);
		} else if (oom_applied) {
			printf("%s (pid=%d, ev=%s): oom_score_adj=%d\n",
			       comm[0] ? comm : "proc", (int)pid, ev, cfg->oom_score);
		} else {
			printf("%s pid=%d tgid=%d ppid=%d comm=%s\n",
			       ev, (int)pid, (int)tgid, (int)ppid, comm[0] ? comm : "-");
		}
		fflush(stdout);
	}

	if (cfg->hook_argv && cfg->hook_argv[0]) {
		pid_t cpid = fork();
		if (cpid == 0) {
			char b_pid[16], b_tgid[16], b_ppid[16];
			snprintf(b_pid, sizeof(b_pid), "%d", (int)pid);
			snprintf(b_tgid, sizeof(b_tgid), "%d", (int)tgid);
			snprintf(b_ppid, sizeof(b_ppid), "%d", (int)ppid);
			setenv("PROCMON_EVENT", ev, 1);
			setenv("PROCMON_PID",   b_pid, 1);
			setenv("PROCMON_TGID",  b_tgid, 1);
			setenv("PROCMON_PPID",  b_ppid, 1);
			setenv("PROCMON_COMM",  comm, 1);
			execvp(cfg->hook_argv[0], cfg->hook_argv);
			_exit(127);
		} else if (cpid > 0) {
			int st;
			waitpid(cpid, &st, 0);
		}
	}
}

static void process_pid(const struct procmon_cfg *cfg, const char *ev,
			pid_t pid, pid_t tgid, pid_t ppid)
{
	char comm[64];
	char applet[64];
	pid_t child_pid = 0;
	int matched = 0;
	int is_cont = 0;

	if (pid <= 1)
		return;

	if (read_proc_identity(pid, comm, sizeof(comm), applet, sizeof(applet)) < 0)
		return;

	/* RCE watchdog: immediately SIGKILL disallowed child processes */
	if (cfg->num_kill > 0 && match_name_list(cfg->kill_names, cfg->num_kill, comm, applet)) {
		pid_t real_ppid = (ppid > 0) ? ppid : read_ppid_from_proc(pid);
		int should_kill = 1;

		if (cfg->num_parents > 0) {
			char pcomm[64], papplet[64];
			pcomm[0] = '\0';
			papplet[0] = '\0';
			if (real_ppid > 1)
				read_proc_identity(real_ppid, pcomm, sizeof(pcomm), papplet, sizeof(papplet));
			should_kill = match_name_list(cfg->parent_names, cfg->num_parents, pcomm, papplet);
		}
		if (should_kill) {
			kill(pid, SIGKILL);
			emit_event(cfg, "KILL", pid, tgid, real_ppid,
				   applet[0] ? applet : comm, 0);
			return;
		}
	}

	if (cfg->protect_containers && is_nspawn_pid(pid, comm, applet, &child_pid)) {
		is_cont = 1;
		matched = 1;
	} else if (cfg->num_names == 0 && !cfg->protect_containers && cfg->num_kill == 0) {
		matched = 1;
	} else if (match_name_list(cfg->names, cfg->num_names, comm, applet)) {
		matched = 1;
	}

	if (!matched)
		return;

	if (cfg->apply_oom) {
		const char *label = is_cont ? "supervisor:nspawn"
					    : (applet[0] ? applet : comm);
		if (apply_oom_score(pid, cfg->oom_score) == 0)
			emit_event(cfg, ev, pid, tgid, ppid, label, 1);
		if (child_pid > 1 && apply_oom_score(child_pid, cfg->oom_score) == 0)
			emit_event(cfg, ev, child_pid, child_pid, pid, "container:nspawn", 1);
	} else {
		emit_event(cfg, ev, pid, tgid, ppid, applet[0] ? applet : comm, 0);
	}
}

/*
 * Scan all currently running /proc/<pid> entries and any active nspawn cgroups.
 */
static void scan_existing_procs(const struct procmon_cfg *cfg)
{
	DIR *d = opendir("/proc");
	struct dirent *de;

	if (!d)
		return;

	while ((de = readdir(d)) != NULL) {
		char *end = NULL;
		long p = strtol(de->d_name, &end, 10);
		if (!de->d_name[0] || !end || *end != '\0' || p <= 1)
			continue;
		process_pid(cfg, "SCAN", (pid_t)p, (pid_t)p, 0);
	}
	closedir(d);

	/* Also catch container PID 1s directly from cgroup2 if already running */
	if (cfg->protect_containers && cfg->apply_oom) {
		DIR *cg = opendir("/sys/fs/cgroup");
		if (cg) {
			while ((de = readdir(cg)) != NULL) {
				char pfile[320];
				char buf[64];
				int fd;
				ssize_t n;
				if (strncmp(de->d_name, "nspawn_", 7) != 0)
					continue;
				snprintf(pfile, sizeof(pfile),
					 "/sys/fs/cgroup/%s/init.scope/cgroup.procs", de->d_name);
				fd = open(pfile, O_RDONLY);
				if (fd >= 0) {
					n = safe_read(fd, buf, sizeof(buf) - 1);
					close(fd);
					if (n > 0) {
						pid_t cpid;
						buf[n] = '\0';
						cpid = (pid_t)atoi(buf);
						if (cpid > 1 && apply_oom_score(cpid, cfg->oom_score) == 0)
							emit_event(cfg, "SCAN", cpid, cpid, 0, "container:nspawn", 1);
					}
				}
			}
			closedir(cg);
		}
	}
}

static int subscribe_proc_events(int nl_sock, int enable)
{
	struct __attribute__((aligned(NLMSG_ALIGNTO))) {
		struct nlmsghdr nl_hdr;
		struct cn_msg cn_msg;
		enum proc_cn_mcast_op cn_mcast;
	} msg;

	memset(&msg, 0, sizeof(msg));
	msg.nl_hdr.nlmsg_len = sizeof(msg);
	msg.nl_hdr.nlmsg_pid = (uint32_t)getpid();
	msg.nl_hdr.nlmsg_type = NLMSG_DONE;

	msg.cn_msg.id.idx = CN_IDX_PROC;
	msg.cn_msg.id.val = CN_VAL_PROC;
	msg.cn_msg.len = sizeof(enum proc_cn_mcast_op);

	msg.cn_mcast = enable ? PROC_CN_MCAST_LISTEN : PROC_CN_MCAST_IGNORE;

	if (send(nl_sock, &msg, sizeof(msg), 0) < 0)
		return -1;
	return 0;
}

int procmon_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int procmon_main(int argc, char **argv)
{
	struct procmon_cfg cfg;
	struct sockaddr_nl sa;
	int nl_sock = -1;
	int opt;
	char buf[8192];

	memset(&cfg, 0, sizeof(cfg));
	cfg.oom_score = -1000;

	while ((opt = getopt(argc, argv, "+1eCjqb:p:k:P:O:")) != -1) {
		switch (opt) {
		case '1':
			cfg.one_shot = 1;
			break;
		case 'e':
			cfg.show_exit = 1;
			break;
		case 'C':
			cfg.protect_containers = 1;
			cfg.apply_oom = 1;
			break;
		case 'j':
			cfg.json_out = 1;
			break;
		case 'q':
			cfg.quiet = 1;
			break;
		case 'b':
			cfg.rcvbuf_kb = xatoi_positive(optarg);
			break;
		case 'p':
			add_name_list(cfg.names, &cfg.num_names, optarg, "-p");
			cfg.apply_oom = 1;
			break;
		case 'k':
			add_name_list(cfg.kill_names, &cfg.num_kill, optarg, "-k");
			break;
		case 'P':
			add_name_list(cfg.parent_names, &cfg.num_parents, optarg, "-P");
			break;
		case 'O':
			cfg.oom_score = xatoi_range(optarg, -1000, 1000);
			cfg.apply_oom = 1;
			break;
		default:
			bb_show_usage();
		}
	}

	if (optind < argc)
		cfg.hook_argv = &argv[optind];

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	/* Apply immediately to all currently running matching processes/containers */
	scan_existing_procs(&cfg);
	if (cfg.one_shot)
		return EXIT_SUCCESS;

	nl_sock = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
	if (nl_sock < 0)
		bb_perror_msg_and_die("procmon: socket(NETLINK_CONNECTOR)");

	if (cfg.rcvbuf_kb > 0) {
		int sz = cfg.rcvbuf_kb * 1024;
		setsockopt(nl_sock, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	}

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = CN_IDX_PROC;
	sa.nl_pid = (uint32_t)getpid();

	if (bind(nl_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(nl_sock);
		bb_perror_msg_and_die("procmon: bind(NETLINK_CONNECTOR)");
	}

	if (subscribe_proc_events(nl_sock, 1) < 0) {
		close(nl_sock);
		bb_perror_msg_and_die("procmon: PROC_CN_MCAST_LISTEN");
	}

	while (!g_stop) {
		ssize_t len = recv(nl_sock, buf, sizeof(buf), 0);
		struct nlmsghdr *nlh;

		if (len < 0) {
			if (errno == EINTR)
				continue;
			if (errno == ENOBUFS) {
				/* Ring overflow: re-scan /proc so no new daemon is missed */
				scan_existing_procs(&cfg);
				continue;
			}
			break;
		}

		for (nlh = (struct nlmsghdr *)buf;
		     NLMSG_OK(nlh, (unsigned int)len);
		     nlh = NLMSG_NEXT(nlh, len)) {
			struct cn_msg *cn;
			struct proc_event *ev;

			if (nlh->nlmsg_type == NLMSG_NOOP)
				continue;
			if (nlh->nlmsg_type == NLMSG_ERROR || nlh->nlmsg_type == NLMSG_OVERRUN)
				break;
			if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*cn)))
				continue;

			cn = (struct cn_msg *)NLMSG_DATA(nlh);
			if (cn->id.idx != CN_IDX_PROC || cn->id.val != CN_VAL_PROC)
				continue;
			if (cn->len < offsetof(struct proc_event, event_data))
				continue;

			ev = (struct proc_event *)cn->data;
			switch (ev->what) {
			case PROC_EVENT_FORK:
				if (cn->len < offsetof(struct proc_event, event_data) + sizeof(ev->event_data.fork))
					break;
				process_pid(&cfg, "FORK",
					    ev->event_data.fork.child_pid,
					    ev->event_data.fork.child_tgid,
					    ev->event_data.fork.parent_pid);
				break;
			case PROC_EVENT_EXEC:
				if (cn->len < offsetof(struct proc_event, event_data) + sizeof(ev->event_data.exec))
					break;
				process_pid(&cfg, "EXEC",
					    ev->event_data.exec.process_pid,
					    ev->event_data.exec.process_tgid,
					    0);
				break;
			case PROC_EVENT_EXIT:
				if (cn->len < offsetof(struct proc_event, event_data) + sizeof(ev->event_data.exit))
					break;
				if (cfg.show_exit)
					emit_event(&cfg, "EXIT",
						   ev->event_data.exit.process_pid,
						   ev->event_data.exit.process_tgid,
						   0, "", 0);
				break;
			default:
				break;
			}
		}
	}

	subscribe_proc_events(nl_sock, 0);
	close(nl_sock);
	return EXIT_SUCCESS;
}
