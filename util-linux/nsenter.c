/* vi: set sw=4 ts=4: */
/*
 * Mini nsenter implementation for busybox.
 *
 * Copyright (C) 2016 by Bartosz Golaszewski <bartekgola@gmail.com>
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
//config:config NSENTER
//config:	bool "nsenter (6.8 kb)"
//config:	default y
//config:	help
//config:	Run program with namespaces of other processes.

//applet:IF_NSENTER(APPLET(nsenter, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_NSENTER) += nsenter.o

//usage:#define nsenter_trivial_usage
//usage:       "[OPTIONS] [PROG ARGS]"
//usage:#define nsenter_full_usage "\n"
//usage:     "\n	-t PID		Target process to get namespaces from"
//usage:     "\n	-M NAME		Target container dynamically by machine name (or 'auto')"
//usage:     "\n	-C NAME		Enter container namespaces, root, wd, and clean env (-M NAME -a -r -w --clean-env)"
//usage:     "\n	-l		List running containers"
//usage:     "\n	-a		Enter all differing namespaces of target process"
//usage:     "\n	-m[FILE]	Enter mount namespace"
//usage:     "\n	-u[FILE]	Enter UTS namespace (hostname etc)"
//usage:     "\n	-i[FILE]	Enter System V IPC namespace"
//usage:     "\n	-n[FILE]	Enter network namespace"
//usage:     "\n	-p[FILE]	Enter pid namespace"
//usage:     "\n	-U[FILE]	Enter user namespace"
//usage:     "\n	-S UID		Set uid in entered namespace"
//usage:     "\n	-G GID		Set gid in entered namespace"
//usage:	IF_LONG_OPTS(
//usage:     "\n	--preserve-credentials	Don't touch uids or gids"
//usage:     "\n	--clean-env	Reset host env and load container PATH/HOME/SHELL dynamically"
//usage:     "\n	--push SRC DST	Copy host file (or '-' stdin) into container DST"
//usage:     "\n	--pull SRC [DST] Copy container SRC to host file (or '-' stdout)"
//usage:     "\n	--rm PATH...	Delete file(s) or directory(s) inside container"
//usage:     "\n	--del PATH...	Alias for --rm"
//usage:     "\n	--mv SRC DST	Move/rename SRC to DST inside container"
//usage:     "\n	--rename SRC DST Alias for --mv"
//usage:	)
//usage:     "\n	-r[DIR]		Set root directory"
//usage:     "\n	-w[DIR]		Set working directory"
//usage:     "\n	-F		Don't fork before exec'ing PROG"

#include <sched.h>
#ifndef CLONE_NEWUTS
# define CLONE_NEWUTS  0x04000000
#endif
#ifndef CLONE_NEWIPC
# define CLONE_NEWIPC  0x08000000
#endif
#ifndef CLONE_NEWUSER
# define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
# define CLONE_NEWPID  0x20000000
#endif
#ifndef CLONE_NEWNET
# define CLONE_NEWNET  0x40000000
#endif

#include "libbb.h"

struct namespace_descr {
	int flag;		/* value passed to setns() */
	char ns_nsfile8[8];	/* "ns/" + namespace file in process' procfs entry */
};

struct namespace_ctx {
	char *path;		/* optional path to a custom ns file */
	int fd;			/* opened namespace file descriptor */
};

enum {
	OPT_user	= 1 << 0,
	OPT_ipc		= 1 << 1,
	OPT_uts		= 1 << 2,
	OPT_network	= 1 << 3,
	OPT_pid		= 1 << 4,
	OPT_mount	= 1 << 5,
	OPT_target	= 1 << 6,
	OPT_setuid	= 1 << 7,
	OPT_setgid	= 1 << 8,
	OPT_root	= 1 << 9,
	OPT_wd		= 1 << 10,
	OPT_nofork	= 1 << 11,
	OPT_all		= 1 << 12,
	OPT_machine	= 1 << 13,
	OPT_container	= 1 << 14,
	OPT_list	= 1 << 15,
	OPT_prescred	= (1 << 16) * ENABLE_LONG_OPTS,
	OPT_cleanenv	= (1 << 17) * ENABLE_LONG_OPTS,
	OPT_push	= (1 << 18) * ENABLE_LONG_OPTS,
	OPT_pull	= (1 << 19) * ENABLE_LONG_OPTS,
	OPT_rm		= (1 << 20) * ENABLE_LONG_OPTS,
	OPT_mv		= (1 << 21) * ENABLE_LONG_OPTS,
};
enum {
	NS_USR_POS = 0,
	NS_IPC_POS,
	NS_UTS_POS,
	NS_NET_POS,
	NS_PID_POS,
	NS_MNT_POS,
	NS_COUNT,
};
/*
 * The order is significant in nsenter.
 * The user namespace comes first, so that it is entered first.
 * This gives an unprivileged user the potential to enter other namespaces.
 */
static const struct namespace_descr ns_list[] ALIGN_INT = {
	{ CLONE_NEWUSER, "ns/user", },
	{ CLONE_NEWIPC,  "ns/ipc",  },
	{ CLONE_NEWUTS,  "ns/uts",  },
	{ CLONE_NEWNET,  "ns/net",  },
	{ CLONE_NEWPID,  "ns/pid",  },
	{ CLONE_NEWNS,   "ns/mnt",  },
};
/*
 * Upstream nsenter doesn't support the short option for --preserve-credentials / --clean-env
 * "+": stop on first non-option
 */
static const char opt_str[] ALIGN1 = "+""U::i::u::n::p::m::""t:+S:+G:+r::w::FaM:C:l";

#if ENABLE_LONG_OPTS
static const char nsenter_longopts[] ALIGN1 =
	"user\0"			Optional_argument	"U"
	"ipc\0"				Optional_argument	"i"
	"uts\0"				Optional_argument	"u"
	"net\0"				Optional_argument	"n"
	"pid\0"				Optional_argument	"p"
	"mount\0"			Optional_argument	"m"
	"target\0"			Required_argument	"t"
	"setuid\0"			Required_argument	"S"
	"setgid\0"			Required_argument	"G"
	"root\0"			Optional_argument	"r"
	"wd\0"				Optional_argument	"w"
	"no-fork\0"			No_argument		"F"
	"all\0"				No_argument		"a"
	"machine\0"			Required_argument	"M"
	"container\0"			Required_argument	"C"
	"list\0"			No_argument		"l"
	"preserve-credentials\0"	No_argument		"\xff"
	"clean-env\0"			No_argument		"\xfe"
	"push\0"			No_argument		"\xfd"
	"pull\0"			No_argument		"\xfc"
	"rm\0"				No_argument		"\xfb"
	"del\0"				No_argument		"\xfb"
	"mv\0"				No_argument		"\xfa"
	"rename\0"			No_argument		"\xfa"
	;
#endif

/*
 * Open a file and return the new descriptor. If a full path is provided in
 * fs_path, then the file to which it points is opened. Otherwise (fd_path is
 * NULL) the routine builds a path to a procfs file using the following
 * template: '/proc/<target_pid>/<target_file>'.
 */
static int open_by_path_or_target(const char *path,
				  pid_t target_pid, const char *target_file)
{
	char proc_path_buf[sizeof("/proc/%u/1234567890") + sizeof(int)*3];

	if (!path) {
		if (target_pid == 0) {
			/* Example:
			 * "nsenter -p PROG" - neither -pFILE nor -tPID given.
			 */
			bb_show_usage();
		}
		snprintf(proc_path_buf, sizeof(proc_path_buf),
			 "/proc/%u/%s", (unsigned)target_pid, target_file);
		path = proc_path_buf;
	}

	return xopen(path, O_RDONLY);
}

static int ns_differs_from_self(pid_t target_pid, const char *ns_nsfile)
{
	char self_path[64], tgt_path[64], self_link[128], tgt_link[128];
	ssize_t sl, tl;

	if (target_pid <= 0)
		return 0;
	snprintf(self_path, sizeof(self_path), "/proc/self/%s", ns_nsfile);
	snprintf(tgt_path, sizeof(tgt_path), "/proc/%u/%s", (unsigned)target_pid, ns_nsfile);
	sl = readlink(self_path, self_link, sizeof(self_link) - 1);
	tl = readlink(tgt_path, tgt_link, sizeof(tgt_link) - 1);
	if (sl <= 0 || tl <= 0)
		return 0;
	self_link[sl] = '\0';
	tgt_link[tl] = '\0';
	return strcmp(self_link, tgt_link) != 0;
}

int nsenter_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int nsenter_main(int argc UNUSED_PARAM, char **argv)
{
	int i;
	unsigned int opts;
	const char *root_dir_str = NULL;
	const char *wd_str = NULL;
	const char *machine_name = NULL;
	const char *container_name = NULL;
	struct namespace_ctx ns_ctx_list[NS_COUNT];
	int setgroups_failed;
	int root_fd, wd_fd;
	int target_pid = 0;
	int uid = 0;
	int gid = 0;
	int host_xfer_fd = -1;
	char *pid1_path = NULL, *pid1_container = NULL, *pid1_lang = NULL, *pid1_tz = NULL;

	memset(ns_ctx_list, 0, sizeof(ns_ctx_list));

	opts = getopt32long(argv, opt_str, nsenter_longopts,
			&ns_ctx_list[NS_USR_POS].path,
			&ns_ctx_list[NS_IPC_POS].path,
			&ns_ctx_list[NS_UTS_POS].path,
			&ns_ctx_list[NS_NET_POS].path,
			&ns_ctx_list[NS_PID_POS].path,
			&ns_ctx_list[NS_MNT_POS].path,
			&target_pid, &uid, &gid,
			&root_dir_str, &wd_str,
			&machine_name, &container_name
	);
	argv += optind;

	if (opts & OPT_list)
		return bb_list_containers();

	if ((!!(opts & OPT_push) + !!(opts & OPT_pull) + !!(opts & OPT_rm) + !!(opts & OPT_mv)) > 1)
		bb_error_msg_and_die("--push, --pull, --rm/--del, and --mv/--rename are mutually exclusive");

	if (opts & OPT_push) {
		if (!argv[0] || !argv[1])
			bb_show_usage();
		host_xfer_fd = (strcmp(argv[0], "-") == 0)
			? STDIN_FILENO
			: xopen(argv[0], O_RDONLY);
	} else if (opts & OPT_pull) {
		const char *hdst;
		if (!argv[0])
			bb_show_usage();
		hdst = argv[1] ? argv[1] : "-";
		host_xfer_fd = (strcmp(hdst, "-") == 0)
			? STDOUT_FILENO
			: xopen3(hdst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	} else if (opts & OPT_rm) {
		if (!argv[0])
			bb_show_usage();
	} else if (opts & OPT_mv) {
		if (!argv[0] || !argv[1])
			bb_show_usage();
	}

	if (opts & OPT_container) {
		if (!machine_name)
			machine_name = container_name;
		opts |= OPT_all | OPT_root | OPT_wd | OPT_cleanenv;
	}

	if (machine_name) {
		if (target_pid == 0) {
			target_pid = bb_resolve_container_pid(machine_name, NULL);
			if (target_pid <= 1)
				bb_error_msg_and_die("container '%s' is not running", machine_name);
		}
		if (!(opts & ((1 << NS_COUNT) - 1)))
			opts |= OPT_all;
	}

	if (opts & OPT_all) {
		if (target_pid == 0)
			bb_show_usage();
		for (i = 0; i < NS_COUNT; i++) {
			if (ns_differs_from_self(target_pid, ns_list[i].ns_nsfile8))
				opts |= (1 << i);
		}
	}

	if (!(opts & (OPT_push | OPT_pull | OPT_rm | OPT_mv)) && (opts & OPT_cleanenv)) {
		pid1_path = bb_read_proc_env_var(target_pid, "PATH");
		pid1_container = bb_read_proc_env_var(target_pid, "container");
		pid1_lang = bb_read_proc_env_var(target_pid, "LANG");
		pid1_tz = bb_read_proc_env_var(target_pid, "TZ");
	}

	root_fd = wd_fd = -1;
	if (opts & OPT_root)
		root_fd = open_by_path_or_target(root_dir_str,
						 target_pid, "root");
	if (opts & OPT_wd)
		wd_fd = open_by_path_or_target(wd_str, target_pid, "cwd");

	for (i = 0; i < NS_COUNT; i++) {
		const struct namespace_descr *ns = &ns_list[i];
		struct namespace_ctx *ns_ctx = &ns_ctx_list[i];

		ns_ctx->fd = -1;
		if (opts & (1 << i))
			ns_ctx->fd = open_by_path_or_target(ns_ctx->path,
					target_pid, ns->ns_nsfile8);
	}

	/*
	 * Entering the user namespace without --preserve-credentials implies
	 * --setuid & --setgid and clearing root's groups.
	 */
	setgroups_failed = 0;
	if ((opts & OPT_user) && !(opts & OPT_prescred)) {
		opts |= (OPT_setuid | OPT_setgid);
		/*
		 * We call setgroups() before and after setns() and only
		 * bail-out if it fails twice.
		 */
		setgroups_failed = (setgroups(0, NULL) < 0);
	}

	for (i = 0; i < NS_COUNT; i++) {
		const struct namespace_descr *ns = &ns_list[i];
		struct namespace_ctx *ns_ctx = &ns_ctx_list[i];

		if (ns_ctx->fd < 0)
			continue;
		if (setns(ns_ctx->fd, ns->flag)) {
			bb_perror_msg_and_die(
				"setns(): can't reassociate to namespace '%s'",
				ns->ns_nsfile8 + 3 /* skip over "ns/" */
			);
		}
		close(ns_ctx->fd); /* should close fds, to not confuse exec'ed PROG */
		/*ns_ctx->fd = -1;*/
	}

	if (root_fd >= 0) {
		if (wd_fd < 0) {
			/*
			 * Save the current working directory if we're not
			 * changing it.
			 */
			wd_fd = xopen(".", O_RDONLY);
		}
		xfchdir(root_fd);
		xchroot(".");
		close(root_fd);
		/*root_fd = -1;*/
	}

	if (wd_fd >= 0) {
		xfchdir(wd_fd);
		close(wd_fd);
		/*wd_fd = -1;*/
	}

	/*
	 * Entering the pid namespace implies forking unless it's been
	 * explicitly requested by the user not to.
	 * Use xfork() when mutating heap/environ under --clean-env.
	 */
	if (!(opts & (OPT_push | OPT_pull | OPT_rm | OPT_mv)) && !(opts & OPT_nofork) && (opts & OPT_pid)) {
		pid_t pid = (opts & OPT_cleanenv) ? xfork() : xvfork();
		if (pid > 0) {
			/* Parent */
			int exit_status = wait_for_exitstatus(pid);
			free(pid1_path);
			free(pid1_container);
			free(pid1_lang);
			free(pid1_tz);
			if (WIFSIGNALED(exit_status))
				kill_myself_with_sig(WTERMSIG(exit_status));
			return WEXITSTATUS(exit_status);
		}
		/* Child continues */
	}

	if (opts & OPT_setgid) {
		if (setgroups(0, NULL) < 0 && setgroups_failed)
			bb_simple_perror_msg_and_die("setgroups");
		xsetgid(gid);
	}
	if (opts & OPT_setuid)
		xsetuid(uid);

	if (!(opts & (OPT_push | OPT_pull | OPT_rm | OPT_mv)) && (opts & OPT_cleanenv)) {
		bb_container_clean_env((uid_t)uid, pid1_path, pid1_container,
				       pid1_lang, pid1_tz,
				       ((opts & OPT_wd) && !wd_str));
		free(pid1_path);
		free(pid1_container);
		free(pid1_lang);
		free(pid1_tz);
	}

	if (opts & (OPT_push | OPT_pull | OPT_rm | OPT_mv)) {
		int rc = 0;
		if (opts & OPT_push) {
			struct stat st;
			char *dst_alloc = NULL;
			const char *dst_path = argv[1];
			int cfd;
			if (stat(dst_path, &st) == 0 && S_ISDIR(st.st_mode)) {
				const char *base = (strcmp(argv[0], "-") == 0) ? "stdin" : bb_basename(argv[0]);
				dst_alloc = xasprintf("%s/%s", dst_path, base);
				dst_path = dst_alloc;
			}
			cfd = xopen3(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			if (bb_copyfd_eof(host_xfer_fd, cfd) < 0)
				rc = 1;
			close(cfd);
			if (host_xfer_fd != STDIN_FILENO)
				close(host_xfer_fd);
			free(dst_alloc);
		} else if (opts & OPT_pull) {
			int cfd = xopen(argv[0], O_RDONLY);
			if (bb_copyfd_eof(cfd, host_xfer_fd) < 0)
				rc = 1;
			close(cfd);
			if (host_xfer_fd != STDOUT_FILENO)
				close(host_xfer_fd);
		} else if (opts & OPT_rm) {
			int idx;
			for (idx = 0; argv[idx]; idx++) {
				if (remove_file(argv[idx], FILEUTILS_RECUR | FILEUTILS_FORCE) < 0)
					rc = 1;
			}
		} else if (opts & OPT_mv) {
			struct stat st;
			char *dst_alloc = NULL;
			const char *dst_path = argv[1];
			if (stat(dst_path, &st) == 0 && S_ISDIR(st.st_mode)) {
				dst_alloc = xasprintf("%s/%s", dst_path, bb_basename(argv[0]));
				dst_path = dst_alloc;
			}
			if (rename(argv[0], dst_path) < 0) {
				if (errno == EXDEV) {
					int sfd = xopen(argv[0], O_RDONLY);
					int dfd = xopen3(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
					if (bb_copyfd_eof(sfd, dfd) < 0 || unlink(argv[0]) < 0)
						rc = 1;
					close(sfd);
					close(dfd);
				} else {
					bb_perror_msg("rename(%s, %s)", argv[0], dst_path);
					rc = 1;
				}
			}
			free(dst_alloc);
		}
		free(pid1_path);
		free(pid1_container);
		free(pid1_lang);
		free(pid1_tz);
		return rc;
	}

	exec_prog_or_SHELL(argv);
}
