/* vi: set sw=4 ts=4: */
/*
 * Native run-as applet for Android
 *
 * Looks up an installed Android package in /data/system/packages.list,
 * validates ownership and permissions, drops credentials to the package's
 * multi-user UID/GID and supplementary groups, enters its private data
 * directory, optionally transitions SELinux context, and executes a shell
 * or command.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config RUN_AS
//config:	bool "run-as (Android package UID/context execution)"
//config:	default y
//config:	help
//config:	  Execute commands or an interactive shell under an Android
//config:	  application's UID, supplementary GIDs, and private data directory.

//applet:IF_RUN_AS(APPLET_ODDNAME(run-as, run_as, BB_DIR_USR_BIN, BB_SUID_MAYBE, run_as))

//kbuild:lib-$(CONFIG_RUN_AS) += run_as.o

//usage:#define run_as_trivial_usage
//usage:       "[-u N] [-z] [-Z CTX] [-d] [-E] [-s SHELL] PACKAGE [COMMAND [ARGS...]]"
//usage:#define run_as_full_usage "\n\n"
//usage:       "Execute a command or shell in an Android application's UID/data context\n"
//usage:     "\n	-u, --user N		Target Android user/profile ID (default: 0)"
//usage:     "\n	-z, --secontext		Transition to package's live/runas_app SELinux context"
//usage:     "\n	-Z, --context CTX	Transition to explicit SELinux context string"
//usage:     "\n	-d, --debuggable	Strictly require debuggable=1 (even when run as root)"
//usage:     "\n	-E, --preserve-env	Preserve caller HOME instead of setting package data dir"
//usage:     "\n	-s, --shell SHELL	Shell to run when COMMAND is omitted (default: /system/bin/sh)"

#include "libbb.h"
#include "bb_android.h"
#include <dirent.h>
#include <grp.h>

#define ANDROID_PACKAGES_LIST "/data/system/packages.list"
#define AID_APP_START         10000U
#define AID_USER_OFFSET       100000U
#define MAX_PACKAGE_GIDS      64

struct pkg_info {
	uid_t app_id;
	int debuggable;
	char *data_dir;
	char *seinfo;
	gid_t gids[MAX_PACKAGE_GIDS];
	size_t ngids;
};

static void free_pkg_info(struct pkg_info *info)
{
	if (!info)
		return;
	free(info->data_dir);
	free(info->seinfo);
	info->data_dir = NULL;
	info->seinfo = NULL;
}

/*
 * Validate Android package name syntax strictly to block path traversal
 * and malformed /data/system/packages.list queries.
 */
static int is_valid_package_name(const char *pkg)
{
	size_t len;
	int has_dot = 0;
	const char *p;

	if (!pkg || !pkg[0])
		return 0;

	len = strlen(pkg);
	if (len >= 256 || pkg[0] == '.' || pkg[len - 1] == '.')
		return 0;

	if (strstr(pkg, "..") != NULL)
		return 0;

	for (p = pkg; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == '.') {
			has_dot = 1;
		} else if (!((c >= 'a' && c <= 'z') ||
		             (c >= 'A' && c <= 'Z') ||
		             (c >= '0' && c <= '9') ||
		             c == '_')) {
			return 0;
		}
	}

	return has_dot;
}

/* Parse an unsigned decimal ID with strict full-token validation */
static int parse_uint_strict(const char *s, unsigned long *out, unsigned long max_val)
{
	char *end = NULL;
	unsigned long val;

	if (!s || s[0] < '0' || s[0] > '9')
		return -1;

	errno = 0;
	val = strtoul(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || val > max_val)
		return -1;

	*out = val;
	return 0;
}

/* Parse comma-separated supplementary GIDs from packages.list column 5 */
static void parse_gids_csv(const char *csv, struct pkg_info *info, gid_t primary_gid)
{
	char *copy;
	char *cursor;
	char *tok;

	info->gids[0] = primary_gid;
	info->ngids = 1;

	if (!csv || !csv[0] || strcmp(csv, "none") == 0)
		return;

	copy = xstrdup(csv);
	cursor = copy;

	while ((tok = strsep(&cursor, ",")) != NULL) {
		unsigned long gid_val;
		size_t i;
		int dup = 0;

		if (!tok[0])
			continue;
		if (parse_uint_strict(tok, &gid_val, (unsigned long)UINT32_MAX) != 0)
			continue;

		for (i = 0; i < info->ngids; i++) {
			if (info->gids[i] == (gid_t)gid_val) {
				dup = 1;
				break;
			}
		}
		if (!dup && info->ngids < MAX_PACKAGE_GIDS) {
			info->gids[info->ngids++] = (gid_t)gid_val;
		}
	}

	free(copy);
}

/* Advance past whitespace and extract next space-delimited field in place */
static char *next_ws_field(char **cursor)
{
	char *s = *cursor;
	char *start;

	if (!s)
		return NULL;
	while (*s == ' ' || *s == '\t')
		s++;
	if (*s == '\0') {
		*cursor = s;
		return NULL;
	}
	start = s;
	while (*s && *s != ' ' && *s != '\t')
		s++;
	if (*s)
		*s++ = '\0';
	*cursor = s;
	return start;
}

/*
 * Locate package entry in /data/system/packages.list.
 * Format (Android 5-16):
 *   <pkg> <appId> <debuggable> <dataDir> <seinfo> [gids] [extra...]
 */
static int lookup_package(const char *target_pkg, unsigned long user_id, struct pkg_info *info)
{
	int fd;
	FILE *fp;
	char *line = NULL;
	size_t cap = 0;
	ssize_t nread;
	int found = 0;

	memset(info, 0, sizeof(*info));

	fd = open(ANDROID_PACKAGES_LIST, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		if (errno == EACCES || errno == EPERM) {
			bb_error_msg_and_die("cannot read %s: %s (run with sudo/root or CAP_DAC_READ_SEARCH)",
				ANDROID_PACKAGES_LIST, strerror(errno));
		}
		bb_perror_msg_and_die("cannot open %s", ANDROID_PACKAGES_LIST);
	}

	fp = fdopen(fd, "r");
	if (!fp) {
		close(fd);
		bb_simple_perror_msg_and_die("fdopen packages.list");
	}

	while ((nread = getline(&line, &cap, fp)) > 0) {
		char *cursor = line;
		char *col_pkg, *col_uid, *col_dbg, *col_dir, *col_seinfo, *col_gids;
		unsigned long app_id_val, dbg_val;
		uid_t full_uid;

		while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r'))
			line[--nread] = '\0';

		col_pkg = next_ws_field(&cursor);
		if (!col_pkg || strcmp(col_pkg, target_pkg) != 0)
			continue;

		col_uid = next_ws_field(&cursor);
		col_dbg = next_ws_field(&cursor);
		col_dir = next_ws_field(&cursor);
		col_seinfo = next_ws_field(&cursor);
		col_gids = next_ws_field(&cursor);

		if (!col_uid || !col_dbg || !col_dir || !col_seinfo) {
			bb_error_msg_and_die("malformed packages.list entry for '%s'", target_pkg);
		}
		if (parse_uint_strict(col_uid, &app_id_val, AID_USER_OFFSET - 1) != 0) {
			bb_error_msg_and_die("invalid appId '%s' for package '%s'", col_uid, target_pkg);
		}
		if (parse_uint_strict(col_dbg, &dbg_val, 1) != 0) {
			dbg_val = 0;
		}

		full_uid = (uid_t)(user_id * AID_USER_OFFSET + app_id_val);
		info->app_id = (uid_t)app_id_val;
		info->debuggable = (int)dbg_val;
		info->data_dir = (strcmp(col_dir, "none") != 0) ? xstrdup(col_dir) : NULL;
		info->seinfo = xstrdup(col_seinfo);
		parse_gids_csv(col_gids, info, (gid_t)full_uid);

		found = 1;
		break;
	}

	free(line);
	fclose(fp);
	return found ? 0 : -1;
}

/*
 * Scan /proc/<pid>/status for a live process running as target_uid and
 * capture its kernel-assigned SELinux domain + MCS categories from attr/current.
 */
static char *probe_live_app_context(uid_t target_uid)
{
	DIR *dir;
	struct dirent *de;
	char *found_ctx = NULL;

	dir = opendir("/proc");
	if (!dir)
		return NULL;

	while ((de = readdir(dir)) != NULL) {
		char path[300];
		FILE *fp;
		char buf[256];
		uid_t proc_uid = (uid_t)-1;
		unsigned long pid_val;
		int match = 0;

		if (parse_uint_strict(de->d_name, &pid_val, (unsigned long)INT_MAX) != 0)
			continue;

		snprintf(path, sizeof(path), "/proc/%lu/status", pid_val);
		fp = fopen(path, "r");
		if (!fp)
			continue;

		while (fgets(buf, sizeof(buf), fp) != NULL) {
			if (strncmp(buf, "Uid:", 4) == 0) {
				unsigned long ruid = 0;
				if (sscanf(buf + 4, "%lu", &ruid) == 1) {
					proc_uid = (uid_t)ruid;
					if (proc_uid == target_uid)
						match = 1;
				}
				break;
			}
		}
		fclose(fp);

		if (match) {
			int afd;
			snprintf(path, sizeof(path), "/proc/%lu/attr/current", pid_val);
			afd = open(path, O_RDONLY | O_CLOEXEC);
			if (afd >= 0) {
				ssize_t n = read(afd, buf, sizeof(buf) - 1);
				close(afd);
				if (n > 0) {
					while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\0'))
						n--;
					buf[n] = '\0';
					if (buf[0]) {
						found_ctx = xstrdup(buf);
						break;
					}
				}
			}
		}
	}

	closedir(dir);
	return found_ctx;
}

/*
 * Apply SELinux context transition after dropping DAC UID/GID.
 * Uses libselinux setcon() when enabled, or writes directly to /proc/self/attr/current.
 */
static void apply_selinux_context(const char *ctx)
{
#if ENABLE_SELINUX
	if (is_selinux_enabled() > 0) {
		if (setcon(ctx) < 0)
			bb_perror_msg_and_die("failed to set SELinux context '%s'", ctx);
		return;
	}
#endif
	{
		int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
		size_t len = strlen(ctx);
		if (fd < 0)
			bb_perror_msg_and_die("failed to open /proc/self/attr/current for context '%s'", ctx);
		if (write(fd, ctx, len + 1) < 0) {
			int saved_errno = errno;
			close(fd);
			errno = saved_errno;
			bb_perror_msg_and_die("failed to apply SELinux context '%s'", ctx);
		}
		close(fd);
	}
}

/*
 * Open and validate the package's private data directory using a file
 * descriptor to avoid TOCTOU races between stat() and chdir().
 */
static int open_verified_data_dir(const char *pkg, unsigned long user_id,
                                  const struct pkg_info *info, uid_t target_uid,
                                  int is_unprivileged, char *resolved_path, size_t path_sz)
{
	const char *candidates[3];
	char user_buf[PATH_MAX];
	char legacy_buf[PATH_MAX];
	int n_cand = 0;
	int i;

	if (user_id == 0) {
		if (info->data_dir && info->data_dir[0] == '/')
			candidates[n_cand++] = info->data_dir;
		snprintf(user_buf, sizeof(user_buf), "/data/user/0/%s", pkg);
		candidates[n_cand++] = user_buf;
		snprintf(legacy_buf, sizeof(legacy_buf), "/data/data/%s", pkg);
		candidates[n_cand++] = legacy_buf;
	} else {
		snprintf(user_buf, sizeof(user_buf), "/data/user/%lu/%s", user_id, pkg);
		candidates[n_cand++] = user_buf;
	}

	for (i = 0; i < n_cand; i++) {
		int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
		int dfd;
		struct stat st;

		if (!candidates[i])
			continue;
		if (is_unprivileged)
			flags |= O_NOFOLLOW;

		dfd = open(candidates[i], flags);
		if (dfd < 0)
			continue;

		if (fstat(dfd, &st) < 0 || !S_ISDIR(st.st_mode)) {
			close(dfd);
			continue;
		}
		if (is_unprivileged && st.st_uid != target_uid) {
			close(dfd);
			bb_error_msg_and_die("package data directory '%s' is not owned by uid %u",
				candidates[i], (unsigned)target_uid);
		}

		snprintf(resolved_path, path_sz, "%s", candidates[i]);
		return dfd;
	}

	bb_error_msg_and_die("package data directory for '%s' (user %lu) does not exist or is inaccessible",
		pkg, user_id);
}

int run_as_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int run_as_main(int argc UNUSED_PARAM, char **argv)
{
	static const char run_as_longopts[] ALIGN1 =
		"user\0"         Required_argument "u"
		"secontext\0"    No_argument       "z"
		"context\0"      Required_argument "Z"
		"debuggable\0"   No_argument       "d"
		"preserve-env\0" No_argument       "E"
		"shell\0"        Required_argument "s"
		;
	enum {
		OPT_u = (1 << 0),
		OPT_z = (1 << 1),
		OPT_Z = (1 << 2),
		OPT_d = (1 << 3),
		OPT_E = (1 << 4),
		OPT_s = (1 << 5),
	};

	const char *opt_user = "0";
	char *opt_ctx = NULL;
	const char *opt_shell = NULL;
	unsigned opts;
	unsigned long user_id = 0;
	const char *pkg;
	struct pkg_info info;
	uid_t caller_uid = getuid();
	int is_unprivileged = (caller_uid != 0);
	uid_t target_uid;
	gid_t target_gid;
	char data_dir[PATH_MAX];
	int dir_fd;
	char *auto_ctx = NULL;
	const char *target_ctx = NULL;
	char *default_argv[2];
	char **exec_argv;

	/* '+' enforces POSIX stop-at-first-non-option so command flags pass intact */
	opts = getopt32long(argv, "^+" "u:zZ:dEs:" "\0" "-1",
			run_as_longopts, &opt_user, &opt_ctx, &opt_shell);
	argv += optind;
	pkg = argv[0];

	if (!is_valid_package_name(pkg))
		bb_error_msg_and_die("invalid package name '%s'", pkg);

	if (parse_uint_strict(opt_user, &user_id, 21474) != 0)
		bb_error_msg_and_die("invalid user ID '%s'", opt_user);

	if (lookup_package(pkg, user_id, &info) != 0)
		bb_error_msg_and_die("package '%s' is unknown (not in %s)", pkg, ANDROID_PACKAGES_LIST);

	if (is_unprivileged && info.app_id < AID_APP_START) {
		free_pkg_info(&info);
		bb_error_msg_and_die("package '%s' is not an application package (uid %u)",
			pkg, (unsigned)info.app_id);
	}

	if ((is_unprivileged || (opts & OPT_d)) && !info.debuggable) {
		free_pkg_info(&info);
		bb_error_msg_and_die("package '%s' is not debuggable", pkg);
	}

	target_uid = (uid_t)(user_id * AID_USER_OFFSET + info.app_id);
	target_gid = (gid_t)target_uid;

	/* Resolve SELinux context before dropping privileges while /proc is readable */
	if (opts & OPT_Z) {
		target_ctx = opt_ctx;
#if ENABLE_SELINUX
		if (is_selinux_enabled() > 0 && security_check_context(target_ctx) < 0) {
			free_pkg_info(&info);
			bb_error_msg_and_die("invalid SELinux security context '%s'", target_ctx);
		}
#endif
	} else if (opts & OPT_z) {
		auto_ctx = probe_live_app_context(target_uid);
		target_ctx = auto_ctx ? auto_ctx : "u:r:runas_app:s0";
	}

	dir_fd = open_verified_data_dir(pkg, user_id, &info, target_uid,
			is_unprivileged, data_dir, sizeof(data_dir));

	if (fchdir(dir_fd) < 0) {
		close(dir_fd);
		free_pkg_info(&info);
		free(auto_ctx);
		bb_perror_msg_and_die("cannot chdir to '%s'", data_dir);
	}
	close(dir_fd);

	/* Drop supplementary groups, GID, and UID in strict privilege-drop order */
	if (setgroups(info.ngids, info.gids) < 0) {
		if (errno != EPERM || is_unprivileged) {
			free_pkg_info(&info);
			free(auto_ctx);
			bb_perror_msg_and_die("setgroups failed (requires root or CAP_SETGID)");
		}
	}

	if (setresgid(target_gid, target_gid, target_gid) < 0) {
		free_pkg_info(&info);
		free(auto_ctx);
		bb_perror_msg_and_die("setresgid(%u) failed", (unsigned)target_gid);
	}

	if (setresuid(target_uid, target_uid, target_uid) < 0) {
		free_pkg_info(&info);
		free(auto_ctx);
		bb_perror_msg_and_die("setresuid(%u) failed (requires root or CAP_SETUID)",
			(unsigned)target_uid);
	}

	if (target_ctx)
		apply_selinux_context(target_ctx);

	if (!(opts & OPT_E)) {
		setenv("HOME", data_dir, 1);
	}

	free_pkg_info(&info);
	free(auto_ctx);

	if (argv[1]) {
		exec_argv = &argv[1];
	} else {
		const char *sh = opt_shell;
		if (!sh)
			sh = (access("/system/bin/sh", X_OK) == 0) ? "/system/bin/sh" : "/bin/sh";
		default_argv[0] = (char *)sh;
		default_argv[1] = NULL;
		exec_argv = default_argv;
	}

	execvp(exec_argv[0], exec_argv);
	bb_perror_msg_and_die("can't execute '%s'", exec_argv[0]);
}
