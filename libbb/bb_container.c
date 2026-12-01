/* vi: set sw=4 ts=4: */
/*
 * Shared dynamic container discovery and clean-environment helpers for
 * nspawn and nsenter applets.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
#include "libbb.h"
#include <sys/stat.h>

#ifndef CLONE_NEWCGROUP
# define CLONE_NEWCGROUP 0x02000000
#endif

bool FAST_FUNC bb_is_valid_machine_name(const char *name)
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

/*
 * Dynamically locate (or create) the runtime container state directory.
 * Honors $NSPAWN_STATE_DIR if set, otherwise probes writable standard/tmp paths
 * without assuming a fixed distro directory layout.
 */
int FAST_FUNC bb_container_state_dir(char *out, size_t cap, int create)
{
	const char *env_dir = getenv("NSPAWN_STATE_DIR");
	const char *tmpdir = getenv("TMPDIR");
	struct {
		const char *base;
		const char *dir;
	} slots[4];
	char tmpdir_sub[PATH_MAX];
	int n_slots = 0, i;

	if (env_dir && *env_dir) {
		struct stat st;
		if (stat(env_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
			if (!create || access(env_dir, W_OK | X_OK) == 0) {
				snprintf(out, cap, "%s", env_dir);
				return 0;
			}
		} else if (create) {
			mode_t old_mask = umask(022);
			int rc = mkdir(env_dir, 0755);
			umask(old_mask);
			if (rc == 0 || errno == EEXIST) {
				snprintf(out, cap, "%s", env_dir);
				return 0;
			}
		}
	}

	slots[n_slots].base = "/run";
	slots[n_slots++].dir = "/run/nspawn";
	slots[n_slots].base = "/tmp";
	slots[n_slots++].dir = "/tmp/.bb_nspawn";
	if (tmpdir && *tmpdir && strcmp(tmpdir, "/tmp") != 0) {
		snprintf(tmpdir_sub, sizeof(tmpdir_sub), "%s/.bb_nspawn", tmpdir);
		slots[n_slots].base = tmpdir;
		slots[n_slots++].dir = tmpdir_sub;
	}
	slots[n_slots].base = "/dev";
	slots[n_slots++].dir = "/dev/.bb_nspawn";

	for (i = 0; i < n_slots; i++) {
		struct stat st;
		if (stat(slots[i].dir, &st) == 0 && S_ISDIR(st.st_mode)) {
			if (!create || access(slots[i].dir, W_OK | X_OK) == 0) {
				snprintf(out, cap, "%s", slots[i].dir);
				return 0;
			}
		}
	}
	if (!create)
		return -1;

	for (i = 0; i < n_slots; i++) {
		struct stat st;
		if (stat(slots[i].base, &st) == 0 && S_ISDIR(st.st_mode) &&
		    access(slots[i].base, W_OK | X_OK) == 0) {
			mode_t old_mask = umask(022);
			int rc = mkdir(slots[i].dir, 0755);
			umask(old_mask);
			if (rc == 0 || errno == EEXIST) {
				snprintf(out, cap, "%s", slots[i].dir);
				return 0;
			}
		}
	}
	return -1;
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
		if (strcmp(a, "--enter") == 0 || strncmp(a, "--enter=", 8) == 0 ||
		    strcmp(a, "--list") == 0) {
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
	if (!resolved || !bb_is_valid_machine_name(resolved))
		return false;
	if (name_out && ncap > 0)
		snprintf(name_out, ncap, "%s", resolved);
	if (dir_out && dcap > 0)
		snprintf(dir_out, dcap, "%s", (dir && *dir) ? dir : "-");
	return true;
}

/* Read NUL-delimited environment value from /proc/<pid>/environ dynamically */
char * FAST_FUNC bb_read_proc_env_var(pid_t pid, const char *key)
{
	char path[64], buf[8192];
	int fd;
	ssize_t n, pos = 0;
	size_t klen;

	if (pid <= 0 || !key || !*key)
		return NULL;
	klen = strlen(key);
	snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return NULL;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return NULL;
	buf[n] = '\0';

	while (pos < n) {
		const char *ent = buf + pos;
		size_t elen = strlen(ent);
		if (strncmp(ent, key, klen) == 0 && ent[klen] == '=')
			return xstrdup(ent + klen + 1);
		pos += (ssize_t)elen + 1;
	}
	return NULL;
}

static bool ns_link_differs(pid_t a, pid_t b, const char *ns_name)
{
	char pa[64], pb[64], la[128], lb[128];
	ssize_t sa, sb;

	snprintf(pa, sizeof(pa), "/proc/%d/ns/%s", (int)a, ns_name);
	snprintf(pb, sizeof(pb), "/proc/%d/ns/%s", (int)b, ns_name);
	sa = readlink(pa, la, sizeof(la) - 1);
	sb = readlink(pb, lb, sizeof(lb) - 1);
	if (sa <= 0 || sb <= 0)
		return false;
	la[sa] = '\0';
	lb[sb] = '\0';
	return strcmp(la, lb) != 0;
}

static bool read_container_hostname(pid_t pid, char *out, size_t cap)
{
	char path[64], buf[256];
	int fd;
	ssize_t n;
	size_t len;

	snprintf(path, sizeof(path), "/proc/%d/root/etc/hostname", (int)pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';
	len = strcspn(buf, " \t\r\n");
	if (len == 0 || len >= cap)
		return false;
	memcpy(out, buf, len);
	out[len] = '\0';
	return bb_is_valid_machine_name(out);
}

/*
 * Check if pid is an isolated container leader (pid + mnt namespaces differ from
 * host PID 1, and its parent is still in PID 1's pid namespace).
 */
static bool inspect_isolated_container_pid(pid_t pid, char *name_out, size_t ncap)
{
	char stat_path[64], buf[512];
	char *rparen;
	int fd, ppid = 0;
	ssize_t n;

	if (pid <= 1 || !ns_link_differs(1, pid, "pid") || !ns_link_differs(1, pid, "mnt"))
		return false;

	snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", (int)pid);
	fd = open(stat_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';
	rparen = strrchr(buf, ')');
	if (!rparen || sscanf(rparen + 2, "%*c %d", &ppid) != 1 || ppid <= 0)
		return false;
	if (ns_link_differs(1, (pid_t)ppid, "pid"))
		return false;

	if (read_container_hostname(pid, name_out, ncap))
		return true;
	snprintf(name_out, ncap, "pid-%d", (int)pid);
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
		pid_t pid, cpid;

		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		pid = (pid_t)atoi(de->d_name);
		if (pid <= 1 || pid == getpid())
			continue;

		if (inspect_nspawn_cmdline(pid, mname, sizeof(mname), rdir, sizeof(rdir)) &&
		    strcmp(mname, target) == 0) {
			cpid = find_first_child_pid(pid);
			if (pid_is_alive(cpid)) {
				found = cpid;
				if (sup_out)
					*sup_out = pid;
				break;
			}
		}

		if (inspect_isolated_container_pid(pid, mname, sizeof(mname)) &&
		    strcmp(mname, target) == 0) {
			found = pid;
			if (sup_out)
				*sup_out = 0;
			break;
		}
	}
	closedir(d);
	return found;
}

struct container_entry {
	char name[128];
	pid_t pid;
	pid_t sup;
	char rootfs[PATH_MAX];
};

static int collect_running_containers(struct container_entry *entries, int max_entries)
{
	char state_dir[128];
	int count = 0;
	DIR *d;

	if (bb_container_state_dir(state_dir, sizeof(state_dir), 0) == 0) {
		d = opendir(state_dir);
		if (d) {
			struct dirent *de;
			while ((de = readdir(d)) != NULL && count < max_entries) {
				size_t len = strlen(de->d_name);
				char *pfile;
				struct container_entry *e = &entries[count];

				if (len <= 4 || strcmp(de->d_name + len - 4, ".pid") != 0)
					continue;
				if (len - 4 >= sizeof(e->name))
					continue;
				memcpy(e->name, de->d_name, len - 4);
				e->name[len - 4] = '\0';
				pfile = xasprintf("%s/%s", state_dir, de->d_name);
				if (parse_state_file(pfile, &e->pid, &e->sup, e->rootfs, sizeof(e->rootfs)))
					count++;
				free(pfile);
			}
			closedir(d);
		}
	}

	d = opendir("/proc");
	if (d) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL && count < max_entries) {
			char mname[128], rdir[PATH_MAX];
			pid_t pid, cpid;
			int i;
			bool seen = false;

			if (!isdigit((unsigned char)de->d_name[0]))
				continue;
			pid = (pid_t)atoi(de->d_name);

			if (inspect_nspawn_cmdline(pid, mname, sizeof(mname), rdir, sizeof(rdir))) {
				cpid = find_first_child_pid(pid);
				if (!pid_is_alive(cpid))
					continue;
				for (i = 0; i < count; i++) {
					if (entries[i].sup == pid || entries[i].pid == cpid) {
						seen = true;
						break;
					}
				}
				if (!seen) {
					struct container_entry *e = &entries[count++];
					snprintf(e->name, sizeof(e->name), "%s", mname);
					e->pid = cpid;
					e->sup = pid;
					snprintf(e->rootfs, sizeof(e->rootfs), "%s", rdir);
				}
				continue;
			}

			if (inspect_isolated_container_pid(pid, mname, sizeof(mname))) {
				for (i = 0; i < count; i++) {
					if (entries[i].pid == pid) {
						seen = true;
						break;
					}
				}
				if (!seen) {
					struct container_entry *e = &entries[count++];
					snprintf(e->name, sizeof(e->name), "%s", mname);
					e->pid = pid;
					e->sup = 0;
					snprintf(e->rootfs, sizeof(e->rootfs), "/proc/%d/root", (int)pid);
				}
			}
		}
		closedir(d);
	}

	return count;
}

pid_t FAST_FUNC bb_resolve_container_pid(const char *machine, pid_t *sup_out)
{
	char state_dir[128];
	pid_t cpid = -1, sup = 0;

	if (!machine || !*machine || strcmp(machine, "auto") == 0) {
		struct container_entry list[32];
		int n = collect_running_containers(list, (int)ARRAY_SIZE(list));
		if (n == 0)
			bb_simple_error_msg_and_die("no running containers found");
		if (n > 1)
			bb_error_msg_and_die("multiple containers running (%d); specify machine name", n);
		if (sup_out)
			*sup_out = list[0].sup;
		return list[0].pid;
	}

	if (!bb_is_valid_machine_name(machine))
		return -1;

	if (bb_container_state_dir(state_dir, sizeof(state_dir), 0) == 0) {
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

int FAST_FUNC bb_list_containers(void)
{
	struct container_entry list[64];
	int n = collect_running_containers(list, (int)ARRAY_SIZE(list));
	int i;

	if (n == 0) {
		printf("No running containers found.\n");
		return 0;
	}
	printf("%-20s %-8s %-10s %s\n", "MACHINE", "PID", "SUPERVISOR", "ROOTFS");
	for (i = 0; i < n; i++) {
		printf("%-20s %-8d %-10d %s\n",
		       list[i].name, (int)list[i].pid, (int)list[i].sup,
		       list[i].rootfs[0] ? list[i].rootfs : "-");
	}
	return 0;
}

/*
 * Dynamically pick an executable interactive shell inside the current rootfs:
 * 1) passwd pw_shell if valid & executable
 * 2) first valid executable shell listed in /etc/shells (preferring non-/nologin)
 * 3) BusyBox DEFAULT_SHELL (/bin/sh)
 */
const char * FAST_FUNC bb_find_container_shell(const struct passwd *pw)
{
	FILE *fp;
	char line[256];
	static char shell_buf[256];

	if (pw && pw->pw_shell && pw->pw_shell[0] == '/' &&
	    !strstr(pw->pw_shell, "nologin") && !strstr(pw->pw_shell, "false") &&
	    access(pw->pw_shell, X_OK) == 0) {
		snprintf(shell_buf, sizeof(shell_buf), "%s", pw->pw_shell);
		return shell_buf;
	}

	fp = fopen("/etc/shells", "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp)) {
			char *s = skip_whitespace(line);
			size_t len;
			if (*s == '\0' || *s == '#')
				continue;
			len = strcspn(s, " \t\r\n");
			s[len] = '\0';
			if (s[0] == '/' && access(s, X_OK) == 0) {
				snprintf(shell_buf, sizeof(shell_buf), "%s", s);
				fclose(fp);
				return shell_buf;
			}
		}
		fclose(fp);
	}

	return DEFAULT_SHELL;
}

/*
 * Sanitize host environment and populate dynamic container identity/PATH/SHELL
 * using container /etc/passwd + optional vars harvested from container PID 1's /proc/PID/environ.
 */
void FAST_FUNC bb_container_clean_env(uid_t uid, const char *pid1_path,
				      const char *pid1_container,
				      const char *pid1_lang,
				      const char *pid1_tz,
				      int do_chdir)
{
	struct passwd *pw = getpwuid(uid);
	struct passwd fallback_pw;
	char *term_copy = getenv("TERM") ? xstrdup(getenv("TERM")) : NULL;
	const char *shell;
	int flags = SETUP_ENV_CLEARENV;

	if (!pw) {
		memset(&fallback_pw, 0, sizeof(fallback_pw));
		fallback_pw.pw_uid = uid;
		fallback_pw.pw_gid = uid;
		fallback_pw.pw_name = (char *)(uid == 0 ? "root" : "nobody");
		fallback_pw.pw_dir = (char *)(uid == 0 ? "/root" : "/");
		pw = &fallback_pw;
	}

	shell = bb_find_container_shell(pw);
	if (do_chdir)
		flags |= SETUP_ENV_CHDIR;

	/* setup_environment preserves TERM, clearenv()s, sets HOME/USER/LOGNAME/SHELL/PATH */
	setup_environment(shell, flags, pw);

	if (term_copy && *term_copy)
		xsetenv("TERM", term_copy);
	free(term_copy);

	if (pid1_path && *pid1_path)
		xsetenv("PATH", pid1_path);
	if (pid1_container && *pid1_container)
		xsetenv("container", pid1_container);
	if (pid1_lang && *pid1_lang)
		xsetenv("LANG", pid1_lang);
	if (pid1_tz && *pid1_tz)
		xsetenv("TZ", pid1_tz);
}
