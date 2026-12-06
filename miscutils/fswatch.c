/* vi: set sw=4 ts=4: */
/*
 * fswatch - Plug-and-play Recursive Inotify Watcher with Debounce & Native Triggers
 *
 * Watches one or more directories via Linux inotify (optionally recursive,
 * auto-watching newly created subdirectories), coalesces rapid bursts via a
 * configurable debounce timer, and prints events or fires native SIGHUP / HTTP(S)
 * triggers or arbitrary hook commands with zero hardcoded paths or processes.
 *
 * Licensed under GPLv2 or later.
 */

//config:config FSWATCH
//config:	bool "fswatch (Plug-and-play recursive inotify watcher)"
//config:	default y
//config:	help
//config:	  Monitors directories via inotify with optional recursive watching,
//config:	  debounce coalescing, MS_BIND isolation, native /proc SIGHUP,
//config:	  native HTTP/HTTPS GET triggers, JSON output, and hook execution.

//applet:IF_FSWATCH(APPLET(fswatch, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_FSWATCH) += fswatch.o

//usage:#define fswatch_trivial_usage
//usage:       "[-rbj1] [-d MS] [-w DIR]... [-H PROC] [-u URL] [-n COUNT] [DIR] [PROG ARGS...]"
//usage:#define fswatch_full_usage "\n\n"
//usage:       "Monitor directory changes via inotify with debounce (plug-and-play).\n"
//usage:     "\nOptions:"
//usage:     "\n	-w DIR		Directory to watch (repeatable)"
//usage:     "\n	-r		Watch subdirectories recursively (including new ones)"
//usage:     "\n	-d MS		Debounce window in milliseconds (default: 500, 0=none)"
//usage:     "\n	-b		Bind-mount each watched root onto itself (MS_BIND)"
//usage:     "\n	-H PROC		Send SIGHUP directly to PROC via /proc on settled change"
//usage:     "\n	-u URL		Native HTTP/HTTPS GET on settled change ({path},{file},{dir},{event})"
//usage:     "\n	-j		Output one JSON object per line"
//usage:     "\n	-1		Exit after 1 settled event (alias for -n 1)"
//usage:     "\n	-n COUNT	Exit after COUNT settled events"
//usage:     "\n"
//usage:     "\nHook:"
//usage:     "\n	If PROG [ARGS...] is given, runs it per settled event with:"
//usage:     "\n	FSWATCH_EVENT, FSWATCH_PATH, FSWATCH_DIR, FSWATCH_FILE"

#include "libbb.h"

#include <dirent.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>

#define FSWATCH_MAX_WATCHES 4096
#define FSWATCH_MAX_ROOTS   32
#define FSWATCH_IN_MASK     (IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF)

struct fs_wd_entry {
	int wd;
	char *path;
};

static struct fs_wd_entry *g_watches;
static int g_watch_count;
static int g_watch_cap;
static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static const char *lookup_wd_path(int wd)
{
	int i;
	for (i = 0; i < g_watch_count; i++) {
		if (g_watches[i].wd == wd)
			return g_watches[i].path;
	}
	return ".";
}

static void register_wd(int wd, const char *path)
{
	int i;
	for (i = 0; i < g_watch_count; i++) {
		if (g_watches[i].wd == wd) {
			free(g_watches[i].path);
			g_watches[i].path = xstrdup(path);
			return;
		}
	}
	if (g_watch_count >= FSWATCH_MAX_WATCHES) {
		bb_error_msg("fswatch: max watches (%d) reached at %s", FSWATCH_MAX_WATCHES, path);
		return;
	}
	if (g_watch_count == g_watch_cap) {
		g_watch_cap = g_watch_cap ? g_watch_cap * 2 : 64;
		g_watches = xrealloc(g_watches, (size_t)g_watch_cap * sizeof(*g_watches));
	}
	g_watches[g_watch_count].wd = wd;
	g_watches[g_watch_count].path = xstrdup(path);
	g_watch_count++;
}

static void add_watch_dir(int fd, const char *dir_path, int recursive)
{
	int wd = inotify_add_watch(fd, dir_path, FSWATCH_IN_MASK);
	DIR *d;
	struct dirent *de;

	if (wd < 0) {
		bb_perror_msg("inotify_add_watch(%s)", dir_path);
		return;
	}
	register_wd(wd, dir_path);

	if (!recursive)
		return;

	d = opendir(dir_path);
	if (!d)
		return;
	while ((de = readdir(d)) != NULL) {
		char *sub;
		struct stat st;
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		sub = xasprintf("%s/%s", dir_path, de->d_name);
		if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode))
			add_watch_dir(fd, sub, 1);
		free(sub);
	}
	closedir(d);
}

static void sighup_proc_by_name(const char *proc_name)
{
	DIR *d;
	struct dirent *de;
	int signaled = 0;

	if (!proc_name || !proc_name[0])
		return;
	d = opendir("/proc");
	if (!d)
		return;

	while ((de = readdir(d)) != NULL) {
		long pid;
		char *endp;
		char path[64], comm[64];
		FILE *f;

		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		pid = strtol(de->d_name, &endp, 10);
		if (*endp != '\0' || pid <= 1)
			continue;

		snprintf(path, sizeof(path), "/proc/%ld/comm", pid);
		f = fopen(path, "r");
		if (!f)
			continue;
		if (fgets(comm, sizeof(comm), f)) {
			size_t n = strlen(comm);
			if (n > 0 && comm[n - 1] == '\n')
				comm[n - 1] = '\0';
			if (strcmp(comm, proc_name) == 0) {
				char cmd[256] = "";
				int is_worker = 0;
				FILE *fc;
				snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
				fc = fopen(path, "r");
				if (fc) {
					size_t r = fread(cmd, 1, sizeof(cmd) - 1, fc);
					size_t k;
					for (k = 0; k < r; k++) {
						if (cmd[k] == '\0') cmd[k] = ' ';
					}
					cmd[r] = '\0';
					if (strstr(cmd, "worker process"))
						is_worker = 1;
					fclose(fc);
				}
				if (!is_worker && kill((pid_t)pid, SIGHUP) == 0)
					signaled++;
			}
		}
		fclose(f);
	}
	closedir(d);

	if (signaled == 0)
		bb_error_msg("fswatch: no process matching '%s' signaled", proc_name);
}

static void expand_url(const char *tmpl, char *out, size_t out_sz,
                       const char *ev, const char *full_path,
                       const char *dir, const char *file)
{
	size_t o = 0;
	const char *p = tmpl;

	while (*p && o + 1 < out_sz) {
		const char *rep = NULL;
		size_t skip = 0;
		if (strncmp(p, "{path}", 6) == 0)       { rep = full_path; skip = 6; }
		else if (strncmp(p, "{file}", 6) == 0)  { rep = file;      skip = 6; }
		else if (strncmp(p, "{dir}", 5) == 0)   { rep = dir;       skip = 5; }
		else if (strncmp(p, "{event}", 7) == 0) { rep = ev;        skip = 7; }

		if (rep) {
			size_t rlen = strlen(rep);
			if (o + rlen >= out_sz)
				rlen = out_sz - 1 - o;
			memcpy(out + o, rep, rlen);
			o += rlen;
			p += skip;
		} else {
			out[o++] = *p++;
		}
	}
	out[o] = '\0';
}

static void http_get_url(const char *url)
{
	int is_https = 0;
	const char *rest, *slash, *colon;
	char host[256], port[16], path[1024], req[1536];
	struct addrinfo hints, *res = NULL, *rp;
	struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
	int fd = -1, req_len;

	if (strncmp(url, "https://", 8) == 0) {
		is_https = 1;
		rest = url + 8;
		snprintf(port, sizeof(port), "443");
	} else if (strncmp(url, "http://", 7) == 0) {
		rest = url + 7;
		snprintf(port, sizeof(port), "80");
	} else {
		bb_error_msg("fswatch: unsupported URL scheme: %s", url);
		return;
	}

	slash = strchr(rest, '/');
	if (slash) {
		size_t hlen = (size_t)(slash - rest);
		if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
		memcpy(host, rest, hlen);
		host[hlen] = '\0';
		snprintf(path, sizeof(path), "%.*s", (int)(sizeof(path) - 1), slash);
	} else {
		snprintf(host, sizeof(host), "%.*s", (int)(sizeof(host) - 1), rest);
		snprintf(path, sizeof(path), "/");
	}

	if (host[0] == '[') {
		char *rb = strchr(host, ']');
		if (rb) {
			if (rb[1] == ':' && rb[2])
				snprintf(port, sizeof(port), "%s", rb + 2);
			memmove(host, host + 1, (size_t)(rb - host - 1));
			host[rb - host - 1] = '\0';
		}
	} else {
		colon = strchr(host, ':');
		if (colon) {
			snprintf(port, sizeof(port), "%s", colon + 1);
			host[colon - host] = '\0';
		}
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
		bb_error_msg("fswatch: DNS failed for %s", host);
		return;
	}
	for (rp = res; rp; rp = rp->ai_next) {
		fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
		if (fd < 0) continue;
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0)
			break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0) {
		bb_error_msg("fswatch: connect failed for %s:%s", host, port);
		return;
	}

	req_len = snprintf(req, sizeof(req),
		strchr(host, ':') ?
			"GET %s HTTP/1.0\r\nHost: [%s]\r\nConnection: close\r\n\r\n" :
			"GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
		path, host);

	if (is_https) {
		SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
		SSL *ssl = ctx ? SSL_new(ctx) : NULL;
		if (ssl) {
			SSL_set_tlsext_host_name(ssl, host);
			SSL_set_fd(ssl, fd);
			if (SSL_connect(ssl) == 1) {
				char rbuf[512];
				SSL_write(ssl, req, req_len);
				SSL_read(ssl, rbuf, sizeof(rbuf));
			}
			SSL_shutdown(ssl);
			SSL_free(ssl);
		}
		if (ctx) SSL_CTX_free(ctx);
	} else {
		char rbuf[512];
		if (write(fd, req, (size_t)req_len) > 0)
			(void)read(fd, rbuf, sizeof(rbuf));
	}
	close(fd);
}

static void run_hook(char **prog_argv, const char *ev,
                     const char *full_path, const char *dir, const char *file)
{
	pid_t pid = fork();
	if (pid < 0) {
		bb_perror_msg("fork");
		return;
	}
	if (pid == 0) {
		setenv("FSWATCH_EVENT", ev,        1);
		setenv("FSWATCH_PATH",  full_path, 1);
		setenv("FSWATCH_DIR",   dir,       1);
		setenv("FSWATCH_FILE",  file,      1);
		execvp(prog_argv[0], prog_argv);
		bb_perror_msg_and_die("exec %s", prog_argv[0]);
	}
	while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
		;
}

static const char *mask_to_name(uint32_t mask)
{
	if (mask & IN_CLOSE_WRITE) return "CLOSE_WRITE";
	if (mask & IN_MOVED_TO)    return "MOVED_TO";
	if (mask & IN_CREATE)      return "CREATE";
	if (mask & IN_DELETE)      return "DELETE";
	if (mask & IN_DELETE_SELF) return "DELETE_SELF";
	return "CHANGE";
}

static void dispatch_settled(int json_mode, char **prog_argv,
                             const char *sighup_proc, const char *url_tmpl,
                             const char *ev, const char *dir, const char *file)
{
	char *full_path = file[0] ? xasprintf("%s/%s", dir, file) : xstrdup(dir);

	if (json_mode) {
		printf("{\"event\":\"%s\",\"path\":\"%s\",\"dir\":\"%s\",\"file\":\"%s\"}\n",
		       ev, full_path, dir, file);
	} else {
		struct timespec ts;
		struct tm tm;
		char tbuf[32];
		clock_gettime(CLOCK_REALTIME, &ts);
		localtime_r(&ts.tv_sec, &tm);
		strftime(tbuf, sizeof(tbuf), "%H:%M:%S", &tm);
		printf("[%s.%03ld] %-11s %s\n", tbuf, ts.tv_nsec / 1000000L, ev, full_path);
	}
	fflush(stdout);

	if (sighup_proc && sighup_proc[0])
		sighup_proc_by_name(sighup_proc);
	if (url_tmpl && url_tmpl[0]) {
		char expanded[1280];
		expand_url(url_tmpl, expanded, sizeof(expanded), ev, full_path, dir, file);
		http_get_url(expanded);
	}
	if (prog_argv && prog_argv[0])
		run_hook(prog_argv, ev, full_path, dir, file);

	free(full_path);
}

int fswatch_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int fswatch_main(int argc, char **argv)
{
	const char *roots[FSWATCH_MAX_ROOTS];
	int nroots = 0;
	int recursive = 0, bind_mount = 0, json_mode = 0;
	int debounce_ms = 500;
	long max_count = 0, seen = 0;
	const char *sighup_proc = NULL;
	const char *url_tmpl = NULL;
	char **prog_argv = NULL;
	int fd, i, opt;
	int pending = 0;
	char last_ev[32] = "CHANGE";
	char last_dir[PATH_MAX] = ".";
	char last_file[NAME_MAX + 1] = "";
	struct pollfd pfd;
	char buf[8192] __attribute__((aligned(8)));

	while ((opt = getopt(argc, argv, "+rbj1w:d:H:u:n:")) != -1) {
		switch (opt) {
		case 'r': recursive = 1; break;
		case 'b': bind_mount = 1; break;
		case 'j': json_mode = 1; break;
		case '1': max_count = 1; break;
		case 'w':
			if (nroots >= FSWATCH_MAX_ROOTS)
				bb_error_msg_and_die("too many -w directories");
			roots[nroots++] = optarg;
			break;
		case 'd': debounce_ms = xatoi_positive(optarg); break;
		case 'H': sighup_proc = optarg; break;
		case 'u': url_tmpl = optarg; break;
		case 'n': max_count = xatol_range(optarg, 1, LONG_MAX); break;
		default:  bb_show_usage();
		}
	}

	if (nroots == 0) {
		if (optind >= argc)
			bb_show_usage();
		roots[nroots++] = argv[optind++];
	}
	if (optind < argc)
		prog_argv = argv + optind;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	if (bind_mount) {
		for (i = 0; i < nroots; i++) {
			if (mount(roots[i], roots[i], NULL, MS_BIND, NULL) != 0 && errno != EBUSY)
				bb_perror_msg("mount(MS_BIND, %s)", roots[i]);
		}
	}

	fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
	if (fd < 0)
		bb_perror_msg_and_die("inotify_init1");

	for (i = 0; i < nroots; i++)
		add_watch_dir(fd, roots[i], recursive);

	if (g_watch_count == 0) {
		close(fd);
		bb_error_msg_and_die("no valid watch directories");
	}

	pfd.fd = fd;
	pfd.events = POLLIN;

	while (!g_stop && (max_count <= 0 || seen < max_count)) {
		int timeout_ms = pending ? (debounce_ms > 0 ? debounce_ms : 0) : -1;
		int ret = poll(&pfd, 1, timeout_ms);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			bb_perror_msg("poll");
			break;
		}

		if (ret == 0 && pending) {
			dispatch_settled(json_mode, prog_argv, sighup_proc, url_tmpl,
			                 last_ev, last_dir, last_file);
			pending = 0;
			seen++;
			continue;
		}

		for (;;) {
			ssize_t len = read(fd, buf, sizeof(buf));
			ssize_t off = 0;
			if (len < 0) {
				if (errno == EAGAIN || errno == EWOULDBLOCK)
					break;
				if (errno == EINTR)
					continue;
				bb_perror_msg("read");
				g_stop = 1;
				break;
			}
			if (len == 0)
				break;

			while (off < len) {
				struct inotify_event *ev = (struct inotify_event *)(buf + off);
				const char *wdir = lookup_wd_path(ev->wd);
				const char *ename = mask_to_name(ev->mask);

				if (recursive && (ev->mask & IN_CREATE) && (ev->mask & IN_ISDIR) && ev->len > 0) {
					char *subdir = xasprintf("%s/%s", wdir, ev->name);
					add_watch_dir(fd, subdir, 1);
					free(subdir);
				}

				snprintf(last_ev, sizeof(last_ev), "%s", ename);
				snprintf(last_dir, sizeof(last_dir), "%s", wdir);
				if (ev->len > 0)
					snprintf(last_file, sizeof(last_file), "%s", ev->name);
				else
					last_file[0] = '\0';

				if (debounce_ms == 0) {
					dispatch_settled(json_mode, prog_argv, sighup_proc, url_tmpl,
					                 last_ev, last_dir, last_file);
					seen++;
					if (max_count > 0 && seen >= max_count)
						break;
				} else {
					pending = 1;
				}
				off += (ssize_t)(sizeof(*ev) + ev->len);
			}
			if (max_count > 0 && seen >= max_count)
				break;
		}
	}

	close(fd);
	for (i = 0; i < g_watch_count; i++)
		free(g_watches[i].path);
	free(g_watches);
	return 0;
}
