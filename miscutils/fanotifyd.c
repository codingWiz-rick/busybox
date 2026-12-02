/* vi: set sw=4 ts=4: */
/*
 * simple fanotify daemon
 * monitors mounts, filesystems, or directories and reports events with PID
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config FANOTIFYD
//config:	bool "fanotifyd (5.5 kb)"
//config:	default y
//config:	help
//config:	Simple fanotify daemon. Monitors filesystems, mounts, or paths
//config:	and reports access/modification events with originating PID.
//config:
//config:config FANOTIFY
//config:	bool "fanotify alias (0 kb)"
//config:	default y
//config:	depends on FANOTIFYD
//config:	help
//config:	Enable 'fanotify' applet alias for fanotifyd.

//applet:IF_FANOTIFYD(APPLET(fanotifyd, BB_DIR_SBIN, BB_SUID_DROP))
//applet:IF_FANOTIFY(APPLET_ODDNAME(fanotify, fanotifyd, BB_DIR_SBIN, BB_SUID_DROP, fanotifyd))

//kbuild:lib-$(CONFIG_FANOTIFYD) += fanotifyd.o

//usage:#define fanotifyd_trivial_usage
//usage:	"[-mfcdpu] [-n COUNT] PROG PATH[:MASK]..."
//usage:#define fanotifyd_full_usage "\n\n"
//usage:       "Monitor filesystem events via fanotify.\n"
//usage:     "\nWhen an event matches MASK on PATHn, run: PROG EVENTS PATH PID"
//usage:     "\nIf PROG is -, write 'EVENTS\\tPID\\tPATH' lines to stdout."
//usage:     "\nOptions:"
//usage:     "\n	-m		Mark mountpoint (FAN_MARK_MOUNT)"
//usage:     "\n	-f		Mark entire filesystem (FAN_MARK_FILESYSTEM)"
//usage:     "\n	-c		Watch children on directory marks"
//usage:     "\n	-d		Include events on directories (FAN_ONDIR)"
//usage:     "\n	-p		Allow permission events (auto-responds FAN_ALLOW)"
//usage:     "\n	-u		Request unlimited fanotify queue and marks"
//usage:     "\n	-n COUNT	Exit after handling COUNT events"
//usage:     "\nMask letters (default amw0o):"
//usage:     "\n	a	Access (read)"
//usage:     "\n	m	Modify (write)"
//usage:     "\n	w	Close writable file"
//usage:     "\n	0	Close unwritable file"
//usage:     "\n	o	Open"
//usage:     "\n	x	Open for exec (Linux >= 5.0)"
//usage:     "\n	c	Watch children"
//usage:     "\n	d	Include directories"
//usage:     "\n	A	Access permission check"
//usage:     "\n	O	Open permission check"
//usage:     "\n	X	Open-exec permission check"
//usage:
//usage:#define fanotify_trivial_usage fanotifyd_trivial_usage
//usage:#define fanotify_full_usage fanotifyd_full_usage

#include "libbb.h"
#include <fcntl.h>
#include <sys/fanotify.h>

#ifndef FAN_OPEN_EXEC
# define FAN_OPEN_EXEC 0x1000
#endif
#ifndef FAN_OPEN_EXEC_PERM
# define FAN_OPEN_EXEC_PERM 0x40000
#endif
#ifndef FAN_MARK_FILESYSTEM
# define FAN_MARK_FILESYSTEM 0x100
#endif
#ifndef FAN_ALL_PERM_EXT
# define FAN_ALL_PERM_EXT (FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM)
#endif

struct fan_mask_map {
	char ch;
	unsigned long long bit;
	unsigned char report;
};

static const struct fan_mask_map fan_masks[] = {
	{ 'a', FAN_ACCESS,         1 },
	{ 'm', FAN_MODIFY,         1 },
	{ 'w', FAN_CLOSE_WRITE,    1 },
	{ '0', FAN_CLOSE_NOWRITE,  1 },
	{ 'o', FAN_OPEN,           1 },
	{ 'x', FAN_OPEN_EXEC,      1 },
	{ 'A', FAN_ACCESS_PERM,    1 },
	{ 'O', FAN_OPEN_PERM,      1 },
	{ 'X', FAN_OPEN_EXEC_PERM, 1 },
	{ 'q', FAN_Q_OVERFLOW,     1 },
	{ 'c', FAN_EVENT_ON_CHILD, 0 },
	{ 'd', FAN_ONDIR,          1 },
};

enum {
	OPT_m = (1 << 0),
	OPT_f = (1 << 1),
	OPT_c = (1 << 2),
	OPT_d = (1 << 3),
	OPT_p = (1 << 4),
	OPT_u = (1 << 5),
	OPT_n = (1 << 6),
};

/* Parse :MASK letters into fanotify mark bitmask and track permission-class requirement. */
static unsigned long long parse_fan_mask(const char *spec, unsigned long long base_extra,
					 smallint *need_perm)
{
	unsigned long long mask;

	if (!spec || !spec[0])
		return (unsigned long long)FAN_ALL_EVENTS | base_extra;

	mask = base_extra;
	while (*spec) {
		unsigned i;
		for (i = 0; i < ARRAY_SIZE(fan_masks); i++) {
			if (fan_masks[i].ch == *spec) {
				mask |= fan_masks[i].bit;
				if (fan_masks[i].bit & FAN_ALL_PERM_EXT)
					*need_perm = 1;
				break;
			}
		}
		if (i == ARRAY_SIZE(fan_masks))
			bb_error_msg_and_die("unknown fanotify mask '%c'", *spec);
		spec++;
	}
	return mask;
}

/* Format received metadata->mask into compact single-character event string. */
static void format_fan_events(unsigned long long mask, char *out, size_t out_sz)
{
	size_t pos = 0;
	unsigned i;

	for (i = 0; i < ARRAY_SIZE(fan_masks) && pos + 1 < out_sz; i++) {
		if (fan_masks[i].report && (mask & fan_masks[i].bit))
			out[pos++] = fan_masks[i].ch;
	}
	if (pos == 0 && out_sz > 1)
		out[pos++] = '?';
	out[pos] = '\0';
}

/* Resolve event file descriptor via /proc/self/fd without mutating fanotify fd state. */
static void resolve_fan_fd_path(int event_fd, char *out, size_t out_sz)
{
	char proc_fd[32];
	ssize_t rlen;

	if (event_fd == FAN_NOFD || event_fd < 0) {
		safe_strncpy(out, "(overflow)", out_sz);
		return;
	}

	snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", event_fd);
	rlen = readlink(proc_fd, out, out_sz - 1);
	if (rlen >= 0) {
		out[rlen] = '\0';
		return;
	}
	snprintf(out, out_sz, "[fd:%d]", event_fd);
}

/* Always reply FAN_ALLOW for permission events before closing fd so monitored tasks never hang. */
static void allow_perm_event(int fan_fd, int event_fd, unsigned long long mask)
{
	struct fanotify_response resp;

	if (event_fd < 0 || !(mask & FAN_ALL_PERM_EXT))
		return;
	resp.fd = event_fd;
	resp.response = FAN_ALLOW;
	/* Best-effort write; even if peer died we still close event_fd afterwards */
	full_write(fan_fd, &resp, sizeof(resp));
}

int fanotifyd_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int fanotifyd_main(int argc UNUSED_PARAM, char **argv)
{
	unsigned opts;
	const char *opt_n = NULL;
	unsigned long max_events = 0;
	unsigned long handled = 0;
	unsigned init_flags;
	unsigned event_flags;
	unsigned mark_flags;
	unsigned long long base_extra = 0;
	smallint need_perm = 0;
	int fan_fd;
	char **targets;
	char *prog;
	struct pollfd pfd;
	int i;

	opts = getopt32(argv, "^" "+mfcdpun:" "\0" "-2:m--f:f--m", &opt_n);
	argv += optind;
	if (!argv[0] || !argv[1])
		bb_show_usage();

	if (opts & OPT_n)
		max_events = xatoul_range(opt_n, 1, ULONG_MAX);
	if (opts & OPT_p)
		need_perm = 1;
	if (opts & OPT_c)
		base_extra |= FAN_EVENT_ON_CHILD;
	if (opts & OPT_d)
		base_extra |= FAN_ONDIR;

	prog = argv[0];
	targets = argv + 1;

	/* Pre-scan masks so permission flags select FAN_CLASS_CONTENT before fanotify_init(). */
	for (i = 0; targets[i]; i++) {
		char *colon = strrchr(targets[i], ':');
		if (colon && colon[1])
			parse_fan_mask(colon + 1, base_extra, &need_perm);
	}

	init_flags = FAN_CLOEXEC | (need_perm ? FAN_CLASS_CONTENT : FAN_CLASS_NOTIF);
	if (opts & OPT_u)
		init_flags |= FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS;

	event_flags = O_RDONLY | O_LARGEFILE | O_CLOEXEC;
	fan_fd = fanotify_init(init_flags, event_flags);
	if (fan_fd < 0)
		bb_simple_perror_msg_and_die("fanotify_init");

	mark_flags = FAN_MARK_ADD;
	if (opts & OPT_m)
		mark_flags |= FAN_MARK_MOUNT;
	else if (opts & OPT_f)
		mark_flags |= FAN_MARK_FILESYSTEM;

	for (i = 0; targets[i]; i++) {
		char *path = xstrdup(targets[i]);
		char *colon = strrchr(path, ':');
		unsigned long long mask;

		if (colon)
			*colon++ = '\0';
		mask = parse_fan_mask(colon, base_extra, &need_perm);
		if (fanotify_mark(fan_fd, mark_flags, mask, AT_FDCWD, path) < 0)
			bb_perror_msg_and_die("fanotify_mark(%s)", path);
		free(path);
	}

	bb_signals(BB_FATAL_SIGS, record_signo);
	pfd.fd = fan_fd;
	pfd.events = POLLIN;

	while (!bb_got_signal) {
		char ev_buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
		struct fanotify_event_metadata *meta;
		ssize_t len;
		int pr;

		pr = poll(&pfd, 1, -1);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr <= 0)
			break;

		len = safe_read(fan_fd, ev_buf, sizeof(ev_buf));
		if (len < 0) {
			bb_simple_perror_msg("read");
			break;
		}
		if (len == 0)
			break;

		meta = (struct fanotify_event_metadata *)ev_buf;
		while (FAN_EVENT_OK(meta, len)) {
			char events[32];
			char path_buf[PATH_MAX];
			char pid_buf[24];
			const char *args[5];

			if (meta->vers != FANOTIFY_METADATA_VERSION) {
				bb_simple_error_msg("fanotify metadata version mismatch");
				allow_perm_event(fan_fd, meta->fd, meta->mask);
				if (meta->fd >= 0)
					close(meta->fd);
				goto out;
			}

			format_fan_events(meta->mask, events, sizeof(events));
			resolve_fan_fd_path(meta->fd, path_buf, sizeof(path_buf));
			snprintf(pid_buf, sizeof(pid_buf), "%d", meta->pid);

			allow_perm_event(fan_fd, meta->fd, meta->mask);
			if (meta->fd >= 0)
				close(meta->fd);

			if (LONE_CHAR(prog, '-')) {
				printf("%s\t%s\t%s\n", events, pid_buf, path_buf);
				fflush(stdout);
			} else {
				args[0] = prog;
				args[1] = events;
				args[2] = path_buf;
				args[3] = pid_buf;
				args[4] = NULL;
				spawn_and_wait((char **)args);
			}

			handled++;
			if (max_events && handled >= max_events)
				goto out;

			meta = FAN_EVENT_NEXT(meta, len);
		}
	}

 out:
	close(fan_fd);
	return bb_got_signal;
}
