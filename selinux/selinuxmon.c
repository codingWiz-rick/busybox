/* vi: set sw=4 ts=4: */
/*
 * selinuxmon - Pure Event-Driven SELinux Netlink & AVC Monitor
 *
 * Uses epoll_wait(..., -1) (zero timers, zero polling) on:
 *   - NETLINK_SELINUX (SELNL_GRP_AVC): SETENFORCE and POLICYLOAD events
 *   - NETLINK_AUDIT (AUDIT_NLGRP_READLOG): live AUDIT_AVC / AUDIT_SELINUX_ERR
 *   - Optional /dev/kmsg (-k): live kernel printk "avc:" lines
 *
 * Supports enforce-mode locking (-E 0|1), AVC filtering (-s/-t/-c/-p/-d),
 * JSON-lines output (-j), and hook execution with SELINUXMON_* env vars.
 *
 * Licensed under GPLv2 or later.
 */

//config:config SELINUXMON
//config:	bool "selinuxmon (Pure event-driven SELinux netlink & AVC monitor)"
//config:	default y
//config:	help
//config:	  Monitors NETLINK_SELINUX, NETLINK_AUDIT, and optional /dev/kmsg via
//config:	  epoll_wait(..., -1) for SELinux mode changes, policy loads, and AVC
//config:	  denials. Supports enforce locking (-E 0|1), filtering, JSON output,
//config:	  and hook execution.

//applet:IF_SELINUXMON(APPLET(selinuxmon, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_SELINUXMON) += selinuxmon.o

//usage:#define selinuxmon_trivial_usage
//usage:       "[-1dkjq] [-E 0|1] [-s SCONT] [-t TCONT] [-c CLASS] [-p COMM] [-b KB] [PROG ARGS...]"
//usage:#define selinuxmon_full_usage "\n\n"
//usage:       "Monitor SELinux netlink & AVC events via epoll (zero polling).\n"
//usage:     "\nOptions:"
//usage:     "\n	-E 0|1		Enforce-lock: restore /sys/fs/selinux/enforce on flip"
//usage:     "\n	-k		Also watch /dev/kmsg for new avc: denied lines"
//usage:     "\n	-d		Show enforced denials only (skip permissive=1)"
//usage:     "\n	-s SCONT	Filter AVC by source context substring"
//usage:     "\n	-t TCONT	Filter AVC by target context substring"
//usage:     "\n	-c CLASS	Filter AVC by target class (tclass)"
//usage:     "\n	-p COMM		Filter AVC by process comm"
//usage:     "\n	-1		Print current SELinux status and exit"
//usage:     "\n	-j		Output JSON event lines"
//usage:     "\n	-q		Quiet mode (suppress stdout)"
//usage:     "\n	-b KB		Netlink socket receive buffer size in KiB"
//usage:     "\n"
//usage:     "\nHook:"
//usage:     "\n	If PROG [ARGS...] is given, runs it per matched event with:"
//usage:     "\n	SELINUXMON_EVENT, SELINUXMON_ENFORCE, SELINUXMON_SCONTEXT,"
//usage:     "\n	SELINUXMON_TCONTEXT, SELINUXMON_TCLASS, SELINUXMON_PID,"
//usage:     "\n	SELINUXMON_COMM"

#include "libbb.h"

#include <linux/audit.h>
#include <linux/netlink.h>
#include <linux/selinux_netlink.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/wait.h>

#ifndef SELNL_GRP_AVC
#define SELNL_GRP_AVC 1
#endif

#ifndef AUDIT_NLGRP_READLOG
#define AUDIT_NLGRP_READLOG 1
#endif

struct selinuxmon_cfg {
	int enforce_lock; /* -1 = disabled, 0 = permissive, 1 = enforcing */
	smallint watch_kmsg;
	smallint denials_only;
	smallint one_shot;
	smallint json_out;
	smallint quiet;
	const char *flt_scont;
	const char *flt_tcont;
	const char *flt_tclass;
	const char *flt_comm;
	int rcvbuf_kb;
	char **hook_argv;
};

struct avc_fields {
	char action[32];
	char pid[16];
	char comm[64];
	char scontext[128];
	char tcontext[128];
	char tclass[64];
	int permissive;
};

static volatile sig_atomic_t g_stop;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static int read_sysfs_int(const char *path, int fallback)
{
	char buf[32];
	ssize_t n;
	int fd = open(path, O_RDONLY);

	if (fd < 0)
		return fallback;
	n = safe_read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return fallback;
	buf[n] = '\0';
	return atoi(buf);
}

static int write_selinux_enforce(int val)
{
	char buf[4];
	int fd = open("/sys/fs/selinux/enforce", O_WRONLY);
	ssize_t wr;

	if (fd < 0)
		return -1;
	buf[0] = val ? '1' : '0';
	buf[1] = '\n';
	wr = full_write(fd, buf, 2);
	close(fd);
	return (wr == 2) ? 0 : -1;
}

/* Extract key=value or key="value" token from audit/avc text safely. */
static void extract_kv(const char *line, const char *key, char *out, size_t out_sz)
{
	size_t klen = strlen(key);
	const char *p = line;

	out[0] = '\0';
	while ((p = strstr(p, key)) != NULL) {
		if ((p == line || p[-1] == ' ' || p[-1] == '\t') && p[klen] == '=') {
			const char *v = p + klen + 1;
			size_t i = 0;

			if (*v == '"') {
				v++;
				while (*v && *v != '"' && i < out_sz - 1)
					out[i++] = *v++;
			} else {
				while (*v && *v != ' ' && *v != '\t' && *v != '\r' && *v != '\n' && i < out_sz - 1)
					out[i++] = *v++;
			}
			out[i] = '\0';
			return;
		}
		p += klen;
	}
}

static void parse_avc_line(const char *msg, struct avc_fields *avc)
{
	const char *p;
	char perm_buf[8];

	memset(avc, 0, sizeof(*avc));
	avc->permissive = -1;

	if (strstr(msg, "avc:  denied") || strstr(msg, "avc: denied"))
		snprintf(avc->action, sizeof(avc->action), "denied");
	else if (strstr(msg, "avc:  granted") || strstr(msg, "avc: granted"))
		snprintf(avc->action, sizeof(avc->action), "granted");
	else
		snprintf(avc->action, sizeof(avc->action), "avc");

	extract_kv(msg, "pid", avc->pid, sizeof(avc->pid));
	extract_kv(msg, "comm", avc->comm, sizeof(avc->comm));
	extract_kv(msg, "scontext", avc->scontext, sizeof(avc->scontext));
	extract_kv(msg, "tcontext", avc->tcontext, sizeof(avc->tcontext));
	extract_kv(msg, "tclass", avc->tclass, sizeof(avc->tclass));
	extract_kv(msg, "permissive", perm_buf, sizeof(perm_buf));
	if (perm_buf[0])
		avc->permissive = atoi(perm_buf);

	/* Fall back to audit pid= if absent from avc payload */
	if (!avc->pid[0]) {
		p = strstr(msg, "pid=");
		if (p)
			extract_kv(p, "pid", avc->pid, sizeof(avc->pid));
	}
}

static int avc_matches_filter(const struct selinuxmon_cfg *cfg, const struct avc_fields *avc)
{
	if (cfg->denials_only && (strcmp(avc->action, "denied") != 0 || avc->permissive == 1))
		return 0;
	if (cfg->flt_scont && (!avc->scontext[0] || !strstr(avc->scontext, cfg->flt_scont)))
		return 0;
	if (cfg->flt_tcont && (!avc->tcontext[0] || !strstr(avc->tcontext, cfg->flt_tcont)))
		return 0;
	if (cfg->flt_tclass && (!avc->tclass[0] || strcmp(avc->tclass, cfg->flt_tclass) != 0))
		return 0;
	if (cfg->flt_comm && (!avc->comm[0] || strcmp(avc->comm, cfg->flt_comm) != 0))
		return 0;
	return 1;
}

static void run_hook(const struct selinuxmon_cfg *cfg, const char *event,
		     int enforce, const struct avc_fields *avc)
{
	pid_t pid;
	int status;

	if (!cfg->hook_argv || !cfg->hook_argv[0])
		return;

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		char enf_str[8];
		snprintf(enf_str, sizeof(enf_str), "%d", enforce);
		setenv("SELINUXMON_EVENT", event, 1);
		setenv("SELINUXMON_ENFORCE", enf_str, 1);
		setenv("SELINUXMON_SCONTEXT", avc ? avc->scontext : "", 1);
		setenv("SELINUXMON_TCONTEXT", avc ? avc->tcontext : "", 1);
		setenv("SELINUXMON_TCLASS", avc ? avc->tclass : "", 1);
		setenv("SELINUXMON_PID", avc ? avc->pid : "", 1);
		setenv("SELINUXMON_COMM", avc ? avc->comm : "", 1);
		execvp(cfg->hook_argv[0], cfg->hook_argv);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			break;
	}
}

static void emit_mode_event(const struct selinuxmon_cfg *cfg, const char *event,
			    int val, int restored)
{
	if (!cfg->quiet) {
		if (cfg->json_out) {
			printf("{\"event\":\"%s\",\"val\":%d,\"restored\":%s}\n",
			       event, val, restored ? "true" : "false");
		} else {
			printf("selinuxmon: %s val=%d%s\n",
			       event, val, restored ? " (restored)" : "");
		}
		fflush(stdout);
	}
	run_hook(cfg, event, val, NULL);
}

static void emit_avc_event(const struct selinuxmon_cfg *cfg, const char *event,
			   const struct avc_fields *avc)
{
	int enforce = read_sysfs_int("/sys/fs/selinux/enforce", -1);

	if (!cfg->quiet) {
		if (cfg->json_out) {
			printf("{\"event\":\"%s\",\"action\":\"%s\",\"pid\":\"%s\",\"comm\":\"%s\",\"scontext\":\"%s\",\"tcontext\":\"%s\",\"tclass\":\"%s\",\"permissive\":%d}\n",
			       event, avc->action, avc->pid, avc->comm,
			       avc->scontext, avc->tcontext, avc->tclass, avc->permissive);
		} else {
			printf("selinuxmon: %s %s pid=%s comm=%s scontext=%s tcontext=%s tclass=%s permissive=%d\n",
			       event, avc->action,
			       avc->pid[0] ? avc->pid : "-",
			       avc->comm[0] ? avc->comm : "-",
			       avc->scontext[0] ? avc->scontext : "-",
			       avc->tcontext[0] ? avc->tcontext : "-",
			       avc->tclass[0] ? avc->tclass : "-",
			       avc->permissive);
		}
		fflush(stdout);
	}
	run_hook(cfg, event, enforce, avc);
}

static int open_netlink_mcast(int proto, unsigned int groups, int rcvbuf_kb)
{
	struct sockaddr_nl sa;
	int fd;

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
	if (fd < 0)
		return -1;

	if (rcvbuf_kb > 0) {
		int sz = rcvbuf_kb * 1024;
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	}

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = groups;

	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void handle_selinux_nl(int fd, const struct selinuxmon_cfg *cfg)
{
	char buf[4096];

	for (;;) {
		ssize_t len = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
		struct nlmsghdr *nlh;

		if (len <= 0)
			break;

		for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)len); nlh = NLMSG_NEXT(nlh, len)) {
			if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR)
				continue;

			if (nlh->nlmsg_type == SELNL_MSG_SETENFORCE &&
			    nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct selnl_msg_setenforce))) {
				const struct selnl_msg_setenforce *msg = NLMSG_DATA(nlh);
				int restored = 0;

				if (cfg->enforce_lock >= 0 && msg->val != cfg->enforce_lock) {
					if (write_selinux_enforce(cfg->enforce_lock) == 0)
						restored = 1;
				}
				emit_mode_event(cfg, "SETENFORCE", msg->val, restored);
			} else if (nlh->nlmsg_type == SELNL_MSG_POLICYLOAD &&
				   nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct selnl_msg_policyload))) {
				const struct selnl_msg_policyload *msg = NLMSG_DATA(nlh);
				emit_mode_event(cfg, "POLICYLOAD", (int)msg->seqno, 0);
			}
		}
	}
}

static void handle_audit_nl(int fd, const struct selinuxmon_cfg *cfg)
{
	char buf[8192];

	for (;;) {
		ssize_t len = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
		struct nlmsghdr *nlh;

		if (len <= 0)
			break;

		for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)len); nlh = NLMSG_NEXT(nlh, len)) {
			size_t pay_len;
			char text[4096];

			if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR)
				continue;
			if (nlh->nlmsg_type != AUDIT_AVC &&
			    nlh->nlmsg_type != AUDIT_USER_AVC &&
			    nlh->nlmsg_type != AUDIT_SELINUX_ERR)
				continue;

			pay_len = NLMSG_PAYLOAD(nlh, 0);
			if (pay_len == 0)
				continue;
			if (pay_len >= sizeof(text))
				pay_len = sizeof(text) - 1;
			memcpy(text, NLMSG_DATA(nlh), pay_len);
			text[pay_len] = '\0';

			{
				struct avc_fields avc;
				parse_avc_line(text, &avc);
				if (avc_matches_filter(cfg, &avc))
					emit_avc_event(cfg, "AVC", &avc);
			}
		}
	}
}

static void handle_kmsg(int fd, const struct selinuxmon_cfg *cfg)
{
	char buf[4096];

	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);
		if (n <= 0)
			break;
		buf[n] = '\0';
		if (strstr(buf, "avc:") == NULL)
			continue;
		{
			struct avc_fields avc;
			parse_avc_line(buf, &avc);
			if (avc_matches_filter(cfg, &avc))
				emit_avc_event(cfg, "KMSG_AVC", &avc);
		}
	}
}

int selinuxmon_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int selinuxmon_main(int argc, char **argv)
{
	struct selinuxmon_cfg cfg;
	int opt;
	int epfd = -1, sel_fd = -1, aud_fd = -1, kmsg_fd = -1;

	memset(&cfg, 0, sizeof(cfg));
	cfg.enforce_lock = -1;

	while ((opt = getopt(argc, argv, "+E:kds:t:c:p:1jqb:")) != -1) {
		switch (opt) {
		case 'E':
			cfg.enforce_lock = xatoi_range(optarg, 0, 1);
			break;
		case 'k':
			cfg.watch_kmsg = 1;
			break;
		case 'd':
			cfg.denials_only = 1;
			break;
		case 's':
			cfg.flt_scont = optarg;
			break;
		case 't':
			cfg.flt_tcont = optarg;
			break;
		case 'c':
			cfg.flt_tclass = optarg;
			break;
		case 'p':
			cfg.flt_comm = optarg;
			break;
		case '1':
			cfg.one_shot = 1;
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
		default:
			bb_show_usage();
		}
	}

	if (optind < argc)
		cfg.hook_argv = &argv[optind];

	if (cfg.enforce_lock >= 0) {
		int cur = read_sysfs_int("/sys/fs/selinux/enforce", -1);
		if (cur >= 0 && cur != cfg.enforce_lock) {
			if (write_selinux_enforce(cfg.enforce_lock) == 0)
				emit_mode_event(&cfg, "SETENFORCE", cur, 1);
		}
	}

	if (cfg.one_shot) {
		int enf = read_sysfs_int("/sys/fs/selinux/enforce", -1);
		int deny = read_sysfs_int("/sys/fs/selinux/deny_unknown", -1);
		int mls = read_sysfs_int("/sys/fs/selinux/mls", -1);

		if (!cfg.quiet) {
			if (cfg.json_out) {
				printf("{\"event\":\"STATUS\",\"enforce\":%d,\"deny_unknown\":%d,\"mls\":%d}\n",
				       enf, deny, mls);
			} else {
				printf("selinuxmon: enforce=%d deny_unknown=%d mls=%d\n",
				       enf, deny, mls);
			}
		}
		return EXIT_SUCCESS;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	epfd = epoll_create1(EPOLL_CLOEXEC);
	if (epfd < 0)
		bb_perror_msg_and_die("selinuxmon: epoll_create1");

	sel_fd = open_netlink_mcast(NETLINK_SELINUX, SELNL_GRP_AVC, cfg.rcvbuf_kb);
	if (sel_fd >= 0) {
		struct epoll_event ev;
		memset(&ev, 0, sizeof(ev));
		ev.events = EPOLLIN;
		ev.data.fd = sel_fd;
		epoll_ctl(epfd, EPOLL_CTL_ADD, sel_fd, &ev);
	}

	aud_fd = open_netlink_mcast(NETLINK_AUDIT, AUDIT_NLGRP_READLOG, cfg.rcvbuf_kb);
	if (aud_fd >= 0) {
		struct epoll_event ev;
		memset(&ev, 0, sizeof(ev));
		ev.events = EPOLLIN;
		ev.data.fd = aud_fd;
		epoll_ctl(epfd, EPOLL_CTL_ADD, aud_fd, &ev);
	}

	if (cfg.watch_kmsg) {
		kmsg_fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (kmsg_fd >= 0) {
			struct epoll_event ev;
			lseek(kmsg_fd, 0, SEEK_END);
			memset(&ev, 0, sizeof(ev));
			ev.events = EPOLLIN;
			ev.data.fd = kmsg_fd;
			epoll_ctl(epfd, EPOLL_CTL_ADD, kmsg_fd, &ev);
		}
	}

	if (sel_fd < 0 && aud_fd < 0 && kmsg_fd < 0)
		bb_error_msg_and_die("selinuxmon: no SELinux/audit/kmsg event source available");

	while (!g_stop) {
		struct epoll_event evs[8];
		int n, i;

		n = epoll_wait(epfd, evs, 8, -1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		for (i = 0; i < n; i++) {
			int fd = evs[i].data.fd;
			if (fd == sel_fd)
				handle_selinux_nl(sel_fd, &cfg);
			else if (fd == aud_fd)
				handle_audit_nl(aud_fd, &cfg);
			else if (fd == kmsg_fd)
				handle_kmsg(kmsg_fd, &cfg);
		}
	}

	if (kmsg_fd >= 0) close(kmsg_fd);
	if (aud_fd >= 0) close(aud_fd);
	if (sel_fd >= 0) close(sel_fd);
	close(epfd);

	return EXIT_SUCCESS;
}
