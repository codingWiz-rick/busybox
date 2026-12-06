/* vi: set sw=4 ts=4: */
/*
 * portsmon - Pure Event-Driven Kernel Socket Bind / Port Monitor
 *
 * Uses epoll_wait(..., -1) on NETLINK_CONNECTOR (CN_IDX_PORTS=2, provided by
 * kroot_poly_procevents) to receive real-time in-kernel bind() notifications
 * with zero timers, zero /proc/net scans, and zero polling.
 *
 * Supports allowed-port policy (-a PORTS), automatic SIGKILL of unauthorized
 * binders (-K), JSON-lines output (-j), and hook execution (PORTSMON_*).
 *
 * Licensed under GPLv2 or later.
 */

//config:config PORTSMON
//config:	bool "portsmon (Pure event-driven kernel port bind monitor)"
//config:	default y
//config:	help
//config:	  Monitors NETLINK_CONNECTOR (CN_IDX_PORTS) via epoll_wait(..., -1)
//config:	  for real-time socket bind() events from kroot. Supports allowlist
//config:	  checking (-a), auto-SIGKILL (-K), JSON output (-j), and hooks.

//applet:IF_PORTSMON(APPLET(portsmon, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_PORTSMON) += portsmon.o

//usage:#define portsmon_trivial_usage
//usage:       "[-Kujq] [-a PORTS] [-p COMM] [-b KB] [PROG ARGS...]"
//usage:#define portsmon_full_usage "\n\n"
//usage:       "Monitor real-time socket bind() events from kroot via epoll (zero polling).\n"
//usage:     "\nOptions:"
//usage:     "\n	-a PORTS	Comma-separated allowed TCP/UDP ports"
//usage:     "\n	-K		SIGKILL PIDs binding ports not in -a PORTS"
//usage:     "\n	-u		Only report unauthorized ports (not in -a PORTS)"
//usage:     "\n	-p COMM		Filter events by process comm"
//usage:     "\n	-j		Output JSON event lines"
//usage:     "\n	-q		Quiet mode (suppress stdout)"
//usage:     "\n	-b KB		Netlink socket receive buffer size in KiB"
//usage:     "\n"
//usage:     "\nHook:"
//usage:     "\n	If PROG [ARGS...] is given, runs it per matched event with:"
//usage:     "\n	PORTSMON_EVENT, PORTSMON_PID, PORTSMON_TGID, PORTSMON_UID,"
//usage:     "\n	PORTSMON_FAMILY, PORTSMON_ADDR, PORTSMON_PORT, PORTSMON_COMM,"
//usage:     "\n	PORTSMON_ALLOWED"

#include "libbb.h"

#include <arpa/inet.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define KROOT_CN_IDX_PORTS    2U
#define KROOT_CN_VAL_PORTS    1U
#define KROOT_PORT_EVENT_BIND 1U
#define MAX_ALLOWED_PORTS     64

struct kroot_port_event {
	uint32_t what;
	int32_t  pid;
	int32_t  tgid;
	uint32_t uid;
	uint16_t family;
	uint16_t port;
	uint8_t  addr[16];
	char     comm[16];
};

struct portsmon_cfg {
	uint16_t allowed[MAX_ALLOWED_PORTS];
	int num_allowed;
	smallint kill_unauth;
	smallint unauth_only;
	smallint json_out;
	smallint quiet;
	const char *flt_comm;
	int rcvbuf_kb;
	char **hook_argv;
};

static volatile sig_atomic_t g_stop;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void parse_allowed_ports(struct portsmon_cfg *cfg, char *spec)
{
	char *tok, *save = NULL;

	for (tok = strtok_r(spec, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		unsigned long v;
		char *end;

		if (!*tok)
			continue;
		v = strtoul(tok, &end, 10);
		if (end == tok || *end != '\0' || v == 0 || v > 65535)
			bb_error_msg_and_die("portsmon: invalid port '%s'", tok);
		if (cfg->num_allowed >= MAX_ALLOWED_PORTS)
			bb_error_msg_and_die("portsmon: too many allowed ports (max %d)", MAX_ALLOWED_PORTS);
		cfg->allowed[cfg->num_allowed++] = (uint16_t)v;
	}
}

static int is_port_allowed(const struct portsmon_cfg *cfg, uint16_t port)
{
	int i;

	if (cfg->num_allowed == 0)
		return 1;
	for (i = 0; i < cfg->num_allowed; i++) {
		if (cfg->allowed[i] == port)
			return 1;
	}
	return 0;
}

static void run_hook(const struct portsmon_cfg *cfg, const char *ev_name,
		     const struct kroot_port_event *ev, const char *fam_str,
		     const char *addr_str, int allowed)
{
	pid_t cpid;
	int st;

	if (!cfg->hook_argv || !cfg->hook_argv[0])
		return;

	cpid = fork();
	if (cpid < 0)
		return;
	if (cpid == 0) {
		char b_pid[16], b_tgid[16], b_uid[16], b_port[8];
		snprintf(b_pid, sizeof(b_pid), "%d", (int)ev->pid);
		snprintf(b_tgid, sizeof(b_tgid), "%d", (int)ev->tgid);
		snprintf(b_uid, sizeof(b_uid), "%u", (unsigned)ev->uid);
		snprintf(b_port, sizeof(b_port), "%u", (unsigned)ev->port);
		setenv("PORTSMON_EVENT", ev_name, 1);
		setenv("PORTSMON_PID", b_pid, 1);
		setenv("PORTSMON_TGID", b_tgid, 1);
		setenv("PORTSMON_UID", b_uid, 1);
		setenv("PORTSMON_FAMILY", fam_str, 1);
		setenv("PORTSMON_ADDR", addr_str, 1);
		setenv("PORTSMON_PORT", b_port, 1);
		setenv("PORTSMON_COMM", ev->comm, 1);
		setenv("PORTSMON_ALLOWED", allowed ? "1" : "0", 1);
		execvp(cfg->hook_argv[0], cfg->hook_argv);
		_exit(127);
	}
	while (waitpid(cpid, &st, 0) < 0) {
		if (errno != EINTR)
			break;
	}
}

static void handle_port_event(const struct portsmon_cfg *cfg, const struct kroot_port_event *ev)
{
	char addr_str[INET6_ADDRSTRLEN];
	const char *fam_str;
	int allowed;
	const char *ev_name = "BIND";

	if (ev->what != KROOT_PORT_EVENT_BIND || ev->port == 0)
		return;
	if (cfg->flt_comm && strcmp(ev->comm, cfg->flt_comm) != 0)
		return;

	if (ev->family == AF_INET) {
		fam_str = "ipv4";
		if (!inet_ntop(AF_INET, ev->addr, addr_str, sizeof(addr_str)))
			snprintf(addr_str, sizeof(addr_str), "0.0.0.0");
	} else if (ev->family == AF_INET6) {
		fam_str = "ipv6";
		if (!inet_ntop(AF_INET6, ev->addr, addr_str, sizeof(addr_str)))
			snprintf(addr_str, sizeof(addr_str), "::");
	} else {
		return;
	}

	allowed = is_port_allowed(cfg, ev->port);
	if (cfg->unauth_only && allowed)
		return;

	if (!allowed && cfg->kill_unauth && ev->pid > 1) {
		kill((pid_t)ev->pid, SIGKILL);
		ev_name = "KILL";
	}

	if (!cfg->quiet) {
		if (cfg->json_out) {
			printf("{\"event\":\"%s\",\"pid\":%d,\"tgid\":%d,\"uid\":%u,\"family\":\"%s\",\"addr\":\"%s\",\"port\":%u,\"comm\":\"%s\",\"allowed\":%s}\n",
			       ev_name, (int)ev->pid, (int)ev->tgid, (unsigned)ev->uid,
			       fam_str, addr_str, (unsigned)ev->port, ev->comm,
			       allowed ? "true" : "false");
		} else {
			printf("portsmon: %s %s %s:%u pid=%d uid=%u comm=%s allowed=%d\n",
			       ev_name, fam_str, addr_str, (unsigned)ev->port,
			       (int)ev->pid, (unsigned)ev->uid,
			       ev->comm[0] ? ev->comm : "-", allowed);
		}
		fflush(stdout);
	}

	run_hook(cfg, ev_name, ev, fam_str, addr_str, allowed);
}

int portsmon_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int portsmon_main(int argc, char **argv)
{
	struct portsmon_cfg cfg;
	struct sockaddr_nl sa;
	int opt, nl_sock = -1, epfd = -1;
	char buf[8192];

	memset(&cfg, 0, sizeof(cfg));

	while ((opt = getopt(argc, argv, "+Kujqa:p:b:")) != -1) {
		switch (opt) {
		case 'K':
			cfg.kill_unauth = 1;
			break;
		case 'u':
			cfg.unauth_only = 1;
			break;
		case 'j':
			cfg.json_out = 1;
			break;
		case 'q':
			cfg.quiet = 1;
			break;
		case 'a':
			parse_allowed_ports(&cfg, optarg);
			break;
		case 'p':
			cfg.flt_comm = optarg;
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

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	nl_sock = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_CONNECTOR);
	if (nl_sock < 0)
		bb_perror_msg_and_die("portsmon: socket(NETLINK_CONNECTOR)");

	if (cfg.rcvbuf_kb > 0) {
		int sz = cfg.rcvbuf_kb * 1024;
		setsockopt(nl_sock, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	}

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_pid = (uint32_t)getpid();
	sa.nl_groups = 1U << (KROOT_CN_IDX_PORTS - 1U);

	if (bind(nl_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		bb_perror_msg_and_die("portsmon: bind(NETLINK_CONNECTOR)");

	epfd = epoll_create1(EPOLL_CLOEXEC);
	if (epfd < 0)
		bb_perror_msg_and_die("portsmon: epoll_create1");

	{
		struct epoll_event ev;
		memset(&ev, 0, sizeof(ev));
		ev.events = EPOLLIN;
		ev.data.fd = nl_sock;
		epoll_ctl(epfd, EPOLL_CTL_ADD, nl_sock, &ev);
	}

	while (!g_stop) {
		struct epoll_event evs[4];
		int n = epoll_wait(epfd, evs, 4, -1);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		for (;;) {
			ssize_t len = recv(nl_sock, buf, sizeof(buf), MSG_DONTWAIT);
			struct nlmsghdr *nlh;

			if (len <= 0)
				break;

			for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)len); nlh = NLMSG_NEXT(nlh, len)) {
				struct cn_msg *cn;
				const struct kroot_port_event *pev;

				if (nlh->nlmsg_type == NLMSG_ERROR || nlh->nlmsg_type == NLMSG_NOOP)
					continue;
				if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*cn)))
					continue;

				cn = (struct cn_msg *)NLMSG_DATA(nlh);
				if (cn->id.idx != KROOT_CN_IDX_PORTS || cn->id.val != KROOT_CN_VAL_PORTS)
					continue;
				if (cn->len < sizeof(*pev))
					continue;

				pev = (const struct kroot_port_event *)cn->data;
				handle_port_event(&cfg, pev);
			}
		}
	}

	close(epfd);
	close(nl_sock);
	return EXIT_SUCCESS;
}
