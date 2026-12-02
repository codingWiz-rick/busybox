/* vi: set sw=4 ts=4: */
/*
 * generic netlink event listener applet
 * monitors any kernel netlink protocol and prints or dispatches messages
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config NETLINK
//config:	bool "netlink (4.6 kb)"
//config:	default y
//config:	help
//config:	Generic netlink socket monitor. Listens on any netlink protocol
//config:	(uevent, proc, route, audit, generic, selinux, netfilter, etc.) and
//config:	prints decoded messages or invokes PROG per notification.
//config:
//config:config PROCEVENTS
//config:	bool "procevents alias (0 kb)"
//config:	default y
//config:	depends on NETLINK
//config:	help
//config:	Enable 'procevents' applet alias defaulting to kernel proc events
//config:	(NETLINK_CONNECTOR CN_IDX_PROC).

//applet:IF_NETLINK(APPLET(netlink, BB_DIR_SBIN, BB_SUID_DROP))
//applet:IF_PROCEVENTS(APPLET_ODDNAME(procevents, netlink, BB_DIR_SBIN, BB_SUID_DROP, netlink))

//kbuild:lib-$(CONFIG_NETLINK) += netlink.o

//usage:#define netlink_trivial_usage
//usage:	"[-x] [-p PROTO] [-g GROUPS] [-G GRP,...] [-b RCVBUF_KB] [-n COUNT] [PROG ARGS...]"
//usage:#define netlink_full_usage "\n\n"
//usage:       "Monitor kernel netlink notifications.\n"
//usage:     "\nOptions:"
//usage:     "\n	-p PROTO	Protocol name or number (default: uevent)"
//usage:     "\n			(uevent, proc, route, audit, netfilter, generic, selinux,"
//usage:     "\n			 sock_diag, xfrm, connector, nflog, iscsi, crypto)"
//usage:     "\n	-g GROUPS	Multicast group bitmask (hex or dec)"
//usage:     "\n	-G GRP,...	Comma-separated netlink group IDs (>31 supported)"
//usage:     "\n	-b KB		Socket receive buffer size in KiB"
//usage:     "\n	-n COUNT	Exit after receiving COUNT messages"
//usage:     "\n	-x		Hex-dump payload bytes for binary netlink protocols"
//usage:
//usage:#define procevents_trivial_usage netlink_trivial_usage
//usage:#define procevents_full_usage netlink_full_usage

#include "libbb.h"
#include "common_bufsiz.h"
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/connector.h>
#include <linux/cn_proc.h>

#ifndef SOL_NETLINK
# define SOL_NETLINK 270
#endif
#ifndef NETLINK_ADD_MEMBERSHIP
# define NETLINK_ADD_MEMBERSHIP 1
#endif
#ifndef MAX_LINKS
# define MAX_LINKS 32
#endif
#ifndef IFF_UP
# define IFF_UP 0x1
#endif
#ifndef IFF_LOWER_UP
# define IFF_LOWER_UP 0x10000
#endif

struct nl_proto_entry {
	const char *name;
	int proto;
	unsigned default_groups;
};

static const struct nl_proto_entry nl_protos[] = {
	{ "route",      NETLINK_ROUTE,          RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR },
	{ "rtnetlink",  NETLINK_ROUTE,          RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR },
	{ "usersock",   NETLINK_USERSOCK,       0 },
#ifdef NETLINK_FIREWALL
	{ "firewall",   NETLINK_FIREWALL,       0 },
#endif
#ifdef NETLINK_SOCK_DIAG
	{ "sock_diag",  NETLINK_SOCK_DIAG,      0 },
	{ "inet_diag",  NETLINK_SOCK_DIAG,      0 },
#endif
	{ "nflog",      NETLINK_NFLOG,          0 },
	{ "xfrm",       NETLINK_XFRM,           0 },
	{ "selinux",    NETLINK_SELINUX,        1 },
	{ "iscsi",      NETLINK_ISCSI,          0 },
	{ "audit",      NETLINK_AUDIT,          1 },
	{ "fib_lookup", NETLINK_FIB_LOOKUP,     0 },
	{ "connector",  NETLINK_CONNECTOR,      1 },
	{ "proc",       NETLINK_CONNECTOR,      CN_IDX_PROC },
	{ "procevents", NETLINK_CONNECTOR,      CN_IDX_PROC },
	{ "cn_proc",    NETLINK_CONNECTOR,      CN_IDX_PROC },
	{ "netfilter",  NETLINK_NETFILTER,      0 },
	{ "uevent",     NETLINK_KOBJECT_UEVENT, 1 },
	{ "kobject",    NETLINK_KOBJECT_UEVENT, 1 },
	{ "generic",    NETLINK_GENERIC,        0 },
	{ "genl",       NETLINK_GENERIC,        0 },
#ifdef NETLINK_CRYPTO
	{ "crypto",     NETLINK_CRYPTO,         0 },
#endif
};

enum {
	NL_OPT_p = (1 << 0),
	NL_OPT_g = (1 << 1),
	NL_OPT_G = (1 << 2),
	NL_OPT_b = (1 << 3),
	NL_OPT_n = (1 << 4),
	NL_OPT_x = (1 << 5),
	NL_MAX_ENV = COMMON_BUFSIZE / sizeof(char *) - 1,
	NL_DEF_UEVENT_RCVBUF = 128 * 1024 * 1024,
	NL_DEF_OTHER_RCVBUF  = 2 * 1024 * 1024,
	NL_READ_BUF_SZ = 32 * 1024,
};

static int is_proc_proto_name(const char *arg)
{
	return arg && (strcasecmp(arg, "proc") == 0 ||
		       strcasecmp(arg, "procevents") == 0 ||
		       strcasecmp(arg, "cn_proc") == 0);
}

static int parse_nl_proto(const char *arg, unsigned *def_groups, const char **name_out)
{
	unsigned i;

	if (!arg || !arg[0]) {
		*def_groups = 1;
		*name_out = "uevent";
		return NETLINK_KOBJECT_UEVENT;
	}

	for (i = 0; i < ARRAY_SIZE(nl_protos); i++) {
		if (strcasecmp(arg, nl_protos[i].name) == 0) {
			*def_groups = nl_protos[i].default_groups;
			*name_out = nl_protos[i].name;
			return nl_protos[i].proto;
		}
	}

	*def_groups = 0;
	*name_out = arg;
	return xatoi_range(arg, 0, MAX_LINKS - 1);
}

static void send_proc_cn_mcast(int fd, enum proc_cn_mcast_op op, int fatal)
{
	char pkt[NLMSG_SPACE(sizeof(struct cn_msg) + sizeof(enum proc_cn_mcast_op))];
	struct nlmsghdr *nlh = (struct nlmsghdr *)pkt;
	struct cn_msg *cn;

	memset(pkt, 0, sizeof(pkt));
	nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(op));
	nlh->nlmsg_type = NLMSG_DONE;
	nlh->nlmsg_pid = getpid();

	cn = (struct cn_msg *)NLMSG_DATA(nlh);
	cn->id.idx = CN_IDX_PROC;
	cn->id.val = CN_VAL_PROC;
	cn->len = sizeof(op);
	memcpy(cn->data, &op, sizeof(op));

	if (send(fd, pkt, nlh->nlmsg_len, 0) < 0 && fatal)
		bb_simple_perror_msg_and_die("PROC_CN_MCAST_LISTEN");
}

static void handle_proc_event_msg(char *buf, ssize_t len, char **prog_argv,
				  unsigned long *count, unsigned long max_count)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	int rem = (int)len;

	while (NLMSG_OK(nlh, rem)) {
		if (nlh->nlmsg_type == NLMSG_ERROR) {
			if (nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
				struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
				if (err->error < 0)
					bb_error_msg("proc connector error: %s", strerror(-err->error));
			}
		} else if (nlh->nlmsg_type != NLMSG_NOOP &&
			   nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct cn_msg))) {
			struct cn_msg *cn = (struct cn_msg *)NLMSG_DATA(nlh);
			size_t cn_payload = (size_t)nlh->nlmsg_len - NLMSG_LENGTH(sizeof(struct cn_msg));

			if (cn->id.idx == CN_IDX_PROC && cn->id.val == CN_VAL_PROC &&
			    cn->len <= cn_payload &&
			    cn->len >= offsetof(struct proc_event, event_data)) {
				const struct proc_event *ev = (const struct proc_event *)cn->data;
				size_t dlen = cn->len - offsetof(struct proc_event, event_data);
				const char *what = "UNKNOWN";
				pid_t pid = 0, tgid = 0;
				char detail[128];

				detail[0] = '\0';
				switch (ev->what) {
				case PROC_EVENT_NONE:
					what = "ACK";
					if (dlen >= sizeof(ev->event_data.ack))
						snprintf(detail, sizeof(detail), "err=%u", ev->event_data.ack.err);
					break;
				case PROC_EVENT_FORK:
					what = "FORK";
					if (dlen >= sizeof(ev->event_data.fork)) {
						pid = ev->event_data.fork.child_pid;
						tgid = ev->event_data.fork.child_tgid;
						snprintf(detail, sizeof(detail),
							 "parent_pid=%d parent_tgid=%d child_pid=%d child_tgid=%d",
							 ev->event_data.fork.parent_pid,
							 ev->event_data.fork.parent_tgid,
							 pid, tgid);
					}
					break;
				case PROC_EVENT_EXEC:
					what = "EXEC";
					if (dlen >= sizeof(ev->event_data.exec)) {
						pid = ev->event_data.exec.process_pid;
						tgid = ev->event_data.exec.process_tgid;
						snprintf(detail, sizeof(detail), "pid=%d tgid=%d", pid, tgid);
					}
					break;
				case PROC_EVENT_UID:
					what = "UID";
					if (dlen >= sizeof(ev->event_data.id)) {
						pid = ev->event_data.id.process_pid;
						tgid = ev->event_data.id.process_tgid;
						snprintf(detail, sizeof(detail), "pid=%d tgid=%d ruid=%u euid=%u",
							 pid, tgid, ev->event_data.id.r.ruid, ev->event_data.id.e.euid);
					}
					break;
				case PROC_EVENT_GID:
					what = "GID";
					if (dlen >= sizeof(ev->event_data.id)) {
						pid = ev->event_data.id.process_pid;
						tgid = ev->event_data.id.process_tgid;
						snprintf(detail, sizeof(detail), "pid=%d tgid=%d rgid=%u egid=%u",
							 pid, tgid, ev->event_data.id.r.rgid, ev->event_data.id.e.egid);
					}
					break;
				case PROC_EVENT_SID:
					what = "SID";
					if (dlen >= sizeof(ev->event_data.sid)) {
						pid = ev->event_data.sid.process_pid;
						tgid = ev->event_data.sid.process_tgid;
						snprintf(detail, sizeof(detail), "pid=%d tgid=%d", pid, tgid);
					}
					break;
				case PROC_EVENT_PTRACE:
					what = "PTRACE";
					if (dlen >= sizeof(ev->event_data.ptrace)) {
						pid = ev->event_data.ptrace.process_pid;
						tgid = ev->event_data.ptrace.process_tgid;
						snprintf(detail, sizeof(detail), "pid=%d tgid=%d tracer=%d/%d",
							 pid, tgid, ev->event_data.ptrace.tracer_pid,
							 ev->event_data.ptrace.tracer_tgid);
					}
					break;
				case PROC_EVENT_COMM:
					what = "COMM";
					if (dlen >= sizeof(ev->event_data.comm)) {
						int clen = (int)strnlen(ev->event_data.comm.comm,
									sizeof(ev->event_data.comm.comm));
						pid = ev->event_data.comm.process_pid;
						tgid = ev->event_data.comm.process_tgid;
						snprintf(detail, sizeof(detail), "pid=%d tgid=%d comm=%.*s",
							 pid, tgid, clen, ev->event_data.comm.comm);
					}
					break;
#ifdef PROC_EVENT_COREDUMP
				case PROC_EVENT_COREDUMP:
					what = "COREDUMP";
					if (dlen >= sizeof(ev->event_data.coredump)) {
						pid = ev->event_data.coredump.process_pid;
						tgid = ev->event_data.coredump.process_tgid;
						snprintf(detail, sizeof(detail), "pid=%d tgid=%d parent=%d/%d",
							 pid, tgid, ev->event_data.coredump.parent_pid,
							 ev->event_data.coredump.parent_tgid);
					}
					break;
#endif
				case PROC_EVENT_EXIT:
					what = "EXIT";
					if (dlen >= sizeof(ev->event_data.exit)) {
						pid = ev->event_data.exit.process_pid;
						tgid = ev->event_data.exit.process_tgid;
						snprintf(detail, sizeof(detail),
							 "pid=%d tgid=%d code=%u sig=%u parent=%d/%d",
							 pid, tgid, ev->event_data.exit.exit_code,
							 ev->event_data.exit.exit_signal,
							 ev->event_data.exit.parent_pid,
							 ev->event_data.exit.parent_tgid);
					}
					break;
				default:
					snprintf(detail, sizeof(detail), "what=0x%x", (unsigned)ev->what);
					break;
				}

				if (!prog_argv[0]) {
					printf("proc=%s cpu=%u ts=%llu %s\n",
					       what, ev->cpu, (unsigned long long)ev->timestamp_ns, detail);
					fflush(stdout);
				} else {
					char env_ev[32];
					char env_pid[24];
					char env_tgid[24];
					char env_cpu[24];
					char env_ts[40];
					char env_detail[160];

					snprintf(env_ev,     sizeof(env_ev),     "PROC_EVENT=%s", what);
					snprintf(env_pid,    sizeof(env_pid),    "PROC_PID=%d",   pid);
					snprintf(env_tgid,   sizeof(env_tgid),   "PROC_TGID=%d",  tgid);
					snprintf(env_cpu,    sizeof(env_cpu),    "PROC_CPU=%u",   ev->cpu);
					snprintf(env_ts,     sizeof(env_ts),     "PROC_TS=%llu",  (unsigned long long)ev->timestamp_ns);
					snprintf(env_detail, sizeof(env_detail), "PROC_DETAIL=%s", detail);

					putenv(env_ev);
					putenv(env_pid);
					putenv(env_tgid);
					putenv(env_cpu);
					putenv(env_ts);
					putenv(env_detail);
					spawn_and_wait(prog_argv);
					bb_unsetenv(env_ev);
					bb_unsetenv(env_pid);
					bb_unsetenv(env_tgid);
					bb_unsetenv(env_cpu);
					bb_unsetenv(env_ts);
					bb_unsetenv(env_detail);
				}

				(*count)++;
				if (max_count && *count >= max_count)
					break;
			}
		}
		nlh = NLMSG_NEXT(nlh, rem);
	}
}

static void add_nl_group_list(int fd, const char *csv)
{
	char *copy;
	char *tok;
	char *save = NULL;

	if (!csv || !csv[0])
		return;

	copy = xstrdup(csv);
	for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		unsigned grp = xatou(tok);
		if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp, sizeof(grp)) < 0)
			bb_perror_msg_and_die("NETLINK_ADD_MEMBERSHIP(%u)", grp);
	}
	free(copy);
}

static const char *nl_msg_type_str(int proto, uint16_t type, char *buf, size_t sz)
{
	if (type == NLMSG_NOOP)    return "NOOP";
	if (type == NLMSG_ERROR)   return "ERROR";
	if (type == NLMSG_DONE)    return "DONE";
	if (type == NLMSG_OVERRUN) return "OVERRUN";

	if (proto == NETLINK_ROUTE) {
		switch (type) {
		case RTM_NEWLINK: return "NEWLINK";
		case RTM_DELLINK: return "DELLINK";
		case RTM_NEWADDR: return "NEWADDR";
		case RTM_DELADDR: return "DELADDR";
		case RTM_NEWROUTE: return "NEWROUTE";
		case RTM_DELROUTE: return "DELROUTE";
		case RTM_NEWNEIGH: return "NEWNEIGH";
		case RTM_DELNEIGH: return "DELNEIGH";
		}
	}
	snprintf(buf, sz, "%u", type);
	return buf;
}

static void dump_hex_line(const unsigned char *data, size_t len)
{
	size_t i;

	printf("  payload:");
	for (i = 0; i < len && i < 64; i++)
		printf(" %02x", data[i]);
	if (len > 64)
		printf(" ... (%zu bytes)", len);
	putchar('\n');
}

/* Dispatch a uevent string-list datagram identically to busybox uevent(8). */
static void handle_uevent_msg(char *buf, ssize_t len, const char *proto_name, char **prog_argv)
{
	char **env = (char **)bb_common_bufsiz1;
	char *s = buf;
	char *end = buf + len;
	int idx = 0;

	*end = '\0';
	if (!prog_argv[0])
		printf("[%s]\n", proto_name);

	while (s < end) {
		if (!prog_argv[0])
			puts(s);
		if (strchr(s, '=') && idx < NL_MAX_ENV)
			env[idx++] = s;
		s += strlen(s) + 1;
	}
	env[idx] = NULL;

	if (prog_argv[0]) {
		idx = 0;
		while (env[idx])
			putenv(env[idx++]);
		spawn_and_wait(prog_argv);
		idx = 0;
		while (env[idx])
			bb_unsetenv(env[idx++]);
	} else {
		fflush(stdout);
	}
}

static void format_rtnetlink_detail(const struct nlmsghdr *nlh, char *out, size_t out_sz)
{
	const struct rtattr *rta;
	int rta_len;

	out[0] = '\0';
	if (nlh->nlmsg_type == RTM_NEWLINK || nlh->nlmsg_type == RTM_DELLINK) {
		const struct ifinfomsg *ifi;
		const char *ifname = NULL;
		const char *conn;

		if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifi)))
			return;
		ifi = (const struct ifinfomsg *)NLMSG_DATA(nlh);
		rta = IFLA_RTA(ifi);
		rta_len = (int)IFLA_PAYLOAD(nlh);
		for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
			if (rta->rta_type == IFLA_IFNAME && RTA_PAYLOAD(rta) > 0) {
				ifname = (const char *)RTA_DATA(rta);
				break;
			}
		}
		if (ifi->ifi_flags & IFF_LOWER_UP)
			conn = "UP,LOWER_UP";
		else if (ifi->ifi_flags & IFF_UP)
			conn = "UP,NO_CARRIER";
		else
			conn = "DOWN";
		snprintf(out, out_sz, "dev=%s idx=%d state=%s flags=0x%x",
			 ifname ? ifname : "?", ifi->ifi_index, conn, ifi->ifi_flags);
	} else if (nlh->nlmsg_type == RTM_NEWADDR || nlh->nlmsg_type == RTM_DELADDR) {
		const struct ifaddrmsg *ifa;
		const void *addr_ptr = NULL;
		const char *label = NULL;
		char addr_str[INET6_ADDRSTRLEN] = "?";
		const char *fam;

		if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifa)))
			return;
		ifa = (const struct ifaddrmsg *)NLMSG_DATA(nlh);
		rta = IFA_RTA(ifa);
		rta_len = (int)IFA_PAYLOAD(nlh);
		for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
			if (rta->rta_type == IFA_LOCAL)
				addr_ptr = RTA_DATA(rta);
			else if (rta->rta_type == IFA_ADDRESS && !addr_ptr)
				addr_ptr = RTA_DATA(rta);
			else if (rta->rta_type == IFA_LABEL && RTA_PAYLOAD(rta) > 0)
				label = (const char *)RTA_DATA(rta);
		}
		if (addr_ptr)
			inet_ntop(ifa->ifa_family, addr_ptr, addr_str, sizeof(addr_str));
		fam = (ifa->ifa_family == AF_INET) ? "inet" :
		      (ifa->ifa_family == AF_INET6) ? "inet6" : "other";
		snprintf(out, out_sz, "fam=%s idx=%u dev=%s addr=%s/%u",
			 fam, ifa->ifa_index, label ? label : "?",
			 addr_str, ifa->ifa_prefixlen);
	} else if (nlh->nlmsg_type == RTM_NEWROUTE || nlh->nlmsg_type == RTM_DELROUTE) {
		const struct rtmsg *rtm;
		const void *dst_ptr = NULL;
		uint32_t oif = 0;
		char dst_str[INET6_ADDRSTRLEN] = "default";
		const char *fam;

		if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*rtm)))
			return;
		rtm = (const struct rtmsg *)NLMSG_DATA(nlh);
		rta = RTM_RTA(rtm);
		rta_len = (int)RTM_PAYLOAD(nlh);
		for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
			if (rta->rta_type == RTA_DST)
				dst_ptr = RTA_DATA(rta);
			else if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(uint32_t))
				memcpy(&oif, RTA_DATA(rta), sizeof(uint32_t));
		}
		if (dst_ptr)
			inet_ntop(rtm->rtm_family, dst_ptr, dst_str, sizeof(dst_str));
		fam = (rtm->rtm_family == AF_INET) ? "inet" :
		      (rtm->rtm_family == AF_INET6) ? "inet6" : "other";
		snprintf(out, out_sz, "fam=%s dst=%s/%u oif=%u",
			 fam, dst_str, rtm->rtm_dst_len, oif);
	}
}

static void handle_nlmsghdr_msg(char *buf, ssize_t len, int proto,
				const char *proto_name, int show_hex,
				char **prog_argv, unsigned long *count,
				unsigned long max_count)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	int rem = (int)len;

	while (NLMSG_OK(nlh, rem)) {
		char type_buf[16];
		char detail[160];
		const char *tname = nl_msg_type_str(proto, nlh->nlmsg_type, type_buf, sizeof(type_buf));

		detail[0] = '\0';
		if (proto == NETLINK_ROUTE)
			format_rtnetlink_detail(nlh, detail, sizeof(detail));

		if (!prog_argv[0]) {
			printf("proto=%s type=%s len=%u flags=0x%x seq=%u pid=%u%s%s\n",
			       proto_name, tname, nlh->nlmsg_len,
			       nlh->nlmsg_flags, nlh->nlmsg_seq, nlh->nlmsg_pid,
			       detail[0] ? " " : "", detail);
			if (show_hex && nlh->nlmsg_len > NLMSG_HDRLEN)
				dump_hex_line((const unsigned char *)NLMSG_DATA(nlh),
					      nlh->nlmsg_len - NLMSG_HDRLEN);
			fflush(stdout);
		} else {
			char env_proto[48];
			char env_type[32];
			char env_flags[24];
			char env_seq[24];
			char env_pid[24];
			char env_len[24];
			char env_detail[192];

			snprintf(env_proto, sizeof(env_proto), "NL_PROTO=%s", proto_name);
			snprintf(env_type,  sizeof(env_type),  "NL_TYPE=%s",  tname);
			snprintf(env_flags, sizeof(env_flags), "NL_FLAGS=0x%x", nlh->nlmsg_flags);
			snprintf(env_seq,   sizeof(env_seq),   "NL_SEQ=%u",   nlh->nlmsg_seq);
			snprintf(env_pid,   sizeof(env_pid),   "NL_PID=%u",   nlh->nlmsg_pid);
			snprintf(env_len,   sizeof(env_len),   "NL_LEN=%u",   nlh->nlmsg_len);
			snprintf(env_detail, sizeof(env_detail), "NL_DETAIL=%s", detail);

			putenv(env_proto);
			putenv(env_type);
			putenv(env_flags);
			putenv(env_seq);
			putenv(env_pid);
			putenv(env_len);
			putenv(env_detail);
			spawn_and_wait(prog_argv);
			bb_unsetenv(env_proto);
			bb_unsetenv(env_type);
			bb_unsetenv(env_flags);
			bb_unsetenv(env_seq);
			bb_unsetenv(env_pid);
			bb_unsetenv(env_len);
			bb_unsetenv(env_detail);
		}

		(*count)++;
		if (max_count && *count >= max_count)
			break;
		nlh = NLMSG_NEXT(nlh, rem);
	}
}

int netlink_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int netlink_main(int argc UNUSED_PARAM, char **argv)
{
	unsigned opts;
	const char *opt_p = NULL;
	const char *opt_g = NULL;
	const char *opt_G = NULL;
	const char *opt_b = NULL;
	const char *opt_n = NULL;
	const char *proto_name = "uevent";
	unsigned def_groups = 1;
	unsigned groups;
	unsigned rcvbuf;
	unsigned long max_count = 0;
	unsigned long count = 0;
	int is_proc;
	int proto;
	int fd;
	char *buf;
	struct pollfd pfd;

	setup_common_bufsiz();
	opts = getopt32(argv, "+p:g:G:b:n:x", &opt_p, &opt_g, &opt_G, &opt_b, &opt_n);
	argv += optind;

	if (!opt_p && strcmp(applet_name, "procevents") == 0)
		opt_p = "proc";

	is_proc = is_proc_proto_name(opt_p);
	proto = parse_nl_proto(opt_p, &def_groups, &proto_name);
	groups = def_groups;
	if (opts & NL_OPT_g)
		groups = (unsigned)xstrtoul_range(opt_g, 0, 0, UINT_MAX);

	rcvbuf = (proto == NETLINK_KOBJECT_UEVENT) ? NL_DEF_UEVENT_RCVBUF : NL_DEF_OTHER_RCVBUF;
	if (opts & NL_OPT_b)
		rcvbuf = xatou_range(opt_b, 1, 1024 * 1024) * 1024U;
	if (opts & NL_OPT_n)
		max_count = xatoul_range(opt_n, 1, ULONG_MAX);

	bb_signals(BB_FATAL_SIGS, record_signo);
	buf = xmmap_anon(NL_READ_BUF_SZ);

 reopen:
	fd = create_and_bind_to_netlink(proto, (int)groups, rcvbuf);
	if (opts & NL_OPT_G)
		add_nl_group_list(fd, opt_G);
	if (is_proc)
		send_proc_cn_mcast(fd, PROC_CN_MCAST_LISTEN, 1);

	pfd.fd = fd;
	pfd.events = POLLIN;

	while (!bb_got_signal) {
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

		len = safe_read(fd, buf, NL_READ_BUF_SZ - 1);
		if (len < 0) {
			if (errno == ENOBUFS) {
				bb_simple_error_msg("netlink overrun");
				close(fd);
				goto reopen;
			}
			bb_simple_perror_msg_and_die("read");
		}
		if (len == 0)
			break;

		if (proto == NETLINK_KOBJECT_UEVENT) {
			handle_uevent_msg(buf, len, proto_name, argv);
			count++;
		} else if (is_proc) {
			handle_proc_event_msg(buf, len, argv, &count, max_count);
		} else {
			handle_nlmsghdr_msg(buf, len, proto, proto_name, (opts & NL_OPT_x) != 0,
					    argv, &count, max_count);
		}

		if (max_count && count >= max_count)
			break;
	}

	if (is_proc)
		send_proc_cn_mcast(fd, PROC_CN_MCAST_IGNORE, 0);
	close(fd);
	munmap(buf, NL_READ_BUF_SZ);
	return bb_got_signal;
}
