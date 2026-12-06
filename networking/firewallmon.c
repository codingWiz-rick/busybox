/* vi: set sw=4 ts=4: */
/*
 * firewallmon - Idempotent IPv4/IPv6 Host Firewall Enforcer & Netlink Monitor
 *
 * Absorbs firewall.sh into a self-contained BusyBox applet. Applies idempotent
 * IPv4 (iptables) and IPv6 (ip6tables) INPUT rules to seal internal/ADB ports
 * to loopback and protect public HTTPS/TCP ports with connlimit + hashlimit.
 *
 * In monitor mode (default), listens on NETLINK_ROUTE for link/address changes
 * and periodically verifies rule presence, automatically re-applying rules if
 * flushed or displaced (e.g. by Android netd / interface transitions).
 *
 * Licensed under GPLv2 or later.
 */

//config:config FIREWALLMON
//config:	bool "firewallmon (Idempotent iptables/ip6tables enforcer and monitor)"
//config:	default y
//config:	help
//config:	  Enforces idempotent IPv4 (iptables) and IPv6 (ip6tables) INPUT rules
//config:	  to restrict internal TCP ports to loopback and rate-limit public
//config:	  ports. Monitors NETLINK_ROUTE and periodically verifies rules to
//config:	  self-heal against external flushes (e.g. Android netd).

//applet:IF_FIREWALLMON(APPLET(firewallmon, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_FIREWALLMON) += firewallmon.o

//usage:#define firewallmon_trivial_usage
//usage:       "[-1dnjq] [-4 PORTS] [-6 PORTS] [-p PORT] [-c N] [-r RATE] [-b BURST] [-i SECS] [PROG ARGS...]"
//usage:#define firewallmon_full_usage "\n\n"
//usage:       "Enforce and monitor idempotent IPv4/IPv6 INPUT firewall rules.\n"
//usage:     "\nOptions:"
//usage:     "\n	-4 PORTS	IPv4 loopback-only TCP ports (default 5555,80,443,8080,3001)"
//usage:     "\n	-6 PORTS	IPv6 loopback-only TCP ports (default 5555,80,8080,3001)"
//usage:     "\n	-p PORT		IPv6 public TCP port to rate-limit (default 443, 0=disable)"
//usage:     "\n	-c N		Max concurrent connections/IP on -p port (default 25)"
//usage:     "\n	-r RATE		SYN rate limit on -p port (default 30/sec)"
//usage:     "\n	-b BURST	SYN burst limit on -p port (default 60)"
//usage:     "\n	-i SECS		Optional verify interval in seconds (default 0=event-only)"
//usage:     "\n	-1		One-shot: apply rules once and exit"
//usage:     "\n	-d		Delete managed rules and exit"
//usage:     "\n	-n		Dry-run: print iptables/ip6tables commands without running"
//usage:     "\n	-j		Output JSON event lines"
//usage:     "\n	-q		Quiet mode (suppress status output)"
//usage:     "\n"
//usage:     "\nHook:"
//usage:     "\n	If PROG [ARGS...] is given, runs it on apply/reapply with:"
//usage:     "\n	FIREWALLMON_EVENT, FIREWALLMON_REASON"

#include "libbb.h"

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define MAX_MANAGED_PORTS 32
#define DEFAULT_V4_PORTS  "5555,80,443,8080,3001"
#define DEFAULT_V6_PORTS  "5555,80,8080,3001"
#define DEFAULT_PUB_PORT  443
#define DEFAULT_CONNLIMIT 25
#define DEFAULT_RATE      "30/sec"
#define DEFAULT_BURST     60
#define DEFAULT_INTERVAL  0

struct fw_config {
	uint16_t v4_ports[MAX_MANAGED_PORTS];
	int n_v4;
	uint16_t v6_ports[MAX_MANAGED_PORTS];
	int n_v6;
	uint16_t pub_port;
	int connlimit;
	const char *rate;
	int burst;
	int interval_sec;
	smallint one_shot;
	smallint delete_only;
	smallint dry_run;
	smallint json;
	smallint quiet;
	char **hook_argv;
};

static volatile sig_atomic_t g_stop;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static int parse_port_list(const char *spec, uint16_t *out, int max_ports)
{
	char *dup, *tok, *saveptr = NULL;
	int count = 0;

	if (!spec || !spec[0] || strcmp(spec, "none") == 0)
		return 0;

	dup = xstrdup(spec);
	for (tok = strtok_r(dup, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
		unsigned long val;
		char *end;

		while (*tok == ' ' || *tok == '\t')
			tok++;
		if (!*tok)
			continue;
		val = strtoul(tok, &end, 10);
		if (end == tok || (*end != '\0' && *end != ' ' && *end != '\t') || val == 0 || val > 65535) {
			free(dup);
			bb_error_msg_and_die("invalid TCP port '%s'", tok);
		}
		if (count >= max_ports) {
			free(dup);
			bb_error_msg_and_die("too many ports (max %d)", max_ports);
		}
		out[count++] = (uint16_t)val;
	}
	free(dup);
	return count;
}

/*
 * Execute iptables/ip6tables directly via fork()+execvp() (zero shell invocation).
 * Returns child exit code (0 on success, non-zero on failure).
 */
static int run_ipt(char *const argv[], int dry_run, int suppress_stdio)
{
	pid_t pid;
	int status;

	if (dry_run) {
		int i;
		for (i = 0; argv[i]; i++)
			printf("%s%s", i ? " " : "", argv[i]);
		putchar('\n');
		return 0;
	}

	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		if (suppress_stdio) {
			int devnull = open("/dev/null", O_RDWR);
			if (devnull >= 0) {
				dup2(devnull, STDOUT_FILENO);
				dup2(devnull, STDERR_FILENO);
				if (devnull > STDERR_FILENO)
					close(devnull);
			}
		}
		execvp(argv[0], argv);
		_exit(127);
	}

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return -1;
}

/*
 * Perform one action (-C check, -D delete, or -I insert) for a single loopback-seal
 * port pair: (-i lo -p tcp --dport PORT -j ACCEPT) and (-p tcp --dport PORT -j DROP).
 * When op is "-I", *idx is incremented for each inserted rule.
 * Returns 0 if both rules succeeded/matched, non-zero otherwise.
 */
static int handle_loopback_port(const char *ipt_bin, const char *op, uint16_t port,
				int *idx, int dry_run, int suppress_stdio)
{
	char port_str[8];
	char idx_str[12];
	int rc1, rc2;

	snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

	if (strcmp(op, "-I") == 0) {
		snprintf(idx_str, sizeof(idx_str), "%d", (*idx)++);
		{
			char *argv_accept[] = {
				(char *)ipt_bin, (char *)"-w", (char *)"5",
				(char *)"-I", (char *)"INPUT", idx_str,
				(char *)"-i", (char *)"lo", (char *)"-p", (char *)"tcp",
				(char *)"--dport", port_str, (char *)"-j", (char *)"ACCEPT", NULL
			};
			rc1 = run_ipt(argv_accept, dry_run, suppress_stdio);
		}
		snprintf(idx_str, sizeof(idx_str), "%d", (*idx)++);
		{
			char *argv_drop[] = {
				(char *)ipt_bin, (char *)"-w", (char *)"5",
				(char *)"-I", (char *)"INPUT", idx_str,
				(char *)"-p", (char *)"tcp", (char *)"--dport", port_str,
				(char *)"-j", (char *)"DROP", NULL
			};
			rc2 = run_ipt(argv_drop, dry_run, suppress_stdio);
		}
	} else {
		char *argv_accept[] = {
			(char *)ipt_bin, (char *)"-w", (char *)"5",
			(char *)op, (char *)"INPUT",
			(char *)"-i", (char *)"lo", (char *)"-p", (char *)"tcp",
			(char *)"--dport", port_str, (char *)"-j", (char *)"ACCEPT", NULL
		};
		char *argv_drop[] = {
			(char *)ipt_bin, (char *)"-w", (char *)"5",
			(char *)op, (char *)"INPUT",
			(char *)"-p", (char *)"tcp", (char *)"--dport", port_str,
			(char *)"-j", (char *)"DROP", NULL
		};
		rc1 = run_ipt(argv_accept, dry_run, suppress_stdio);
		rc2 = run_ipt(argv_drop, dry_run, suppress_stdio);
	}

	return (rc1 == 0 && rc2 == 0) ? 0 : 1;
}

/*
 * Perform one action (-C check, -D delete, or -I insert) for the IPv6 public
 * port connlimit + hashlimit rules.
 */
static int handle_public_v6_rules(const struct fw_config *cfg, const char *op, int *idx)
{
	char port_str[8], conn_str[12], burst_str[12], idx_str[12];
	int suppress = (strcmp(op, "-I") != 0);
	int rc1, rc2;

	if (cfg->pub_port == 0)
		return 0;

	snprintf(port_str, sizeof(port_str), "%u", (unsigned)cfg->pub_port);
	snprintf(conn_str, sizeof(conn_str), "%d", cfg->connlimit);
	snprintf(burst_str, sizeof(burst_str), "%d", cfg->burst);

	if (strcmp(op, "-I") == 0) {
		snprintf(idx_str, sizeof(idx_str), "%d", (*idx)++);
		{
			char *argv_conn[] = {
				(char *)"ip6tables", (char *)"-w", (char *)"5",
				(char *)"-I", (char *)"INPUT", idx_str,
				(char *)"-p", (char *)"tcp", (char *)"--dport", port_str,
				(char *)"-m", (char *)"connlimit", (char *)"--connlimit-above", conn_str,
				(char *)"-j", (char *)"DROP", NULL
			};
			rc1 = run_ipt(argv_conn, cfg->dry_run, suppress);
		}
		snprintf(idx_str, sizeof(idx_str), "%d", (*idx)++);
		{
			char *argv_hash[] = {
				(char *)"ip6tables", (char *)"-w", (char *)"5",
				(char *)"-I", (char *)"INPUT", idx_str,
				(char *)"-p", (char *)"tcp", (char *)"--dport", port_str,
				(char *)"--syn", (char *)"-m", (char *)"hashlimit",
				(char *)"--hashlimit-name", (char *)"https_syn",
				(char *)"--hashlimit-above", (char *)cfg->rate,
				(char *)"--hashlimit-burst", burst_str,
				(char *)"--hashlimit-mode", (char *)"srcip",
				(char *)"-j", (char *)"DROP", NULL
			};
			rc2 = run_ipt(argv_hash, cfg->dry_run, suppress);
		}
	} else {
		char *argv_conn[] = {
			(char *)"ip6tables", (char *)"-w", (char *)"5",
			(char *)op, (char *)"INPUT",
			(char *)"-p", (char *)"tcp", (char *)"--dport", port_str,
			(char *)"-m", (char *)"connlimit", (char *)"--connlimit-above", conn_str,
			(char *)"-j", (char *)"DROP", NULL
		};
		char *argv_hash[] = {
			(char *)"ip6tables", (char *)"-w", (char *)"5",
			(char *)op, (char *)"INPUT",
			(char *)"-p", (char *)"tcp", (char *)"--dport", port_str,
			(char *)"--syn", (char *)"-m", (char *)"hashlimit",
			(char *)"--hashlimit-name", (char *)"https_syn",
			(char *)"--hashlimit-above", (char *)cfg->rate,
			(char *)"--hashlimit-burst", burst_str,
			(char *)"--hashlimit-mode", (char *)"srcip",
			(char *)"-j", (char *)"DROP", NULL
		};
		rc1 = run_ipt(argv_conn, cfg->dry_run, suppress);
		rc2 = run_ipt(argv_hash, cfg->dry_run, suppress);
	}

	return (rc1 == 0 && rc2 == 0) ? 0 : 1;
}

static void delete_managed_rules(const struct fw_config *cfg)
{
	int i;

	for (i = 0; i < cfg->n_v4; i++)
		handle_loopback_port("iptables", "-D", cfg->v4_ports[i], NULL, cfg->dry_run, 1);

	for (i = 0; i < cfg->n_v6; i++)
		handle_loopback_port("ip6tables", "-D", cfg->v6_ports[i], NULL, cfg->dry_run, 1);

	handle_public_v6_rules(cfg, "-D", NULL);
}

static int insert_managed_rules(const struct fw_config *cfg)
{
	int i, idx, err = 0;

	idx = 1;
	for (i = 0; i < cfg->n_v4; i++) {
		if (handle_loopback_port("iptables", "-I", cfg->v4_ports[i], &idx, cfg->dry_run, 0) != 0)
			err = 1;
	}

	idx = 1;
	for (i = 0; i < cfg->n_v6; i++) {
		if (handle_loopback_port("ip6tables", "-I", cfg->v6_ports[i], &idx, cfg->dry_run, 0) != 0)
			err = 1;
	}

	if (handle_public_v6_rules(cfg, "-I", &idx) != 0)
		err = 1;

	return err;
}

/* Returns 0 if all managed rules are present, 1 if any rule is missing/flushed. */
static int verify_managed_rules(const struct fw_config *cfg)
{
	int i;

	if (cfg->dry_run)
		return 0;

	for (i = 0; i < cfg->n_v4; i++) {
		if (handle_loopback_port("iptables", "-C", cfg->v4_ports[i], NULL, 0, 1) != 0)
			return 1;
	}

	for (i = 0; i < cfg->n_v6; i++) {
		if (handle_loopback_port("ip6tables", "-C", cfg->v6_ports[i], NULL, 0, 1) != 0)
			return 1;
	}

	if (handle_public_v6_rules(cfg, "-C", NULL) != 0)
		return 1;

	return 0;
}

static void run_hook(const struct fw_config *cfg, const char *event, const char *reason)
{
	pid_t pid;
	int status;

	if (!cfg->hook_argv || !cfg->hook_argv[0] || cfg->dry_run)
		return;

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		setenv("FIREWALLMON_EVENT", event, 1);
		setenv("FIREWALLMON_REASON", reason, 1);
		execvp(cfg->hook_argv[0], cfg->hook_argv);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			break;
	}
}

static void emit_event(const struct fw_config *cfg, const char *event, const char *reason, int err)
{
	if (!cfg->quiet) {
		if (cfg->json) {
			printf("{\"event\":\"%s\",\"reason\":\"%s\",\"v4_ports\":%d,\"v6_ports\":%d,\"pub_port\":%u,\"ok\":%s}\n",
			       event, reason, cfg->n_v4, cfg->n_v6, (unsigned)cfg->pub_port,
			       err ? "false" : "true");
		} else {
			printf("firewallmon: %s (reason=%s, v4=%d, v6=%d, pub=%u, ok=%d)\n",
			       event, reason, cfg->n_v4, cfg->n_v6, (unsigned)cfg->pub_port,
			       err ? 0 : 1);
		}
		fflush(stdout);
	}
	run_hook(cfg, event, reason);
}

static int apply_policy(const struct fw_config *cfg, const char *event, const char *reason)
{
	int err;

	delete_managed_rules(cfg);
	err = insert_managed_rules(cfg);
	emit_event(cfg, event, reason, err);
	return err;
}

static int open_rtnetlink_socket(void)
{
	struct sockaddr_nl sa;
	int fd;

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (fd < 0)
		return -1;

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
		       RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;

	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void drain_netlink(int fd)
{
	char buf[4096];

	while (recv(fd, buf, sizeof(buf), MSG_DONTWAIT) > 0)
		;
}

int firewallmon_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int firewallmon_main(int argc, char **argv)
{
	struct fw_config cfg;
	const char *v4_spec = DEFAULT_V4_PORTS;
	const char *v6_spec = DEFAULT_V6_PORTS;
	int opt;
	int nl_fd = -1;
	int err;

	memset(&cfg, 0, sizeof(cfg));
	cfg.pub_port = DEFAULT_PUB_PORT;
	cfg.connlimit = DEFAULT_CONNLIMIT;
	cfg.rate = DEFAULT_RATE;
	cfg.burst = DEFAULT_BURST;
	cfg.interval_sec = DEFAULT_INTERVAL;

	while ((opt = getopt(argc, argv, "4:6:p:c:r:b:i:1dnjq")) != -1) {
		switch (opt) {
		case '4':
			v4_spec = optarg;
			break;
		case '6':
			v6_spec = optarg;
			break;
		case 'p':
			cfg.pub_port = (uint16_t)xatou_range(optarg, 0, 65535);
			break;
		case 'c':
			cfg.connlimit = xatou_range(optarg, 1, 65535);
			break;
		case 'r':
			cfg.rate = optarg;
			break;
		case 'b':
			cfg.burst = xatou_range(optarg, 1, 65535);
			break;
		case 'i':
			cfg.interval_sec = xatou_range(optarg, 0, 86400);
			break;
		case '1':
			cfg.one_shot = 1;
			break;
		case 'd':
			cfg.delete_only = 1;
			break;
		case 'n':
			cfg.dry_run = 1;
			break;
		case 'j':
			cfg.json = 1;
			break;
		case 'q':
			cfg.quiet = 1;
			break;
		default:
			bb_show_usage();
		}
	}

	if (optind < argc)
		cfg.hook_argv = &argv[optind];

	cfg.n_v4 = parse_port_list(v4_spec, cfg.v4_ports, MAX_MANAGED_PORTS);
	cfg.n_v6 = parse_port_list(v6_spec, cfg.v6_ports, MAX_MANAGED_PORTS);

	if (cfg.delete_only) {
		delete_managed_rules(&cfg);
		emit_event(&cfg, "DELETE", "requested", 0);
		return EXIT_SUCCESS;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	err = apply_policy(&cfg, "APPLY", "startup");
	if (cfg.one_shot)
		return err ? EXIT_FAILURE : EXIT_SUCCESS;

	nl_fd = open_rtnetlink_socket();
	if (nl_fd < 0)
		bb_perror_msg_and_die("firewallmon: socket(NETLINK_ROUTE)");

	while (!g_stop) {
		struct pollfd pfd;
		int timeout_ms = (cfg.interval_sec > 0) ? (cfg.interval_sec * 1000) : -1;
		int rc;

		pfd.fd = nl_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		rc = poll(&pfd, 1, timeout_ms);

		if (g_stop)
			break;
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		if (rc > 0 && (pfd.revents & POLLIN)) {
			drain_netlink(nl_fd);
			/* Brief debounce so netd/interface setup settles before verifying */
			poll(NULL, 0, 250);
			if (g_stop)
				break;
			drain_netlink(nl_fd);
			if (verify_managed_rules(&cfg) != 0)
				apply_policy(&cfg, "REAPPLY", "netlink");
		} else if (rc == 0) {
			if (verify_managed_rules(&cfg) != 0)
				apply_policy(&cfg, "REAPPLY", "periodic");
		}
	}

	close(nl_fd);

	return EXIT_SUCCESS;
}
