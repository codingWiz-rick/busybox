/* vi: set sw=4 ts=4: */
/*
 * rescue - temporary rescue network bring-up applet (Ethernet & USB tethering)
 *
 * Single-file native BusyBox applet with zero external dependencies.
 * Features:
 *   - Scan & rank Ethernet / USB tethering interfaces (/sys/class/net)
 *   - Hotplug --wait / --watch via NETLINK_KOBJECT_UEVENT (polling fallback)
 *   - Built-in RFC 2131/2132 DHCPv4 client (DISCOVER/OFFER/REQUEST/ACK),
 *     Option 58/59 T1/T2 lease renewal (--renew / --daemon), and DHCPRELEASE
 *     on --restore / --down
 *   - Temporary IPv4/netmask/broadcast/MTU/default route and /etc/resolv.conf
 *     configuration with automatic backup & restore
 *   - Connectivity probes: TCP reachability, DNS resolution, plain-HTTP
 *     captive-portal check (default connectivitycheck.gstatic.com/generate_204)
 *   - IPv6 SLAAC / Router Solicitation check & RDNSS extraction (--ipv6)
 *   - One-shot diagnostics dump (--diag, text or --json)
 *   - SSH / telnet / custom port listener readiness check
 *
 * Licensed under GPLv2+ (matching BusyBox).
 */

//config:config RESCUE
//config:	bool "rescue (temporary Ethernet/USB tethering network bring-up)"
//config:	default y
//config:	help
//config:	Scan for Ethernet and USB tethering interfaces in rescue or initramfs
//config:	environments, bring the best link up, acquire/renew/release DHCPv4
//config:	leases via a built-in raw-socket client, configure IP/route/MTU/DNS
//config:	temporarily (with backup and --restore), watch for USB hotplug, check
//config:	HTTP captive portals and IPv6 SLAAC/RA, report SSH/telnet readiness,
//config:	and dump full network diagnostics (--diag).

//applet:IF_RESCUE(APPLET(rescue, BB_DIR_USR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_RESCUE) += rescue.o

//usage:#define rescue_trivial_usage
//usage:       "[OPTIONS]"
//usage:#define rescue_full_usage "\n\n"
//usage:       "Scan for Ethernet/USB tethering, bring up, DHCP, and configure temporarily\n"
//usage:     "\nDiscovery & hotplug:"
//usage:     "\n	-s, --scan		List detected interfaces (incl. IPv6) and exit"
//usage:     "\n	-i, --iface IFACE	Use specific interface instead of auto-select"
//usage:     "\n	    --prefer MODE	Preference order: auto|eth|usb (default: auto)"
//usage:     "\n	    --wait		Wait for a wired/USB link, connect, then exit"
//usage:     "\n	    --wait-timeout SEC	Max seconds for --wait (default: 0 = forever)"
//usage:     "\n	-w, --watch		Stay resident: auto-connect hotplug & renew DHCP"
//usage:     "\n	-d, --dry-run		Show actions without modifying network state"
//usage:     "\n\nDHCPv4 & static config:"
//usage:     "\n	-t, --timeout SEC	DHCP timeout per interface (default: 15)"
//usage:     "\n	-c, --carrier-timeout S	Link carrier wait timeout (default: 5)"
//usage:     "\n	    --renew		Renew active DHCPv4 lease from state file"
//usage:     "\n	    --daemon		Stay resident renewing DHCPv4 lease at T1"
//usage:     "\n	    --static IP/CIDR	Assign static IPv4 instead of DHCP"
//usage:     "\n	-g, --gateway IP	Default gateway for --static"
//usage:     "\n	    --dns IP[,IP...]	Override DNS servers (comma-separated)"
//usage:     "\n	    --fallback-dns	Append 1.1.1.1,8.8.8.8 after DHCP DNS"
//usage:     "\n	    --mtu N		Override interface MTU"
//usage:     "\n	    --no-dns		Do not modify /etc/resolv.conf"
//usage:     "\n	    --no-route		Do not modify default route"
//usage:     "\n	-r, --restore		Send DHCPRELEASE, restore DNS, drop rescue IP"
//usage:     "\n	    --down		Alias for --restore"
//usage:     "\n\nChecks & diagnostics:"
//usage:     "\n	    --no-check		Skip post-connect reachability/DNS/HTTP checks"
//usage:     "\n	    --check-only	Only run reachability, DNS, HTTP, IPv6 checks"
//usage:     "\n	    --check-host IP	Host IP for TCP probe (default: 1.1.1.1)"
//usage:     "\n	    --check-domain NAME	Domain for DNS probe (default: deb.debian.org)"
//usage:     "\n	    --check-url URL	Plain HTTP 204 URL for captive-portal check"
//usage:     "\n	    --no-http-check	Skip HTTP captive-portal probe"
//usage:     "\n	    --ipv6		Send ICMPv6 Router Solicitation & check SLAAC/RDNSS"
//usage:     "\n	    --remote-port PORT	Also check if PORT is listening (with 22, 23)"
//usage:     "\n	    --diag		One-shot diagnostics (ifaces, routes, ARP, DNS, dmesg)"
//usage:     "\n	-j, --json		Machine-readable JSON output"
//usage:     "\n	-q, --quiet		Minimal output"
//usage:     "\n	-v, --verbose		Verbose logging"

#include "libbb.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/route.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define RESCUE_SYS_NET       "/sys/class/net"
#define RESCUE_RESOLV_CONF   "/etc/resolv.conf"
#define RESCUE_RESOLV_BAK    "/tmp/rescue-resolv.conf.bak"
#define RESCUE_STATE_FILE    "/tmp/rescue-net.state"
#define RESCUE_DEFAULT_URL   "http://connectivitycheck.gstatic.com/generate_204"
#define RESCUE_MAX_IFACES    64
#define RESCUE_MAX_DNS       4
#define RESCUE_MAX_V6_ADDRS  4

/* DHCPv4 constants (RFC 2131 / RFC 2132) */
#define DHCP_SERVER_PORT     67
#define DHCP_CLIENT_PORT     68
#define DHCP_MAGIC_COOKIE    0x63825363U
#define DHCP_OP_BOOTREQUEST  1
#define DHCP_OP_BOOTREPLY    2
#define DHCP_HTYPE_ETHER     1
#define DHCP_FLAG_BROADCAST  0x8000U

#define DHCP_MSG_DISCOVER    1
#define DHCP_MSG_OFFER       2
#define DHCP_MSG_REQUEST     3
#define DHCP_MSG_DECLINE     4
#define DHCP_MSG_ACK         5
#define DHCP_MSG_NAK         6
#define DHCP_MSG_RELEASE     7

#define DHCP_OPT_PAD         0
#define DHCP_OPT_SUBNET      1
#define DHCP_OPT_ROUTER      3
#define DHCP_OPT_DNS         6
#define DHCP_OPT_DOMAIN      15
#define DHCP_OPT_MTU         26
#define DHCP_OPT_BROADCAST   28
#define DHCP_OPT_REQ_IP      50
#define DHCP_OPT_LEASE_TIME  51
#define DHCP_OPT_MSG_TYPE    53
#define DHCP_OPT_SERVER_ID   54
#define DHCP_OPT_PARAM_LIST  55
#define DHCP_OPT_RENEW_T1    58
#define DHCP_OPT_REBIND_T2   59
#define DHCP_OPT_END         255

/* ICMPv6 NDP option types */
#define ND_OPT_SRC_LLADDR    1
#define ND_OPT_PREFIX_INFO   3
#define ND_OPT_MTU           5
#define ND_OPT_RDNSS         25

enum rescue_iface_kind {
	KIND_OTHER = 0,
	KIND_WIFI,
	KIND_USB_TETHER,
	KIND_ETHERNET
};

enum rescue_prefer {
	PREFER_AUTO = 0,
	PREFER_ETH,
	PREFER_USB
};

enum rescue_http_state {
	HTTP_SKIPPED = 0,
	HTTP_OK_204,
	HTTP_CAPTIVE_REDIRECT,
	HTTP_CAPTIVE_BODY,
	HTTP_OTHER_STATUS,
	HTTP_FAILED
};

struct rescue_iface {
	char name[IFNAMSIZ];
	char driver[64];
	char mac_str[20];
	unsigned char mac[6];
	char operstate[24];
	char ip[INET_ADDRSTRLEN];
	char ip6_ll[INET6_ADDRSTRLEN];
	char ip6_global[INET6_ADDRSTRLEN];
	int type;
	int ifindex;
	int carrier;     /* 1 up, 0 down, -1 unknown */
	int speed_mbps;  /* -1 unknown */
	bool is_up;
	bool is_running;
	enum rescue_iface_kind kind;
	int score;
};

struct dhcp_packet {
	uint8_t  op;
	uint8_t  htype;
	uint8_t  hlen;
	uint8_t  hops;
	uint32_t xid;
	uint16_t secs;
	uint16_t flags;
	uint32_t ciaddr;
	uint32_t yiaddr;
	uint32_t siaddr;
	uint32_t giaddr;
	uint8_t  chaddr[16];
	uint8_t  sname[64];
	uint8_t  file[128];
	uint32_t cookie;
	uint8_t  options[312];
} __attribute__((packed));

struct rescue_lease {
	char iface[IFNAMSIZ];
	struct in_addr ip;
	struct in_addr netmask;
	struct in_addr broadcast;
	struct in_addr gateway;
	struct in_addr server_id;
	struct in_addr dns[RESCUE_MAX_DNS];
	int ndns;
	char domain[128];
	uint32_t lease_time;
	uint32_t t1_time;
	uint32_t t2_time;
	int mtu;
	bool from_dhcp;
};

struct rescue_http_result {
	enum rescue_http_state state;
	int status_code;
	char location[256];
};

struct rescue_v6_ra {
	bool received;
	char router[INET6_ADDRSTRLEN];
	char prefix[INET6_ADDRSTRLEN];
	int prefix_len;
	int mtu;
	char rdnss[RESCUE_MAX_DNS][INET6_ADDRSTRLEN];
	int nrdnss;
};

struct rescue_remote_status {
	bool ssh_ready;
	bool telnet_ready;
	bool custom_ready;
	int custom_port;
};

struct rescue_opts {
	bool scan_only;
	bool dry_run;
	bool wait_mode;
	int wait_timeout;
	bool watch_mode;
	bool renew_mode;
	bool daemon_mode;
	bool restore;
	bool fallback_dns;
	bool no_dns;
	bool no_route;
	bool no_check;
	bool no_http_check;
	bool check_only;
	bool check_ipv6;
	bool diag_mode;
	bool json;
	bool quiet;
	bool verbose;
	int prefer;
	int dhcp_timeout;
	int carrier_timeout;
	int mtu_override;
	int remote_port;
	const char *iface;
	const char *static_cidr;
	const char *static_gw;
	const char *dns_override;
	const char *check_host;
	const char *check_domain;
	const char *check_url;
};

static volatile sig_atomic_t g_rescue_stop = 0;

static void rescue_sig_handler(int sig)
{
	(void)sig;
	g_rescue_stop = 1;
}

static void rescue_log(const struct rescue_opts *o, const char *fmt, ...)
{
	va_list ap;
	if (o->quiet || o->json)
		return;
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	fflush(stdout);
}

static void rescue_vlog(const struct rescue_opts *o, const char *fmt, ...)
{
	va_list ap;
	if (!o->verbose || o->quiet || o->json)
		return;
	fputs("[debug] ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	fflush(stderr);
}

static void rescue_err(const struct rescue_opts *o, const char *fmt, ...)
{
	va_list ap;
	if (o->quiet)
		return;
	fputs("rescue: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	fflush(stderr);
}

static const char *rescue_kind_str(enum rescue_iface_kind k)
{
	switch (k) {
	case KIND_ETHERNET:   return "ethernet";
	case KIND_USB_TETHER: return "usb-tether";
	case KIND_WIFI:       return "wifi";
	default:              return "other";
	}
}

static const char *rescue_http_state_str(enum rescue_http_state s)
{
	switch (s) {
	case HTTP_OK_204:           return "ok";
	case HTTP_CAPTIVE_REDIRECT: return "captive-portal";
	case HTTP_CAPTIVE_BODY:     return "captive-portal";
	case HTTP_OTHER_STATUS:     return "unexpected-status";
	case HTTP_FAILED:           return "failed";
	default:                    return "skipped";
	}
}

static void rescue_json_str(const char *s)
{
	putchar('"');
	for (; s && *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c == '"' || c == '\\') { putchar('\\'); putchar((int)c); }
		else if (c == '\n') fputs("\\n", stdout);
		else if (c == '\r') fputs("\\r", stdout);
		else if (c == '\t') fputs("\\t", stdout);
		else if (c < 0x20) printf("\\u%04x", c);
		else putchar((int)c);
	}
	putchar('"');
}

static bool rescue_read_file(const char *path, char *buf, size_t bufsz)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;
	if (fd < 0)
		return false;
	n = read(fd, buf, bufsz - 1);
	close(fd);
	if (n < 0)
		return false;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
		buf[--n] = '\0';
	return true;
}

static bool rescue_path_exists(const char *path)
{
	struct stat st;
	return (lstat(path, &st) == 0);
}

static bool rescue_is_ignored_name(const char *name)
{
	static const char *const skip_exact[] = { ".", "..", "lo", NULL };
	static const char *const skip_prefix[] = {
		"docker", "veth", "virbr", "br-", "tun", "tap",
		"sit", "dummy", "bond", "ifb", "teql", "gre",
		"ip6tnl", "ip6gre", "erspan", "kube", "cni", "flannel",
		NULL
	};
	int i;
	for (i = 0; skip_exact[i]; i++) {
		if (strcmp(name, skip_exact[i]) == 0)
			return true;
	}
	for (i = 0; skip_prefix[i]; i++) {
		if (strncmp(name, skip_prefix[i], strlen(skip_prefix[i])) == 0)
			return true;
	}
	return false;
}

static bool rescue_is_usb_driver(const char *drv)
{
	static const char *const usb_drvs[] = {
		"rndis_host", "cdc_ether", "cdc_ncm", "cdc_eem",
		"cdc_subset", "cdc_mbim", "ipheth", "usbnet",
		"ax88179_178a", "asix", "r8152", "smsc95xx",
		"smsc75xx", "dm9601", "lan78xx", "sr9700", "mos7830",
		"qmi_wwan", "zaurus", "sierra_net", "kalmia",
		NULL
	};
	int i;
	for (i = 0; usb_drvs[i]; i++) {
		if (strcmp(drv, usb_drvs[i]) == 0)
			return true;
	}
	return false;
}

static enum rescue_iface_kind rescue_classify_iface(const char *name, const char *drv,
						    int type, const char *devlink)
{
	char wp[320];
	snprintf(wp, sizeof(wp), "%s/%.*s/wireless", RESCUE_SYS_NET, 64, name);
	if (rescue_path_exists(wp))
		return KIND_WIFI;
	snprintf(wp, sizeof(wp), "%s/%.*s/phy80211", RESCUE_SYS_NET, 64, name);
	if (rescue_path_exists(wp))
		return KIND_WIFI;

	if (type != ARPHRD_ETHER)
		return KIND_OTHER;

	if (rescue_is_usb_driver(drv) ||
	    (devlink && strstr(devlink, "/usb") != NULL) ||
	    strncmp(name, "usb", 3) == 0 ||
	    strncmp(name, "rndis", 5) == 0 ||
	    strncmp(name, "ncm", 3) == 0 ||
	    strncmp(name, "enx", 3) == 0 ||
	    (strncmp(name, "enp", 3) == 0 && strchr(name, 'u') != NULL)) {
		return KIND_USB_TETHER;
	}
	return KIND_ETHERNET;
}

static int rescue_score_iface(const struct rescue_iface *ifc, int prefer)
{
	int s = 0;
	if (ifc->kind == KIND_ETHERNET) {
		s += (prefer == PREFER_USB) ? 200 : 300;
	} else if (ifc->kind == KIND_USB_TETHER) {
		s += (prefer == PREFER_USB) ? 350 : (prefer == PREFER_ETH ? 180 : 290);
	} else if (ifc->kind == KIND_WIFI) {
		return -1;
	} else {
		s += 50;
	}
	if (ifc->carrier == 1) s += 1000;
	else if (ifc->is_running) s += 900;
	if (ifc->is_up) s += 20;
	if (ifc->speed_mbps > 0) s += (ifc->speed_mbps >= 1000) ? 15 : 5;
	return s;
}

static bool rescue_parse_mac(const char *s, unsigned char mac[6])
{
	unsigned int b[6];
	int i, n = 0;

	if (sscanf(s, "%x:%x:%x:%x:%x:%x%n",
		   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &n) != 6)
		return false;
	while (s[n] == ' ' || s[n] == '\t')
		n++;
	for (i = 0; i < 6; i++)
		if (b[i] > 0xffU)
			return false;
	if (s[n] != '\0')
		return false;
	for (i = 0; i < 6; i++)
		mac[i] = (unsigned char)b[i];
	return true;
}

static void rescue_read_ipv6_addrs(struct rescue_iface *ifcs, size_t n)
{
	FILE *fp = fopen("/proc/net/if_inet6", "r");
	char line[256];
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		char hex[40], dev[64], addr_str[INET6_ADDRSTRLEN];
		unsigned int ifidx, plen, scope, flags;
		struct in6_addr a6;
		int i;
		if (sscanf(line, "%32s %x %x %x %x %63s",
			   hex, &ifidx, &plen, &scope, &flags, dev) != 6)
			continue;
		if (strlen(hex) != 32)
			continue;
		for (i = 0; i < 16; i++) {
			unsigned int b = 0;
			if (sscanf(hex + i * 2, "%2x", &b) != 1) break;
			a6.s6_addr[i] = (unsigned char)b;
		}
		if (!inet_ntop(AF_INET6, &a6, addr_str, sizeof(addr_str)))
			continue;
		for (i = 0; i < (int)n; i++) {
			if (strcmp(ifcs[i].name, dev) != 0)
				continue;
			if (a6.s6_addr[0] == 0xfe && (a6.s6_addr[1] & 0xc0) == 0x80) {
				if (!ifcs[i].ip6_ll[0])
					snprintf(ifcs[i].ip6_ll, sizeof(ifcs[i].ip6_ll), "%s", addr_str);
			} else if (!IN6_IS_ADDR_LOOPBACK(&a6)) {
				if (!ifcs[i].ip6_global[0])
					snprintf(ifcs[i].ip6_global, sizeof(ifcs[i].ip6_global), "%s", addr_str);
			}
		}
	}
	fclose(fp);
}

static size_t rescue_scan_ifaces(struct rescue_iface *out, size_t max_out, int prefer)
{
	DIR *dir = opendir(RESCUE_SYS_NET);
	struct dirent *de;
	size_t n = 0;
	int sock = socket(AF_INET, SOCK_DGRAM, 0);

	if (!dir) {
		if (sock >= 0) close(sock);
		return 0;
	}
	while ((de = readdir(dir)) != NULL && n < max_out) {
		struct rescue_iface *ifc = &out[n];
		char path[320], buf[256], devlink[512];
		ssize_t rl;

		if (rescue_is_ignored_name(de->d_name))
			continue;
		memset(ifc, 0, sizeof(*ifc));
		ifc->carrier = -1;
		ifc->speed_mbps = -1;
		snprintf(ifc->name, sizeof(ifc->name), "%.*s", (int)(sizeof(ifc->name) - 1), de->d_name);

		snprintf(path, sizeof(path), "%s/%.*s/type", RESCUE_SYS_NET, 64, de->d_name);
		if (rescue_read_file(path, buf, sizeof(buf)))
			ifc->type = atoi(buf);

		snprintf(path, sizeof(path), "%s/%.*s/ifindex", RESCUE_SYS_NET, 64, de->d_name);
		if (rescue_read_file(path, buf, sizeof(buf)))
			ifc->ifindex = atoi(buf);

		snprintf(path, sizeof(path), "%s/%.*s/address", RESCUE_SYS_NET, 64, de->d_name);
		if (rescue_read_file(path, buf, sizeof(buf))) {
			snprintf(ifc->mac_str, sizeof(ifc->mac_str), "%.*s",
				 (int)(sizeof(ifc->mac_str) - 1), buf);
			rescue_parse_mac(ifc->mac_str, ifc->mac);
		}

		snprintf(path, sizeof(path), "%s/%.*s/operstate", RESCUE_SYS_NET, 64, de->d_name);
		if (rescue_read_file(path, buf, sizeof(buf)))
			snprintf(ifc->operstate, sizeof(ifc->operstate), "%.*s",
				 (int)(sizeof(ifc->operstate) - 1), buf);
		else
			snprintf(ifc->operstate, sizeof(ifc->operstate), "unknown");

		snprintf(path, sizeof(path), "%s/%.*s/carrier", RESCUE_SYS_NET, 64, de->d_name);
		if (rescue_read_file(path, buf, sizeof(buf)))
			ifc->carrier = atoi(buf) ? 1 : 0;

		snprintf(path, sizeof(path), "%s/%.*s/speed", RESCUE_SYS_NET, 64, de->d_name);
		if (rescue_read_file(path, buf, sizeof(buf))) {
			int spd = atoi(buf);
			if (spd > 0) ifc->speed_mbps = spd;
		}

		devlink[0] = '\0';
		snprintf(path, sizeof(path), "%s/%.*s/device", RESCUE_SYS_NET, 64, de->d_name);
		rl = readlink(path, devlink, sizeof(devlink) - 1);
		if (rl > 0) devlink[rl] = '\0';

		snprintf(path, sizeof(path), "%s/%.*s/device/driver", RESCUE_SYS_NET, 64, de->d_name);
		rl = readlink(path, buf, sizeof(buf) - 1);
		if (rl > 0) {
			char *slash;
			buf[rl] = '\0';
			slash = strrchr(buf, '/');
			snprintf(ifc->driver, sizeof(ifc->driver), "%.*s",
				 (int)(sizeof(ifc->driver) - 1), slash ? slash + 1 : buf);
		}

		if (sock >= 0) {
			struct ifreq ifr;
			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s",
				 (int)(sizeof(ifr.ifr_name) - 1), ifc->name);
			if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0) {
				ifc->is_up = (ifr.ifr_flags & IFF_UP) != 0;
				ifc->is_running = (ifr.ifr_flags & IFF_RUNNING) != 0;
			}
			if (ioctl(sock, SIOCGIFADDR, &ifr) == 0) {
				struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
				inet_ntop(AF_INET, &sin->sin_addr, ifc->ip, sizeof(ifc->ip));
			}
			if (ifc->ifindex <= 0 && ioctl(sock, SIOCGIFINDEX, &ifr) == 0)
				ifc->ifindex = ifr.ifr_ifindex;
			if (ifc->mac_str[0] == '\0' && ioctl(sock, SIOCGIFHWADDR, &ifr) == 0) {
				memcpy(ifc->mac, ifr.ifr_hwaddr.sa_data, 6);
				snprintf(ifc->mac_str, sizeof(ifc->mac_str),
					 "%02x:%02x:%02x:%02x:%02x:%02x",
					 ifc->mac[0], ifc->mac[1], ifc->mac[2],
					 ifc->mac[3], ifc->mac[4], ifc->mac[5]);
			}
		}

		ifc->kind = rescue_classify_iface(ifc->name, ifc->driver, ifc->type, devlink);
		ifc->score = rescue_score_iface(ifc, prefer);
		n++;
	}
	closedir(dir);
	if (sock >= 0) close(sock);

	rescue_read_ipv6_addrs(out, n);

	/* Sort candidates by descending score. */
	if (n > 1) {
		size_t i, j;
		for (i = 0; i < n; i++) {
			for (j = i + 1; j < n; j++) {
				if (out[j].score > out[i].score) {
					struct rescue_iface tmp = out[i];
					out[i] = out[j];
					out[j] = tmp;
				}
			}
		}
	}
	return n;
}

static void rescue_print_ifaces_json(const struct rescue_iface *ifcs, size_t n)
{
	size_t i;
	fputs("[\n", stdout);
	for (i = 0; i < n; i++) {
		fputs("  {\"name\":", stdout);
		rescue_json_str(ifcs[i].name);
		fputs(",\"kind\":", stdout);
		rescue_json_str(rescue_kind_str(ifcs[i].kind));
		fputs(",\"driver\":", stdout);
		rescue_json_str(ifcs[i].driver);
		fputs(",\"mac\":", stdout);
		rescue_json_str(ifcs[i].mac_str);
		fputs(",\"operstate\":", stdout);
		rescue_json_str(ifcs[i].operstate);
		printf(",\"up\":%s,\"running\":%s,\"carrier\":%d,\"speed_mbps\":%d,\"ip\":",
		       ifcs[i].is_up ? "true" : "false",
		       ifcs[i].is_running ? "true" : "false",
		       ifcs[i].carrier, ifcs[i].speed_mbps);
		rescue_json_str(ifcs[i].ip);
		fputs(",\"ipv6_link_local\":", stdout);
		rescue_json_str(ifcs[i].ip6_ll);
		fputs(",\"ipv6_global\":", stdout);
		rescue_json_str(ifcs[i].ip6_global);
		printf(",\"score\":%d}%s\n", ifcs[i].score, (i + 1 < n) ? "," : "");
	}
	fputs("]", stdout);
}

static void rescue_print_scan(const struct rescue_iface *ifcs, size_t n, bool json)
{
	size_t i;
	if (json) {
		fputs("{\"interfaces\":", stdout);
		rescue_print_ifaces_json(ifcs, n);
		fputs("}\n", stdout);
		return;
	}
	printf("%-12s %-11s %-13s %-17s %-7s %-4s %-15s %s\n",
	       "IFACE", "TYPE", "DRIVER", "MAC", "STATE", "LNK", "IPv4", "IPv6");
	for (i = 0; i < n; i++) {
		const char *v6 = ifcs[i].ip6_global[0] ? ifcs[i].ip6_global :
				 (ifcs[i].ip6_ll[0] ? ifcs[i].ip6_ll : "-");
		printf("%-12s %-11s %-13.13s %-17s %-7s %-4s %-15s %s\n",
		       ifcs[i].name,
		       rescue_kind_str(ifcs[i].kind),
		       ifcs[i].driver[0] ? ifcs[i].driver : "-",
		       ifcs[i].mac_str[0] ? ifcs[i].mac_str : "-",
		       ifcs[i].operstate,
		       ifcs[i].carrier == 1 ? "yes" : (ifcs[i].carrier == 0 ? "no" : "?"),
		       ifcs[i].ip[0] ? ifcs[i].ip : "-",
		       v6);
	}
}

/* ---- Interface bring-up & carrier wait ---- */

static int rescue_set_iface_up(const char *ifname, bool up)
{
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr;
	if (sock < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s",
		 (int)(sizeof(ifr.ifr_name) - 1), ifname);
	if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
		close(sock);
		return -1;
	}
	if (up) ifr.ifr_flags |= IFF_UP;
	else ifr.ifr_flags &= ~IFF_UP;
	if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) {
		close(sock);
		return -1;
	}
	close(sock);
	return 0;
}

static bool rescue_iface_has_carrier(const char *ifname)
{
	char path[320], buf[32];
	int sock;
	snprintf(path, sizeof(path), "%s/%.*s/carrier", RESCUE_SYS_NET, 64, ifname);
	if (rescue_read_file(path, buf, sizeof(buf)) && atoi(buf) == 1)
		return true;
	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock >= 0) {
		struct ifreq ifr;
		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s",
			 (int)(sizeof(ifr.ifr_name) - 1), ifname);
		if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_RUNNING)) {
			close(sock);
			return true;
		}
		close(sock);
	}
	return false;
}

static void rescue_ensure_loopback(const struct rescue_opts *o)
{
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr;
	if (sock < 0)
		return;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
	if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0 && !(ifr.ifr_flags & IFF_UP)) {
		ifr.ifr_flags |= (IFF_UP | IFF_LOOPBACK | IFF_RUNNING);
		if (ioctl(sock, SIOCSIFFLAGS, &ifr) == 0) {
			struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
			sin->sin_family = AF_INET;
			sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			(void)ioctl(sock, SIOCSIFADDR, &ifr);
			rescue_vlog(o, "brought up loopback interface lo");
		}
	}
	close(sock);
}

static bool rescue_wait_carrier(const char *ifname, int timeout_sec)
{
	int elapsed_ms = 0, limit_ms = timeout_sec * 1000;
	while (!g_rescue_stop) {
		if (rescue_iface_has_carrier(ifname))
			return true;
		if (elapsed_ms >= limit_ms)
			break;
		usleep(200000);
		elapsed_ms += 200;
	}
	return false;
}

/* ---- Internet checksum helpers (RFC 791 / RFC 768) ---- */

static uint16_t rescue_csum16(const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t sum = 0;
	while (len > 1) {
		sum += ((uint32_t)p[0] << 8) | p[1];
		p += 2;
		len -= 2;
	}
	if (len == 1)
		sum += (uint32_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	return (uint16_t)~sum;
}

static uint16_t rescue_udp_csum(uint32_t src_ip_n, uint32_t dst_ip_n,
				const struct udphdr *udp, const void *payload, size_t plen)
{
	uint32_t sum = 0;
	const uint8_t *p;
	size_t i;
	uint16_t ulen = (uint16_t)(sizeof(*udp) + plen);

	p = (const uint8_t *)&src_ip_n;
	sum += ((uint32_t)p[0] << 8) | p[1];
	sum += ((uint32_t)p[2] << 8) | p[3];
	p = (const uint8_t *)&dst_ip_n;
	sum += ((uint32_t)p[0] << 8) | p[1];
	sum += ((uint32_t)p[2] << 8) | p[3];
	sum += IPPROTO_UDP;
	sum += ulen;

	p = (const uint8_t *)udp;
	for (i = 0; i + 1 < sizeof(*udp); i += 2)
		sum += ((uint32_t)p[i] << 8) | p[i + 1];

	p = (const uint8_t *)payload;
	for (i = 0; i + 1 < plen; i += 2)
		sum += ((uint32_t)p[i] << 8) | p[i + 1];
	if (plen & 1)
		sum += (uint32_t)p[plen - 1] << 8;

	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	sum = ~sum & 0xffffU;
	return (uint16_t)(sum ? sum : 0xffffU);
}

/* ---- Built-in RFC 2131 / 2132 DHCPv4 client (acquire, renew, release) ---- */

static size_t dhcp_put_opt(uint8_t *opts, size_t pos, uint8_t code, uint8_t len, const void *val)
{
	opts[pos++] = code;
	opts[pos++] = len;
	if (len > 0 && val)
		memcpy(opts + pos, val, len);
	return pos + len;
}

static size_t dhcp_build_packet(struct dhcp_packet *p, uint32_t xid, const unsigned char mac[6],
				uint8_t msg_type, const struct in_addr *ciaddr,
				const struct in_addr *req_ip, const struct in_addr *srv_id)
{
	size_t pos = 0;
	static const uint8_t param_list[] = {
		DHCP_OPT_SUBNET, DHCP_OPT_ROUTER, DHCP_OPT_DNS, DHCP_OPT_DOMAIN,
		DHCP_OPT_MTU, DHCP_OPT_BROADCAST, DHCP_OPT_LEASE_TIME,
		DHCP_OPT_RENEW_T1, DHCP_OPT_REBIND_T2
	};

	memset(p, 0, sizeof(*p));
	p->op = DHCP_OP_BOOTREQUEST;
	p->htype = DHCP_HTYPE_ETHER;
	p->hlen = 6;
	p->xid = htonl(xid);
	if (ciaddr && ciaddr->s_addr != 0)
		p->ciaddr = ciaddr->s_addr;
	else
		p->flags = htons(DHCP_FLAG_BROADCAST);
	memcpy(p->chaddr, mac, 6);
	p->cookie = htonl(DHCP_MAGIC_COOKIE);

	pos = dhcp_put_opt(p->options, pos, DHCP_OPT_MSG_TYPE, 1, &msg_type);
	if (req_ip && req_ip->s_addr != 0)
		pos = dhcp_put_opt(p->options, pos, DHCP_OPT_REQ_IP, 4, &req_ip->s_addr);
	if (srv_id && srv_id->s_addr != 0)
		pos = dhcp_put_opt(p->options, pos, DHCP_OPT_SERVER_ID, 4, &srv_id->s_addr);
	if (msg_type != DHCP_MSG_RELEASE)
		pos = dhcp_put_opt(p->options, pos, DHCP_OPT_PARAM_LIST, (uint8_t)sizeof(param_list), param_list);
	p->options[pos++] = DHCP_OPT_END;
	return (size_t)((const uint8_t *)p->options - (const uint8_t *)p) + pos;
}

static int dhcp_send_raw(int fd, int ifindex, uint32_t src_ip_n, uint32_t dst_ip_n,
			 const struct dhcp_packet *pkt, size_t pkt_len)
{
	uint8_t frame[1500];
	struct iphdr ip;
	struct udphdr udp;
	struct sockaddr_ll sll;
	size_t total = sizeof(ip) + sizeof(udp) + pkt_len;

	if (total > sizeof(frame))
		return -1;

	memset(&ip, 0, sizeof(ip));
	ip.ihl = 5;
	ip.version = 4;
	ip.tot_len = htons((uint16_t)total);
	ip.ttl = 64;
	ip.protocol = IPPROTO_UDP;
	ip.saddr = src_ip_n;
	ip.daddr = dst_ip_n;
	ip.check = htons(rescue_csum16(&ip, sizeof(ip)));

	memset(&udp, 0, sizeof(udp));
	udp.source = htons(DHCP_CLIENT_PORT);
	udp.dest = htons(DHCP_SERVER_PORT);
	udp.len = htons((uint16_t)(sizeof(udp) + pkt_len));
	udp.check = htons(rescue_udp_csum(ip.saddr, ip.daddr, &udp, pkt, pkt_len));

	memcpy(frame, &ip, sizeof(ip));
	memcpy(frame + sizeof(ip), &udp, sizeof(udp));
	memcpy(frame + sizeof(ip) + sizeof(udp), pkt, pkt_len);

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IP);
	sll.sll_ifindex = ifindex;
	sll.sll_halen = 6;
	memset(sll.sll_addr, 0xff, 6);

	return (sendto(fd, frame, total, 0, (struct sockaddr *)&sll, sizeof(sll)) == (ssize_t)total) ? 0 : -1;
}

static uint8_t dhcp_parse_reply(const uint8_t *buf, size_t len, uint32_t xid,
				const unsigned char mac[6], struct rescue_lease *lease)
{
	const struct iphdr *ip;
	const struct udphdr *udp;
	const struct dhcp_packet *p;
	size_t ihl, opt_len, i = 0;
	uint8_t msg_type = 0;

	if (len < sizeof(struct iphdr) + sizeof(struct udphdr) + 240)
		return 0;
	ip = (const struct iphdr *)buf;
	if (ip->version != 4 || ip->protocol != IPPROTO_UDP)
		return 0;
	ihl = (size_t)ip->ihl * 4U;
	if (ihl < 20 || len < ihl + sizeof(struct udphdr) + 240)
		return 0;
	udp = (const struct udphdr *)(buf + ihl);
	if (ntohs(udp->dest) != DHCP_CLIENT_PORT)
		return 0;
	p = (const struct dhcp_packet *)(buf + ihl + sizeof(struct udphdr));
	if (p->op != DHCP_OP_BOOTREPLY || ntohl(p->xid) != xid)
		return 0;
	if (memcmp(p->chaddr, mac, 6) != 0)
		return 0;
	if (ntohl(p->cookie) != DHCP_MAGIC_COOKIE)
		return 0;

	lease->ip.s_addr = p->yiaddr;
	opt_len = len - (ihl + sizeof(struct udphdr) + 240);
	if (opt_len > sizeof(p->options))
		opt_len = sizeof(p->options);

	while (i < opt_len) {
		uint8_t code = p->options[i++];
		uint8_t olen;
		if (code == DHCP_OPT_PAD) continue;
		if (code == DHCP_OPT_END) break;
		if (i >= opt_len) break;
		olen = p->options[i++];
		if (i + olen > opt_len) break;
		switch (code) {
		case DHCP_OPT_MSG_TYPE:
			if (olen >= 1) msg_type = p->options[i];
			break;
		case DHCP_OPT_SUBNET:
			if (olen >= 4) memcpy(&lease->netmask.s_addr, p->options + i, 4);
			break;
		case DHCP_OPT_BROADCAST:
			if (olen >= 4) memcpy(&lease->broadcast.s_addr, p->options + i, 4);
			break;
		case DHCP_OPT_ROUTER:
			if (olen >= 4 && lease->gateway.s_addr == 0)
				memcpy(&lease->gateway.s_addr, p->options + i, 4);
			break;
		case DHCP_OPT_SERVER_ID:
			if (olen >= 4) memcpy(&lease->server_id.s_addr, p->options + i, 4);
			break;
		case DHCP_OPT_DNS: {
			uint8_t off;
			lease->ndns = 0;
			for (off = 0; off + 4 <= olen && lease->ndns < RESCUE_MAX_DNS; off += 4) {
				memcpy(&lease->dns[lease->ndns].s_addr, p->options + i + off, 4);
				lease->ndns++;
			}
			break;
		}
		case DHCP_OPT_DOMAIN: {
			size_t dl = (olen < sizeof(lease->domain) - 1) ? olen : (sizeof(lease->domain) - 1);
			memcpy(lease->domain, p->options + i, dl);
			lease->domain[dl] = '\0';
			break;
		}
		case DHCP_OPT_MTU:
			if (olen >= 2) {
				uint16_t m;
				memcpy(&m, p->options + i, 2);
				lease->mtu = (int)ntohs(m);
			}
			break;
		case DHCP_OPT_LEASE_TIME:
			if (olen >= 4) {
				uint32_t v;
				memcpy(&v, p->options + i, 4);
				lease->lease_time = ntohl(v);
			}
			break;
		case DHCP_OPT_RENEW_T1:
			if (olen >= 4) {
				uint32_t v;
				memcpy(&v, p->options + i, 4);
				lease->t1_time = ntohl(v);
			}
			break;
		case DHCP_OPT_REBIND_T2:
			if (olen >= 4) {
				uint32_t v;
				memcpy(&v, p->options + i, 4);
				lease->t2_time = ntohl(v);
			}
			break;
		default:
			break;
		}
		i += olen;
	}
	if (lease->lease_time > 0) {
		if (lease->t1_time == 0) lease->t1_time = lease->lease_time / 2U;
		if (lease->t2_time == 0) lease->t2_time = (uint32_t)((uint64_t)lease->lease_time * 7ULL / 8ULL);
	}
	return msg_type;
}

static uint32_t rescue_gen_xid(void)
{
	uint32_t x = (uint32_t)time(NULL) ^ ((uint32_t)getpid() << 16);
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd >= 0) {
		(void)read(fd, &x, sizeof(x));
		close(fd);
	}
	return x ? x : 0x52455343U;
}

static int dhcp_open_packet_sock(int ifindex)
{
	struct sockaddr_ll sll;
	int fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
	if (fd < 0)
		return -1;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IP);
	sll.sll_ifindex = ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int rescue_dhcp_acquire(const struct rescue_iface *ifc, const struct rescue_opts *o,
			       struct rescue_lease *lease)
{
	int fd, attempt = 0;
	struct dhcp_packet pkt;
	size_t pkt_len;
	uint32_t xid;
	time_t deadline;
	bool have_offer = false;
	struct in_addr offer_ip = { 0 }, offer_srv = { 0 };

	memset(lease, 0, sizeof(*lease));
	snprintf(lease->iface, sizeof(lease->iface), "%.*s", (int)(sizeof(lease->iface) - 1), ifc->name);
	lease->from_dhcp = true;

	fd = dhcp_open_packet_sock(ifc->ifindex);
	if (fd < 0) {
		rescue_err(o, "AF_PACKET socket failed on %s: %s (need CAP_NET_RAW/root)",
			   ifc->name, strerror(errno));
		return -1;
	}

	xid = rescue_gen_xid();
	deadline = time(NULL) + o->dhcp_timeout;

	while (!g_rescue_stop && time(NULL) < deadline) {
		int wait_s = (attempt < 2) ? 2 : 3;
		time_t send_end;

		if (!have_offer) {
			pkt_len = dhcp_build_packet(&pkt, xid, ifc->mac, DHCP_MSG_DISCOVER, NULL, NULL, NULL);
			rescue_vlog(o, "DHCPDISCOVER on %s (xid=0x%08x)", ifc->name, xid);
		} else {
			pkt_len = dhcp_build_packet(&pkt, xid, ifc->mac, DHCP_MSG_REQUEST,
						    NULL, &offer_ip, &offer_srv);
			rescue_vlog(o, "DHCPREQUEST on %s for %s", ifc->name, inet_ntoa(offer_ip));
		}
		(void)dhcp_send_raw(fd, ifc->ifindex, htonl(INADDR_ANY), htonl(INADDR_BROADCAST), &pkt, pkt_len);

		send_end = time(NULL) + wait_s;
		if (send_end > deadline) send_end = deadline;

		while (!g_rescue_stop && time(NULL) <= send_end) {
			struct pollfd pfd;
			uint8_t rbuf[1600];
			ssize_t rn;
			struct rescue_lease tmp;
			uint8_t mtype;

			pfd.fd = fd;
			pfd.events = POLLIN;
			if (poll(&pfd, 1, 500) <= 0 || !(pfd.revents & POLLIN))
				continue;
			rn = recv(fd, rbuf, sizeof(rbuf), 0);
			if (rn <= 0) continue;
			memset(&tmp, 0, sizeof(tmp));
			mtype = dhcp_parse_reply(rbuf, (size_t)rn, xid, ifc->mac, &tmp);
			if (mtype == DHCP_MSG_OFFER && !have_offer) {
				offer_ip = tmp.ip;
				offer_srv = tmp.server_id;
				have_offer = true;
				rescue_vlog(o, "DHCPOFFER %s from %s", inet_ntoa(offer_ip), inet_ntoa(offer_srv));
				break;
			}
			if (mtype == DHCP_MSG_ACK && have_offer) {
				snprintf(tmp.iface, sizeof(tmp.iface), "%.*s", (int)(sizeof(tmp.iface) - 1), ifc->name);
				tmp.from_dhcp = true;
				if (tmp.netmask.s_addr == 0)
					tmp.netmask.s_addr = htonl(0xffffff00U);
				if (tmp.broadcast.s_addr == 0)
					tmp.broadcast.s_addr = (tmp.ip.s_addr & tmp.netmask.s_addr) |
							       ~tmp.netmask.s_addr;
				*lease = tmp;
				close(fd);
				return 0;
			}
			if (mtype == DHCP_MSG_NAK) {
				have_offer = false;
				offer_ip.s_addr = 0;
				offer_srv.s_addr = 0;
				xid = rescue_gen_xid();
				break;
			}
		}
		attempt++;
	}

	close(fd);
	return -1;
}

static int rescue_dhcp_renew(const struct rescue_iface *ifc, const struct rescue_opts *o,
			     struct rescue_lease *lease)
{
	int fd, attempt;
	struct dhcp_packet pkt;
	size_t pkt_len;
	uint32_t xid = rescue_gen_xid();

	if (lease->ip.s_addr == 0)
		return rescue_dhcp_acquire(ifc, o, lease);

	fd = dhcp_open_packet_sock(ifc->ifindex);
	if (fd < 0)
		return -1;

	/* RFC 2131 §4.4.5 RENEWING: set ciaddr, omit options 50 and 54. */
	pkt_len = dhcp_build_packet(&pkt, xid, ifc->mac, DHCP_MSG_REQUEST, &lease->ip, NULL, NULL);
	for (attempt = 0; attempt < 3 && !g_rescue_stop; attempt++) {
		uint32_t dst = (attempt == 0 && lease->server_id.s_addr != 0)
			       ? lease->server_id.s_addr : htonl(INADDR_BROADCAST);
		time_t end = time(NULL) + 2;
		rescue_vlog(o, "DHCPREQUEST (renew) on %s for %s", ifc->name, inet_ntoa(lease->ip));
		(void)dhcp_send_raw(fd, ifc->ifindex, lease->ip.s_addr, dst, &pkt, pkt_len);
		while (!g_rescue_stop && time(NULL) <= end) {
			struct pollfd pfd;
			uint8_t rbuf[1600];
			ssize_t rn;
			struct rescue_lease tmp;
			uint8_t mtype;

			pfd.fd = fd;
			pfd.events = POLLIN;
			if (poll(&pfd, 1, 500) <= 0 || !(pfd.revents & POLLIN))
				continue;
			rn = recv(fd, rbuf, sizeof(rbuf), 0);
			if (rn <= 0) continue;
			memset(&tmp, 0, sizeof(tmp));
			mtype = dhcp_parse_reply(rbuf, (size_t)rn, xid, ifc->mac, &tmp);
			if (mtype == DHCP_MSG_ACK) {
				snprintf(tmp.iface, sizeof(tmp.iface), "%.*s", (int)(sizeof(tmp.iface) - 1), ifc->name);
				tmp.from_dhcp = true;
				if (tmp.netmask.s_addr == 0) tmp.netmask = lease->netmask;
				if (tmp.gateway.s_addr == 0) tmp.gateway = lease->gateway;
				if (tmp.server_id.s_addr == 0) tmp.server_id = lease->server_id;
				if (tmp.broadcast.s_addr == 0)
					tmp.broadcast.s_addr = (tmp.ip.s_addr & tmp.netmask.s_addr) |
							       ~tmp.netmask.s_addr;
				*lease = tmp;
				close(fd);
				return 0;
			}
			if (mtype == DHCP_MSG_NAK) {
				close(fd);
				return rescue_dhcp_acquire(ifc, o, lease);
			}
		}
	}
	close(fd);
	return rescue_dhcp_acquire(ifc, o, lease);
}

static void rescue_dhcp_release(const struct rescue_lease *lease, const struct rescue_opts *o)
{
	struct rescue_iface ifcs[RESCUE_MAX_IFACES];
	size_t n, i;
	struct dhcp_packet pkt;
	size_t pkt_len;
	int fd;

	if (!lease->from_dhcp || lease->ip.s_addr == 0 || !lease->iface[0])
		return;
	n = rescue_scan_ifaces(ifcs, RESCUE_MAX_IFACES, PREFER_AUTO);
	for (i = 0; i < n; i++) {
		if (strcmp(ifcs[i].name, lease->iface) == 0)
			break;
	}
	if (i == n || ifcs[i].ifindex <= 0)
		return;

	fd = dhcp_open_packet_sock(ifcs[i].ifindex);
	if (fd < 0)
		return;
	pkt_len = dhcp_build_packet(&pkt, rescue_gen_xid(), ifcs[i].mac, DHCP_MSG_RELEASE,
				    &lease->ip, NULL,
				    lease->server_id.s_addr ? &lease->server_id : NULL);
	{
		uint32_t dst = lease->server_id.s_addr ? lease->server_id.s_addr : htonl(INADDR_BROADCAST);
		if (dhcp_send_raw(fd, ifcs[i].ifindex, lease->ip.s_addr, dst, &pkt, pkt_len) == 0)
			rescue_vlog(o, "sent DHCPRELEASE for %s on %s", inet_ntoa(lease->ip), lease->iface);
	}
	close(fd);
}

/* ---- Parse static IP/CIDR + DNS list ---- */

static bool rescue_parse_cidr(const char *s, struct in_addr *ip, struct in_addr *mask)
{
	char copy[64], *slash;
	int prefix = 24;
	snprintf(copy, sizeof(copy), "%s", s);
	slash = strchr(copy, '/');
	if (slash) {
		*slash = '\0';
		prefix = atoi(slash + 1);
		if (prefix < 0 || prefix > 32)
			return false;
	}
	if (inet_pton(AF_INET, copy, ip) != 1)
		return false;
	mask->s_addr = (prefix == 0) ? 0 : htonl(0xffffffffU << (32 - prefix));
	return true;
}

static void rescue_parse_dns_list(const char *csv, struct in_addr dns[], int *ndns)
{
	char *buf = xstrdup(csv), *tok, *save = NULL;
	*ndns = 0;
	for (tok = strtok_r(buf, ", ", &save); tok && *ndns < RESCUE_MAX_DNS;
	     tok = strtok_r(NULL, ", ", &save)) {
		if (inet_pton(AF_INET, tok, &dns[*ndns]) == 1)
			(*ndns)++;
	}
	free(buf);
}

static void rescue_append_fallback_dns(struct rescue_lease *lease)
{
	static const char *const fb[] = { "1.1.1.1", "8.8.8.8", NULL };
	int i, j;
	for (i = 0; fb[i] && lease->ndns < RESCUE_MAX_DNS; i++) {
		struct in_addr a;
		bool exists = false;
		if (inet_pton(AF_INET, fb[i], &a) != 1) continue;
		for (j = 0; j < lease->ndns; j++) {
			if (lease->dns[j].s_addr == a.s_addr) { exists = true; break; }
		}
		if (!exists)
			lease->dns[lease->ndns++] = a;
	}
}

/* ---- State save/load + temporary /etc/resolv.conf & IP/route config ---- */

static int rescue_copy_file(const char *src, const char *dst)
{
	int in = open(src, O_RDONLY), out;
	char buf[1024];
	ssize_t n;
	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0) {
		if (write(out, buf, (size_t)n) != n) {
			close(in);
			close(out);
			return -1;
		}
	}
	close(in);
	close(out);
	return 0;
}

static void rescue_backup_resolv(const struct rescue_opts *o)
{
	struct stat st;
	if (rescue_path_exists(RESCUE_RESOLV_BAK) || rescue_path_exists(RESCUE_RESOLV_BAK ".link"))
		return;
	if (lstat(RESCUE_RESOLV_CONF, &st) != 0)
		return;
	if (S_ISLNK(st.st_mode)) {
		char target[256];
		ssize_t rl = readlink(RESCUE_RESOLV_CONF, target, sizeof(target) - 1);
		if (rl > 0) {
			FILE *fp = fopen(RESCUE_RESOLV_BAK ".link", "w");
			target[rl] = '\0';
			if (fp) { fprintf(fp, "%s\n", target); fclose(fp); }
			rescue_vlog(o, "backed up resolv.conf symlink -> %s", target);
		}
	} else if (S_ISREG(st.st_mode)) {
		if (rescue_copy_file(RESCUE_RESOLV_CONF, RESCUE_RESOLV_BAK) == 0)
			rescue_vlog(o, "backed up %s -> %s", RESCUE_RESOLV_CONF, RESCUE_RESOLV_BAK);
	}
}

static int rescue_write_resolv(const struct rescue_lease *lease, const struct rescue_v6_ra *ra,
			       const struct rescue_opts *o)
{
	struct stat st;
	FILE *fp;
	int i;

	rescue_backup_resolv(o);
	if (lstat(RESCUE_RESOLV_CONF, &st) == 0 && S_ISLNK(st.st_mode))
		unlink(RESCUE_RESOLV_CONF);

	fp = fopen(RESCUE_RESOLV_CONF, "w");
	if (!fp) {
		rescue_err(o, "cannot write %s: %s", RESCUE_RESOLV_CONF, strerror(errno));
		return -1;
	}
	fputs("# Generated temporarily by busybox rescue (undo with: rescue --restore)\n", fp);
	if (lease->domain[0])
		fprintf(fp, "search %s\n", lease->domain);
	for (i = 0; i < lease->ndns; i++)
		fprintf(fp, "nameserver %s\n", inet_ntoa(lease->dns[i]));
	if (ra && ra->nrdnss > 0) {
		for (i = 0; i < ra->nrdnss; i++)
			fprintf(fp, "nameserver %s\n", ra->rdnss[i]);
	}
	fclose(fp);
	return 0;
}

static int rescue_apply_ip_route(const struct rescue_lease *lease, const struct rescue_opts *o)
{
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr;
	struct sockaddr_in *sin;

	if (sock < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s",
		 (int)(sizeof(ifr.ifr_name) - 1), lease->iface);

	sin = (struct sockaddr_in *)&ifr.ifr_addr;
	sin->sin_family = AF_INET;
	sin->sin_addr = lease->ip;
	if (ioctl(sock, SIOCSIFADDR, &ifr) < 0) {
		rescue_err(o, "SIOCSIFADDR(%s): %s", lease->iface, strerror(errno));
		close(sock);
		return -1;
	}

	sin = (struct sockaddr_in *)&ifr.ifr_netmask;
	sin->sin_family = AF_INET;
	sin->sin_addr = lease->netmask;
	if (ioctl(sock, SIOCSIFNETMASK, &ifr) < 0) {
		rescue_err(o, "SIOCSIFNETMASK(%s): %s", lease->iface, strerror(errno));
		close(sock);
		return -1;
	}

	sin = (struct sockaddr_in *)&ifr.ifr_broadaddr;
	sin->sin_family = AF_INET;
	sin->sin_addr = lease->broadcast;
	(void)ioctl(sock, SIOCSIFBRDADDR, &ifr);

	if (lease->mtu >= 576 && lease->mtu <= 9000) {
		ifr.ifr_mtu = lease->mtu;
		(void)ioctl(sock, SIOCSIFMTU, &ifr);
	}

	if (!o->no_route && lease->gateway.s_addr != 0) {
		struct rtentry rt;
		if ((lease->gateway.s_addr & lease->netmask.s_addr) !=
		    (lease->ip.s_addr & lease->netmask.s_addr)) {
			memset(&rt, 0, sizeof(rt));
			sin = (struct sockaddr_in *)&rt.rt_dst;
			sin->sin_family = AF_INET;
			sin->sin_addr = lease->gateway;
			sin = (struct sockaddr_in *)&rt.rt_genmask;
			sin->sin_family = AF_INET;
			sin->sin_addr.s_addr = htonl(0xffffffffU);
			rt.rt_flags = RTF_UP | RTF_HOST;
			rt.rt_dev = (char *)lease->iface;
			(void)ioctl(sock, SIOCADDRT, &rt);
		}
		memset(&rt, 0, sizeof(rt));
		sin = (struct sockaddr_in *)&rt.rt_dst;
		sin->sin_family = AF_INET;
		sin = (struct sockaddr_in *)&rt.rt_genmask;
		sin->sin_family = AF_INET;
		rt.rt_flags = RTF_UP | RTF_GATEWAY;
		(void)ioctl(sock, SIOCDELRT, &rt);

		memset(&rt, 0, sizeof(rt));
		sin = (struct sockaddr_in *)&rt.rt_dst;
		sin->sin_family = AF_INET;
		sin = (struct sockaddr_in *)&rt.rt_genmask;
		sin->sin_family = AF_INET;
		sin = (struct sockaddr_in *)&rt.rt_gateway;
		sin->sin_family = AF_INET;
		sin->sin_addr = lease->gateway;
		rt.rt_flags = RTF_UP | RTF_GATEWAY;
		rt.rt_dev = (char *)lease->iface;
		if (ioctl(sock, SIOCADDRT, &rt) < 0 && errno != EEXIST) {
			rescue_err(o, "SIOCADDRT default gw %s: %s",
				   inet_ntoa(lease->gateway), strerror(errno));
			close(sock);
			return -1;
		}
	}
	close(sock);
	return 0;
}

static void rescue_save_state(const struct rescue_lease *lease)
{
	FILE *fp = fopen(RESCUE_STATE_FILE, "w");
	int i;
	if (!fp)
		return;
	fprintf(fp, "iface=%s\n", lease->iface);
	fprintf(fp, "ip=%s\n", inet_ntoa(lease->ip));
	fprintf(fp, "netmask=%s\n", inet_ntoa(lease->netmask));
	fprintf(fp, "gateway=%s\n", inet_ntoa(lease->gateway));
	fprintf(fp, "server_id=%s\n", inet_ntoa(lease->server_id));
	fprintf(fp, "mtu=%d\n", lease->mtu);
	fprintf(fp, "lease_time=%u\n", lease->lease_time);
	fprintf(fp, "t1=%u\n", lease->t1_time);
	fprintf(fp, "t2=%u\n", lease->t2_time);
	fprintf(fp, "from_dhcp=%d\n", lease->from_dhcp ? 1 : 0);
	if (lease->domain[0])
		fprintf(fp, "domain=%s\n", lease->domain);
	for (i = 0; i < lease->ndns; i++)
		fprintf(fp, "dns=%s\n", inet_ntoa(lease->dns[i]));
	fclose(fp);
}

static bool rescue_load_state(struct rescue_lease *lease)
{
	FILE *fp = fopen(RESCUE_STATE_FILE, "r");
	char line[256];
	memset(lease, 0, sizeof(*lease));
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp)) {
		size_t n = strlen(line);
		while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
		if (strncmp(line, "iface=", 6) == 0)
			snprintf(lease->iface, sizeof(lease->iface), "%.*s", (int)(sizeof(lease->iface) - 1), line + 6);
		else if (strncmp(line, "ip=", 3) == 0)
			(void)inet_pton(AF_INET, line + 3, &lease->ip);
		else if (strncmp(line, "netmask=", 8) == 0)
			(void)inet_pton(AF_INET, line + 8, &lease->netmask);
		else if (strncmp(line, "gateway=", 8) == 0)
			(void)inet_pton(AF_INET, line + 8, &lease->gateway);
		else if (strncmp(line, "server_id=", 10) == 0)
			(void)inet_pton(AF_INET, line + 10, &lease->server_id);
		else if (strncmp(line, "mtu=", 4) == 0)
			lease->mtu = atoi(line + 4);
		else if (strncmp(line, "lease_time=", 11) == 0)
			lease->lease_time = (uint32_t)strtoul(line + 11, NULL, 10);
		else if (strncmp(line, "t1=", 3) == 0)
			lease->t1_time = (uint32_t)strtoul(line + 3, NULL, 10);
		else if (strncmp(line, "t2=", 3) == 0)
			lease->t2_time = (uint32_t)strtoul(line + 3, NULL, 10);
		else if (strncmp(line, "from_dhcp=", 10) == 0)
			lease->from_dhcp = (atoi(line + 10) != 0);
		else if (strncmp(line, "domain=", 7) == 0)
			snprintf(lease->domain, sizeof(lease->domain), "%.*s", (int)(sizeof(lease->domain) - 1), line + 7);
		else if (strncmp(line, "dns=", 4) == 0 && lease->ndns < RESCUE_MAX_DNS) {
			if (inet_pton(AF_INET, line + 4, &lease->dns[lease->ndns]) == 1)
				lease->ndns++;
		}
	}
	fclose(fp);
	return (lease->iface[0] != '\0');
}

static int rescue_restore(const struct rescue_opts *o)
{
	struct rescue_lease st_lease;
	bool had_state = rescue_load_state(&st_lease);
	int sock;

	if (had_state) {
		/* Send DHCPRELEASE before dropping address/route. */
		rescue_dhcp_release(&st_lease, o);

		sock = socket(AF_INET, SOCK_DGRAM, 0);
		if (sock >= 0) {
			struct ifreq ifr;
			struct rtentry rt;
			struct sockaddr_in *sin;

			if (st_lease.gateway.s_addr != 0) {
				memset(&rt, 0, sizeof(rt));
				sin = (struct sockaddr_in *)&rt.rt_dst;
				sin->sin_family = AF_INET;
				sin = (struct sockaddr_in *)&rt.rt_genmask;
				sin->sin_family = AF_INET;
				sin = (struct sockaddr_in *)&rt.rt_gateway;
				sin->sin_family = AF_INET;
				sin->sin_addr = st_lease.gateway;
				rt.rt_flags = RTF_UP | RTF_GATEWAY;
				rt.rt_dev = st_lease.iface;
				(void)ioctl(sock, SIOCDELRT, &rt);
			}
			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s",
				 (int)(sizeof(ifr.ifr_name) - 1), st_lease.iface);
			sin = (struct sockaddr_in *)&ifr.ifr_addr;
			sin->sin_family = AF_INET;
			sin->sin_addr.s_addr = INADDR_ANY;
			(void)ioctl(sock, SIOCSIFADDR, &ifr);
			close(sock);
			(void)rescue_set_iface_up(st_lease.iface, false);
			rescue_log(o, "released and cleared temporary config on %s", st_lease.iface);
		}
	}

	if (rescue_path_exists(RESCUE_RESOLV_BAK ".link")) {
		char target[256];
		if (rescue_read_file(RESCUE_RESOLV_BAK ".link", target, sizeof(target))) {
			unlink(RESCUE_RESOLV_CONF);
			if (symlink(target, RESCUE_RESOLV_CONF) == 0)
				rescue_log(o, "restored %s symlink -> %s", RESCUE_RESOLV_CONF, target);
		}
		unlink(RESCUE_RESOLV_BAK ".link");
	} else if (rescue_path_exists(RESCUE_RESOLV_BAK)) {
		if (rescue_copy_file(RESCUE_RESOLV_BAK, RESCUE_RESOLV_CONF) == 0)
			rescue_log(o, "restored %s", RESCUE_RESOLV_CONF);
		unlink(RESCUE_RESOLV_BAK);
	}

	unlink(RESCUE_STATE_FILE);
	if (!had_state)
		rescue_log(o, "nothing to restore");
	return 0;
}

/* ---- Connectivity checks: TCP, DNS, HTTP 204 captive-portal ---- */

static bool rescue_tcp_probe(const char *ip, int port, int timeout_ms)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in sin;
	int fl, rc, err = 0;
	socklen_t elen = sizeof(err);
	struct pollfd pfd;

	if (fd < 0)
		return false;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1) {
		close(fd);
		return false;
	}
	fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
	if (rc == 0) {
		close(fd);
		return true;
	}
	if (errno != EINPROGRESS) {
		close(fd);
		return false;
	}
	pfd.fd = fd;
	pfd.events = POLLOUT;
	if (poll(&pfd, 1, timeout_ms) <= 0) {
		close(fd);
		return false;
	}
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
		close(fd);
		return true;
	}
	close(fd);
	return false;
}

static bool rescue_dns_probe(const char *domain)
{
	struct addrinfo hints, *res = NULL;
	int rc;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	rc = getaddrinfo(domain, "80", &hints, &res);
	if (res) freeaddrinfo(res);
	return (rc == 0);
}

static bool rescue_parse_http_url(const char *url, char *host, size_t hostsz,
				  char *port, size_t portsz, char *path, size_t pathsz)
{
	const char *p = url, *slash, *colon;
	size_t hlen;
	if (strncmp(p, "http://", 7) == 0)
		p += 7;
	else if (strncmp(p, "https://", 8) == 0)
		return false; /* Plain HTTP only (no TLS dependency). */
	slash = strchr(p, '/');
	if (slash) {
		hlen = (size_t)(slash - p);
		snprintf(path, pathsz, "%.*s", (int)(pathsz - 1), slash);
	} else {
		hlen = strlen(p);
		snprintf(path, pathsz, "/");
	}
	if (hlen == 0 || hlen >= hostsz)
		return false;
	snprintf(host, hostsz, "%.*s", (int)hlen, p);
	snprintf(port, portsz, "80");
	colon = strchr(host, ':');
	if (colon) {
		snprintf(port, portsz, "%.*s", (int)(portsz - 1), colon + 1);
		host[colon - host] = '\0';
	}
	return (host[0] != '\0');
}

static long long rescue_mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000L;
}

static void rescue_http_probe(const char *url, int timeout_ms, struct rescue_http_result *out)
{
	char host[128], port[16], path[256], req[512], resp[1024];
	struct addrinfo hints, *res = NULL, *ai;
	int fd = -1;
	long long deadline;

	memset(out, 0, sizeof(*out));
	out->state = HTTP_FAILED;

	if (!rescue_parse_http_url(url, host, sizeof(host), port, sizeof(port), path, sizeof(path)))
		return;
	if (timeout_ms < 0)
		timeout_ms = 0;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port, &hints, &res) != 0)
		return;

	deadline = rescue_mono_ms() + timeout_ms;
	for (ai = res; ai; ai = ai->ai_next) {
		struct pollfd pfd;
		int fl, err = 0, left;
		socklen_t elen = sizeof(err);
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) continue;
		fl = fcntl(fd, F_GETFL, 0);
		if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
			break;
		if (errno == EINPROGRESS) {
			left = (int)(deadline - rescue_mono_ms());
			if (left < 0) left = 0;
			pfd.fd = fd;
			pfd.events = POLLOUT;
			if (poll(&pfd, 1, left) > 0 &&
			    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0)
				break;
		}
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0)
		return;

	{
		int rlen = snprintf(req, sizeof(req),
				    "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: busybox-rescue/1.0\r\nConnection: close\r\n\r\n",
				    path, host);
		if (rlen > 0 && (size_t)rlen < sizeof(req)) {
			size_t sent = 0, total = (size_t)rlen;
			struct pollfd pfd;
			pfd.fd = fd;

			while (sent < total) {
				ssize_t w = write(fd, req + sent, total - sent);
				if (w > 0) {
					sent += (size_t)w;
					continue;
				}
				if (w < 0 && errno == EINTR)
					continue;
				if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
					int left = (int)(deadline - rescue_mono_ms());
					if (left <= 0 || poll(&pfd, 1, left) <= 0)
						break;
					continue;
				}
				break;
			}
			if (sent == total) {
				size_t got = 0;
				pfd.events = POLLIN;
				while (got < sizeof(resp) - 1) {
					int left = (int)(deadline - rescue_mono_ms());
					ssize_t r;
					if (left < 0) left = 0;
					if (poll(&pfd, 1, left) <= 0)
						break;
					r = read(fd, resp + got, sizeof(resp) - 1 - got);
					if (r > 0) {
						got += (size_t)r;
						resp[got] = '\0';
						if (strstr(resp, "\r\n\r\n"))
							break;
						continue;
					}
					if (r < 0 && errno == EINTR)
						continue;
					if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
						continue;
					break;
				}
				if (got > 0) {
					int code = 0;
					char *loc;
					if (sscanf(resp, "HTTP/%*d.%*d %d", &code) == 1) {
						out->status_code = code;
						loc = strcasestr(resp, "\r\nLocation:");
						if (loc) {
							char *eol;
							loc += 11;
							while (*loc == ' ' || *loc == '\t') loc++;
							eol = strpbrk(loc, "\r\n");
							if (eol) {
								size_t ll = (size_t)(eol - loc);
								if (ll >= sizeof(out->location)) ll = sizeof(out->location) - 1;
								memcpy(out->location, loc, ll);
								out->location[ll] = '\0';
							}
						}
						if (code == 204) out->state = HTTP_OK_204;
						else if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
							out->state = HTTP_CAPTIVE_REDIRECT;
						else if (code == 200)
							out->state = HTTP_CAPTIVE_BODY;
						else
							out->state = HTTP_OTHER_STATUS;
					}
				}
			}
		}
	}
	close(fd);
}

/* ---- IPv6 Router Solicitation / Router Advertisement (SLAAC + RDNSS) ---- */

static void rescue_ipv6_rs_probe(const struct rescue_iface *ifc, int timeout_ms,
				 struct rescue_v6_ra *ra)
{
	int fd, hops = 255;
	struct sockaddr_in6 dst;
	uint8_t rs[16];
	struct timeval end_tv, now_tv;
	size_t rslen = 8;

	memset(ra, 0, sizeof(*ra));
	fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	if (fd < 0)
		return;
	(void)setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
	(void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifc->name, (socklen_t)strlen(ifc->name));

	memset(rs, 0, sizeof(rs));
	rs[0] = ND_ROUTER_SOLICIT; /* 133 */
	rs[1] = 0;
	/* Add Source Link-Layer Address option (type=1, len=1 (8 bytes)) */
	rs[8] = ND_OPT_SRC_LLADDR;
	rs[9] = 1;
	memcpy(rs + 10, ifc->mac, 6);
	rslen = 16;

	memset(&dst, 0, sizeof(dst));
	dst.sin6_family = AF_INET6;
	dst.sin6_scope_id = (uint32_t)ifc->ifindex;
	(void)inet_pton(AF_INET6, "ff02::2", &dst.sin6_addr);

	(void)sendto(fd, rs, rslen, 0, (struct sockaddr *)&dst, sizeof(dst));

	gettimeofday(&end_tv, NULL);
	end_tv.tv_sec += timeout_ms / 1000;
	end_tv.tv_usec += (timeout_ms % 1000) * 1000;
	if (end_tv.tv_usec >= 1000000) { end_tv.tv_sec++; end_tv.tv_usec -= 1000000; }

	while (!g_rescue_stop) {
		struct pollfd pfd;
		uint8_t buf[1500];
		struct sockaddr_in6 src;
		socklen_t slen = sizeof(src);
		ssize_t rn;

		gettimeofday(&now_tv, NULL);
		if (now_tv.tv_sec > end_tv.tv_sec ||
		    (now_tv.tv_sec == end_tv.tv_sec && now_tv.tv_usec >= end_tv.tv_usec))
			break;

		pfd.fd = fd;
		pfd.events = POLLIN;
		if (poll(&pfd, 1, 250) <= 0 || !(pfd.revents & POLLIN))
			continue;
		rn = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
		if (rn < 16 || buf[0] != ND_ROUTER_ADVERT) /* 134 */
			continue;

		ra->received = true;
		(void)inet_ntop(AF_INET6, &src.sin6_addr, ra->router, sizeof(ra->router));

		/* Parse RA options starting at offset 16. */
		{
			size_t off = 16;
			while (off + 2 <= (size_t)rn) {
				uint8_t otype = buf[off];
				size_t olen = (size_t)buf[off + 1] * 8U;
				if (olen == 0 || off + olen > (size_t)rn)
					break;
				if (otype == ND_OPT_PREFIX_INFO && olen >= 32) {
					ra->prefix_len = buf[off + 2];
					(void)inet_ntop(AF_INET6, buf + off + 16, ra->prefix, sizeof(ra->prefix));
				} else if (otype == ND_OPT_MTU && olen >= 8) {
					uint32_t m;
					memcpy(&m, buf + off + 4, 4);
					ra->mtu = (int)ntohl(m);
				} else if (otype == ND_OPT_RDNSS && olen >= 24) {
					size_t aoff;
					for (aoff = 8; aoff + 16 <= olen && ra->nrdnss < RESCUE_MAX_DNS; aoff += 16) {
						(void)inet_ntop(AF_INET6, buf + off + aoff,
								ra->rdnss[ra->nrdnss], sizeof(ra->rdnss[0]));
						ra->nrdnss++;
					}
				}
				off += olen;
			}
		}
		break;
	}
	close(fd);
}

/* ---- SSH / telnet / custom remote access listener check ---- */

static bool rescue_port_listening_file(const char *path, int port)
{
	FILE *fp = fopen(path, "r");
	char line[256];
	if (!fp)
		return false;
	if (!fgets(line, sizeof(line), fp)) { fclose(fp); return false; } /* skip header */
	while (fgets(line, sizeof(line), fp)) {
		char laddr[128];
		unsigned int state = 0;
		const char *colon;
		if (sscanf(line, " %*d: %127s %*s %x", laddr, &state) != 2)
			continue;
		if (state != 0x0A) /* TCP_LISTEN */
			continue;
		colon = strrchr(laddr, ':');
		if (colon && (int)strtoul(colon + 1, NULL, 16) == port) {
			fclose(fp);
			return true;
		}
	}
	fclose(fp);
	return false;
}

static void rescue_check_remote_access(int custom_port, struct rescue_remote_status *rs)
{
	memset(rs, 0, sizeof(*rs));
	rs->custom_port = custom_port;
	rs->ssh_ready = rescue_port_listening_file("/proc/net/tcp", 22) ||
			rescue_port_listening_file("/proc/net/tcp6", 22);
	rs->telnet_ready = rescue_port_listening_file("/proc/net/tcp", 23) ||
			   rescue_port_listening_file("/proc/net/tcp6", 23);
	if (custom_port > 0) {
		rs->custom_ready = rescue_port_listening_file("/proc/net/tcp", custom_port) ||
				   rescue_port_listening_file("/proc/net/tcp6", custom_port);
	}
}

/* ---- Diagnostics dump (--diag) ---- */

static bool rescue_kmsg_interesting(const char *line)
{
	static const char *const keys[] = {
		"usb", "eth", "rndis", "cdc", "ncm", "ipheth", "r8152",
		"asix", "ax88179", "link is", "carrier", "wlan", "netdev", NULL
	};
	int i;
	for (i = 0; keys[i]; i++) {
		if (strcasestr(line, keys[i]) != NULL)
			return true;
	}
	return false;
}

static void rescue_dump_dmesg(bool json, int max_lines)
{
	char buf[16384];
	int n = klogctl(3 /* SYSLOG_ACTION_READ_ALL */, buf, (int)sizeof(buf) - 1);
	char *lines[64];
	int nlines = 0, i;

	if (n <= 0) {
		int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
		if (fd >= 0) {
			n = (int)read(fd, buf, sizeof(buf) - 1);
			close(fd);
		}
	}
	if (n > 0) {
		char *p, *eol;
		buf[n] = '\0';
		for (p = buf; *p; ) {
			eol = strchr(p, '\n');
			if (eol) *eol = '\0';
			if (rescue_kmsg_interesting(p)) {
				if (nlines < 64) {
					lines[nlines++] = p;
				} else {
					memmove(lines, lines + 1, 63 * sizeof(lines[0]));
					lines[63] = p;
				}
			}
			if (!eol) break;
			p = eol + 1;
		}
	}
	if (max_lines > nlines) max_lines = nlines;
	if (json) {
		putchar('[');
		for (i = nlines - max_lines; i < nlines; i++) {
			if (i > nlines - max_lines) putchar(',');
			rescue_json_str(lines[i]);
		}
		putchar(']');
	} else {
		if (nlines == 0) printf("  (no accessible usb/net kernel messages)\n");
		for (i = nlines - max_lines; i < nlines; i++)
			printf("  %s\n", lines[i]);
	}
}

static void rescue_print_diag(const struct rescue_opts *o)
{
	struct rescue_iface ifcs[RESCUE_MAX_IFACES];
	size_t n = rescue_scan_ifaces(ifcs, RESCUE_MAX_IFACES, o->prefer);
	struct rescue_remote_status rs;
	FILE *fp;
	char line[256];
	bool first;

	rescue_check_remote_access(o->remote_port, &rs);

	if (o->json) {
		fputs("{\"interfaces\":", stdout);
		rescue_print_ifaces_json(ifcs, n);

		fputs(",\"routes\":[", stdout);
		fp = fopen("/proc/net/route", "r");
		first = true;
		if (fp) {
			if (fgets(line, sizeof(line), fp)) {
				while (fgets(line, sizeof(line), fp)) {
					char iface[IFNAMSIZ], ds[24], gs[24], ms[24];
					unsigned long dst_h, gw_h, mask_h, flags;
					struct in_addr da, ga, ma;
					if (sscanf(line, "%15s %lx %lx %lx %*d %*d %*d %lx",
						   iface, &dst_h, &gw_h, &flags, &mask_h) != 5)
						continue;
					da.s_addr = (uint32_t)dst_h;
					ga.s_addr = (uint32_t)gw_h;
					ma.s_addr = (uint32_t)mask_h;
					snprintf(ds, sizeof(ds), "%s", inet_ntoa(da));
					snprintf(gs, sizeof(gs), "%s", inet_ntoa(ga));
					snprintf(ms, sizeof(ms), "%s", inet_ntoa(ma));
					if (!first) putchar(',');
					first = false;
					fputs("{\"iface\":", stdout); rescue_json_str(iface);
					fputs(",\"dest\":", stdout); rescue_json_str(ds);
					fputs(",\"gateway\":", stdout); rescue_json_str(gs);
					fputs(",\"genmask\":", stdout); rescue_json_str(ms);
					printf(",\"flags\":\"0x%lx\"}", flags);
				}
			}
			fclose(fp);
		}
		fputs("],\"arp\":[", stdout);
		fp = fopen("/proc/net/arp", "r");
		first = true;
		if (fp) {
			if (fgets(line, sizeof(line), fp)) {
				while (fgets(line, sizeof(line), fp)) {
					char ip[32], hw[32], dev[IFNAMSIZ];
					if (sscanf(line, "%31s %*s %*s %31s %*s %15s", ip, hw, dev) != 3)
						continue;
					if (!first) putchar(',');
					first = false;
					fputs("{\"ip\":", stdout); rescue_json_str(ip);
					fputs(",\"mac\":", stdout); rescue_json_str(hw);
					fputs(",\"iface\":", stdout); rescue_json_str(dev);
					putchar('}');
				}
			}
			fclose(fp);
		}
		fputs("],\"resolv_conf\":[", stdout);
		fp = fopen(RESCUE_RESOLV_CONF, "r");
		first = true;
		if (fp) {
			while (fgets(line, sizeof(line), fp)) {
				size_t l = strlen(line);
				while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
				if (!first) putchar(',');
				first = false;
				rescue_json_str(line);
			}
			fclose(fp);
		}
		printf("],\"remote\":{\"ssh_ready\":%s,\"telnet_ready\":%s},\"dmesg\":",
		       rs.ssh_ready ? "true" : "false", rs.telnet_ready ? "true" : "false");
		rescue_dump_dmesg(true, 20);
		fputs("}\n", stdout);
		return;
	}

	printf("=== Interfaces ===\n");
	rescue_print_scan(ifcs, n, false);

	printf("\n=== Routes (/proc/net/route) ===\n");
	fp = fopen("/proc/net/route", "r");
	if (fp) {
		printf("  %-15s %-15s %-15s %-6s %s\n", "DEST", "GATEWAY", "GENMASK", "FLAGS", "IFACE");
		if (fgets(line, sizeof(line), fp)) {
			while (fgets(line, sizeof(line), fp)) {
				char iface[IFNAMSIZ], ds[24], gs[24], ms[24];
				unsigned long dst_h, gw_h, mask_h, flags;
				struct in_addr da, ga, ma;
				if (sscanf(line, "%15s %lx %lx %lx %*d %*d %*d %lx",
					   iface, &dst_h, &gw_h, &flags, &mask_h) != 5)
					continue;
				da.s_addr = (uint32_t)dst_h;
				ga.s_addr = (uint32_t)gw_h;
				ma.s_addr = (uint32_t)mask_h;
				snprintf(ds, sizeof(ds), "%s", inet_ntoa(da));
				snprintf(gs, sizeof(gs), "%s", inet_ntoa(ga));
				snprintf(ms, sizeof(ms), "%s", inet_ntoa(ma));
				printf("  %-15s %-15s %-15s 0x%-4lx %s\n", ds, gs, ms, flags, iface);
			}
		}
		fclose(fp);
	}

	printf("\n=== ARP Cache (/proc/net/arp) ===\n");
	fp = fopen("/proc/net/arp", "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp))
			printf("  %s", line);
		fclose(fp);
	}

	printf("\n=== DNS (%s) ===\n", RESCUE_RESOLV_CONF);
	fp = fopen(RESCUE_RESOLV_CONF, "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp))
			printf("  %s", line);
		fclose(fp);
	}

	printf("\n=== Remote Access Listeners ===\n");
	printf("  sshd (22): %s  |  telnetd (23): %s\n",
	       rs.ssh_ready ? "listening" : "not listening",
	       rs.telnet_ready ? "listening" : "not listening");
	if (o->remote_port > 0)
		printf("  port %d: %s\n", o->remote_port, rs.custom_ready ? "listening" : "not listening");

	printf("\n=== Kernel USB/Net Events ===\n");
	rescue_dump_dmesg(false, 20);
}

/* ---- Netlink hotplug helper (NETLINK_KOBJECT_UEVENT with poll fallback) ---- */

static int rescue_open_uevent_sock(void)
{
	struct sockaddr_nl sa;
	int fd = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_KOBJECT_UEVENT);
	if (fd < 0)
		return -1;
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_pid = (uint32_t)getpid();
	sa.nl_groups = 1; /* kernel uevents */
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void rescue_wait_event_or_timeout(int uevent_fd, int timeout_ms)
{
	struct pollfd pfd;
	if (uevent_fd < 0) {
		int left = timeout_ms;
		while (left > 0 && !g_rescue_stop) {
			int step = (left > 500) ? 500 : left;
			usleep((useconds_t)step * 1000U);
			left -= step;
		}
		return;
	}
	pfd.fd = uevent_fd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLIN)) {
		char buf[4096];
		(void)recv(uevent_fd, buf, sizeof(buf), MSG_DONTWAIT);
	}
}

/* ---- Summary & connection attempt helpers ---- */

static void rescue_print_summary(const struct rescue_opts *o, const struct rescue_lease *lease,
				 enum rescue_iface_kind kind, bool net_ok, bool dns_ok,
				 const struct rescue_http_result *http,
				 const struct rescue_v6_ra *ra,
				 const struct rescue_remote_status *rs)
{
	int i;
	if (o->json) {
		fputs("{\"iface\":", stdout);
		rescue_json_str(lease->iface);
		fputs(",\"kind\":", stdout);
		rescue_json_str(rescue_kind_str(kind));
		fputs(",\"source\":", stdout);
		rescue_json_str(lease->from_dhcp ? "dhcp" : "static");
		fputs(",\"ip\":", stdout);
		rescue_json_str(inet_ntoa(lease->ip));
		fputs(",\"netmask\":", stdout);
		rescue_json_str(inet_ntoa(lease->netmask));
		fputs(",\"gateway\":", stdout);
		rescue_json_str(inet_ntoa(lease->gateway));
		fputs(",\"dns\":[", stdout);
		for (i = 0; i < lease->ndns; i++) {
			if (i > 0) putchar(',');
			rescue_json_str(inet_ntoa(lease->dns[i]));
		}
		printf("],\"mtu\":%d,\"lease_sec\":%u,\"t1_sec\":%u,\"t2_sec\":%u",
		       lease->mtu, lease->lease_time, lease->t1_time, lease->t2_time);
		printf(",\"internet\":%s,\"dns_ok\":%s,\"http_state\":",
		       net_ok ? "true" : "false", dns_ok ? "true" : "false");
		rescue_json_str(rescue_http_state_str(http->state));
		printf(",\"http_status\":%d,\"http_location\":", http->status_code);
		rescue_json_str(http->location);
		printf(",\"ipv6_ra\":%s,\"ipv6_prefix\":", (ra && ra->received) ? "true" : "false");
		rescue_json_str((ra && ra->prefix[0]) ? ra->prefix : "");
		printf(",\"ssh_ready\":%s,\"telnet_ready\":%s}\n",
		       rs->ssh_ready ? "true" : "false", rs->telnet_ready ? "true" : "false");
		return;
	}
	if (o->quiet)
		return;
	printf("rescue: connected temporarily\n");
	printf("  interface : %s (%s, %s)\n", lease->iface, rescue_kind_str(kind),
	       lease->from_dhcp ? "dhcp" : "static");
	printf("  address   : %s / %s\n", inet_ntoa(lease->ip), inet_ntoa(lease->netmask));
	if (lease->gateway.s_addr != 0)
		printf("  gateway   : %s\n", inet_ntoa(lease->gateway));
	if (lease->ndns > 0) {
		printf("  dns       :");
		for (i = 0; i < lease->ndns; i++)
			printf(" %s", inet_ntoa(lease->dns[i]));
		putchar('\n');
	}
	if (lease->mtu > 0)
		printf("  mtu       : %d\n", lease->mtu);
	if (lease->lease_time > 0)
		printf("  lease     : %us (T1=%us T2=%us)\n", lease->lease_time, lease->t1_time, lease->t2_time);
	if (!o->no_check) {
		printf("  internet  : %s (%s)\n", net_ok ? "ok" : "failed", o->check_host);
		printf("  dns check : %s (%s)\n", dns_ok ? "ok" : "failed", o->check_domain);
		if (!o->no_http_check) {
			printf("  http 204  : %s", rescue_http_state_str(http->state));
			if (http->status_code > 0) printf(" (HTTP %d)", http->status_code);
			if (http->location[0]) printf(" -> %s", http->location);
			putchar('\n');
		}
	}
	if (ra && ra->received) {
		printf("  ipv6 RA   : router=%s prefix=%s/%d mtu=%d rdnss=%d\n",
		       ra->router, ra->prefix[0] ? ra->prefix : "-", ra->prefix_len, ra->mtu, ra->nrdnss);
	}
	if (rs->ssh_ready)
		printf("  remote    : ssh root@%s (sshd listening on :22)\n", inet_ntoa(lease->ip));
	if (rs->telnet_ready)
		printf("  remote    : telnet %s (telnetd listening on :23)\n", inet_ntoa(lease->ip));
	if (rs->custom_port > 0 && rs->custom_ready)
		printf("  remote    : port %d listening on %s\n", rs->custom_port, inet_ntoa(lease->ip));
	printf("  undo      : rescue --restore\n");
}

static bool rescue_try_connect_once(const struct rescue_opts *o, struct rescue_lease *out_lease,
				    enum rescue_iface_kind *out_kind, struct rescue_v6_ra *out_ra)
{
	struct rescue_iface ifcs[RESCUE_MAX_IFACES];
	size_t n = rescue_scan_ifaces(ifcs, RESCUE_MAX_IFACES, o->prefer);
	size_t i;

	memset(out_ra, 0, sizeof(*out_ra));
	for (i = 0; i < n && !g_rescue_stop; i++) {
		struct rescue_iface *ifc = &ifcs[i];
		struct rescue_lease lease;
		if (o->iface) {
			if (strcmp(ifc->name, o->iface) != 0) continue;
		} else if (ifc->score < 0) {
			continue;
		}

		rescue_log(o, "rescue: trying %s (%s, driver=%s)...",
			   ifc->name, rescue_kind_str(ifc->kind),
			   ifc->driver[0] ? ifc->driver : "-");

		if (rescue_set_iface_up(ifc->name, true) != 0) {
			rescue_err(o, "failed to bring up %s: %s", ifc->name, strerror(errno));
			continue;
		}

		if (o->carrier_timeout > 0) {
			bool has_link = rescue_wait_carrier(ifc->name, o->carrier_timeout);
			rescue_vlog(o, "%s carrier: %s", ifc->name, has_link ? "detected" : "not detected yet");
			if (!has_link && !o->iface && ifc->kind == KIND_ETHERNET) {
				rescue_log(o, "rescue: no carrier on %s, trying next interface", ifc->name);
				continue;
			}
		}

		if (o->static_cidr) {
			memset(&lease, 0, sizeof(lease));
			snprintf(lease.iface, sizeof(lease.iface), "%.*s", (int)(sizeof(lease.iface) - 1), ifc->name);
			if (!rescue_parse_cidr(o->static_cidr, &lease.ip, &lease.netmask)) {
				rescue_err(o, "invalid --static CIDR: %s", o->static_cidr);
				return false;
			}
			lease.broadcast.s_addr = (lease.ip.s_addr & lease.netmask.s_addr) |
						 ~lease.netmask.s_addr;
			if (o->static_gw && inet_pton(AF_INET, o->static_gw, &lease.gateway) != 1) {
				rescue_err(o, "invalid --gateway IP: %s", o->static_gw);
				return false;
			}
			lease.from_dhcp = false;
		} else {
			if (rescue_dhcp_acquire(ifc, o, &lease) != 0) {
				rescue_log(o, "rescue: DHCP timed out on %s", ifc->name);
				if (o->check_ipv6) {
					rescue_ipv6_rs_probe(ifc, 3000, out_ra);
					if (out_ra->received && out_ra->nrdnss > 0 && !o->no_dns)
						(void)rescue_write_resolv(&lease, out_ra, o);
				}
				continue;
			}
		}

		if (o->check_ipv6)
			rescue_ipv6_rs_probe(ifc, 2500, out_ra);

		if (o->mtu_override > 0)
			lease.mtu = o->mtu_override;
		if (o->dns_override)
			rescue_parse_dns_list(o->dns_override, lease.dns, &lease.ndns);
		if (o->fallback_dns || lease.ndns == 0)
			rescue_append_fallback_dns(&lease);

		if (rescue_apply_ip_route(&lease, o) != 0)
			continue;
		if (!o->no_dns && (lease.ndns > 0 || out_ra->nrdnss > 0))
			(void)rescue_write_resolv(&lease, out_ra, o);
		rescue_save_state(&lease);

		*out_lease = lease;
		*out_kind = ifc->kind;
		return true;
	}
	return false;
}

static void rescue_run_checks_and_print(const struct rescue_opts *o, const struct rescue_lease *lease,
					enum rescue_iface_kind kind, const struct rescue_v6_ra *ra,
					bool *out_net_ok)
{
	bool net_ok = false, dns_ok = false;
	struct rescue_http_result http;
	struct rescue_remote_status rs;

	memset(&http, 0, sizeof(http));
	if (!o->no_check) {
		net_ok = rescue_tcp_probe(o->check_host, 53, 2500) ||
			 rescue_tcp_probe(o->check_host, 443, 2500);
		dns_ok = rescue_dns_probe(o->check_domain);
		if (!o->no_http_check)
			rescue_http_probe(o->check_url, 3000, &http);
	}
	rescue_check_remote_access(o->remote_port, &rs);
	rescue_print_summary(o, lease, kind, net_ok, dns_ok, &http, ra, &rs);
	if (out_net_ok) *out_net_ok = net_ok;
}

int rescue_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int rescue_main(int argc, char **argv)
{
	enum {
		OPT_PREFER = 256,
		OPT_WAIT,
		OPT_WAIT_TIMEOUT,
		OPT_RENEW,
		OPT_DAEMON,
		OPT_STATIC,
		OPT_DNS,
		OPT_FALLBACK_DNS,
		OPT_MTU,
		OPT_NO_DNS,
		OPT_NO_ROUTE,
		OPT_NO_CHECK,
		OPT_NO_HTTP_CHECK,
		OPT_CHECK_ONLY,
		OPT_CHECK_HOST,
		OPT_CHECK_DOMAIN,
		OPT_CHECK_URL,
		OPT_IPV6,
		OPT_REMOTE_PORT,
		OPT_DIAG,
		OPT_DOWN,
	};
	static const struct option longopts[] = {
		{ "scan",             no_argument,       NULL, 's' },
		{ "iface",            required_argument, NULL, 'i' },
		{ "prefer",           required_argument, NULL, OPT_PREFER },
		{ "wait",             no_argument,       NULL, OPT_WAIT },
		{ "wait-timeout",     required_argument, NULL, OPT_WAIT_TIMEOUT },
		{ "watch",            no_argument,       NULL, 'w' },
		{ "dry-run",          no_argument,       NULL, 'd' },
		{ "timeout",          required_argument, NULL, 't' },
		{ "carrier-timeout",  required_argument, NULL, 'c' },
		{ "renew",            no_argument,       NULL, OPT_RENEW },
		{ "daemon",           no_argument,       NULL, OPT_DAEMON },
		{ "static",           required_argument, NULL, OPT_STATIC },
		{ "gateway",          required_argument, NULL, 'g' },
		{ "dns",              required_argument, NULL, OPT_DNS },
		{ "fallback-dns",     no_argument,       NULL, OPT_FALLBACK_DNS },
		{ "mtu",              required_argument, NULL, OPT_MTU },
		{ "no-dns",           no_argument,       NULL, OPT_NO_DNS },
		{ "no-route",         no_argument,       NULL, OPT_NO_ROUTE },
		{ "no-check",         no_argument,       NULL, OPT_NO_CHECK },
		{ "no-http-check",    no_argument,       NULL, OPT_NO_HTTP_CHECK },
		{ "check-only",       no_argument,       NULL, OPT_CHECK_ONLY },
		{ "check-host",       required_argument, NULL, OPT_CHECK_HOST },
		{ "check-domain",     required_argument, NULL, OPT_CHECK_DOMAIN },
		{ "check-url",        required_argument, NULL, OPT_CHECK_URL },
		{ "ipv6",             no_argument,       NULL, OPT_IPV6 },
		{ "remote-port",      required_argument, NULL, OPT_REMOTE_PORT },
		{ "diag",             no_argument,       NULL, OPT_DIAG },
		{ "restore",          no_argument,       NULL, 'r' },
		{ "down",             no_argument,       NULL, OPT_DOWN },
		{ "json",             no_argument,       NULL, 'j' },
		{ "quiet",            no_argument,       NULL, 'q' },
		{ "verbose",          no_argument,       NULL, 'v' },
		{ "help",             no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct rescue_opts o;
	struct rescue_iface ifcs[RESCUE_MAX_IFACES];
	struct rescue_lease lease;
	struct rescue_v6_ra ra;
	enum rescue_iface_kind active_kind = KIND_OTHER;
	size_t n, i;
	int opt;
	bool net_ok = false;

	memset(&o, 0, sizeof(o));
	memset(&lease, 0, sizeof(lease));
	memset(&ra, 0, sizeof(ra));
	o.prefer = PREFER_AUTO;
	o.dhcp_timeout = 15;
	o.carrier_timeout = 5;
	o.check_host = "1.1.1.1";
	o.check_domain = "deb.debian.org";
	o.check_url = RESCUE_DEFAULT_URL;

	optind = 1;
	while ((opt = getopt_long(argc, argv, "si:wdt:c:g:rjqvh", longopts, NULL)) != -1) {
		switch (opt) {
		case 's': o.scan_only = true; break;
		case 'i': o.iface = optarg; break;
		case OPT_PREFER:
			if (strcmp(optarg, "auto") == 0) o.prefer = PREFER_AUTO;
			else if (strcmp(optarg, "eth") == 0) o.prefer = PREFER_ETH;
			else if (strcmp(optarg, "usb") == 0) o.prefer = PREFER_USB;
			else { rescue_err(&o, "invalid --prefer: %s (auto|eth|usb)", optarg); return 1; }
			break;
		case OPT_WAIT: o.wait_mode = true; break;
		case OPT_WAIT_TIMEOUT: o.wait_timeout = atoi(optarg); break;
		case 'w': o.watch_mode = true; break;
		case 'd': o.dry_run = true; break;
		case 't':
			o.dhcp_timeout = atoi(optarg);
			if (o.dhcp_timeout < 1) o.dhcp_timeout = 1;
			break;
		case 'c':
			o.carrier_timeout = atoi(optarg);
			if (o.carrier_timeout < 0) o.carrier_timeout = 0;
			break;
		case OPT_RENEW: o.renew_mode = true; break;
		case OPT_DAEMON: o.daemon_mode = true; break;
		case OPT_STATIC: o.static_cidr = optarg; break;
		case 'g': o.static_gw = optarg; break;
		case OPT_DNS: o.dns_override = optarg; break;
		case OPT_FALLBACK_DNS: o.fallback_dns = true; break;
		case OPT_MTU: o.mtu_override = atoi(optarg); break;
		case OPT_NO_DNS: o.no_dns = true; break;
		case OPT_NO_ROUTE: o.no_route = true; break;
		case OPT_NO_CHECK: o.no_check = true; break;
		case OPT_NO_HTTP_CHECK: o.no_http_check = true; break;
		case OPT_CHECK_ONLY: o.check_only = true; break;
		case OPT_CHECK_HOST: o.check_host = optarg; break;
		case OPT_CHECK_DOMAIN: o.check_domain = optarg; break;
		case OPT_CHECK_URL: o.check_url = optarg; break;
		case OPT_IPV6: o.check_ipv6 = true; break;
		case OPT_REMOTE_PORT: o.remote_port = atoi(optarg); break;
		case OPT_DIAG: o.diag_mode = true; break;
		case 'r':
		case OPT_DOWN: o.restore = true; break;
		case 'j': o.json = true; break;
		case 'q': o.quiet = true; break;
		case 'v': o.verbose = true; break;
		case 'h':
		default:
			bb_show_usage();
		}
	}

	signal(SIGINT, rescue_sig_handler);
	signal(SIGTERM, rescue_sig_handler);

	if (o.restore)
		return rescue_restore(&o);

	if (o.diag_mode) {
		rescue_print_diag(&o);
		return 0;
	}

	if (o.check_only) {
		bool dns_ok;
		struct rescue_http_result http;
		struct rescue_remote_status rs;
		memset(&http, 0, sizeof(http));
		net_ok = rescue_tcp_probe(o.check_host, 53, 2500) ||
			 rescue_tcp_probe(o.check_host, 443, 2500);
		dns_ok = rescue_dns_probe(o.check_domain);
		if (!o.no_http_check)
			rescue_http_probe(o.check_url, 3000, &http);
		rescue_check_remote_access(o.remote_port, &rs);
		if (o.check_ipv6) {
			n = rescue_scan_ifaces(ifcs, RESCUE_MAX_IFACES, o.prefer);
			for (i = 0; i < n; i++) {
				if ((o.iface && strcmp(ifcs[i].name, o.iface) == 0) ||
				    (!o.iface && ifcs[i].carrier == 1)) {
					rescue_ipv6_rs_probe(&ifcs[i], 2500, &ra);
					break;
				}
			}
		}
		if (o.json) {
			printf("{\"internet\":%s,\"dns_ok\":%s,\"http_state\":",
			       net_ok ? "true" : "false", dns_ok ? "true" : "false");
			rescue_json_str(rescue_http_state_str(http.state));
			printf(",\"http_status\":%d,\"http_location\":", http.status_code);
			rescue_json_str(http.location);
			printf(",\"ipv6_ra\":%s,\"ssh_ready\":%s,\"telnet_ready\":%s}\n",
			       ra.received ? "true" : "false",
			       rs.ssh_ready ? "true" : "false",
			       rs.telnet_ready ? "true" : "false");
		} else {
			printf("internet (%s): %s\n", o.check_host, net_ok ? "ok" : "failed");
			printf("dns (%s): %s\n", o.check_domain, dns_ok ? "ok" : "failed");
			if (!o.no_http_check) {
				printf("http 204 (%s): %s", o.check_url, rescue_http_state_str(http.state));
				if (http.status_code > 0) printf(" (HTTP %d)", http.status_code);
				if (http.location[0]) printf(" -> %s", http.location);
				putchar('\n');
			}
			if (o.check_ipv6)
				printf("ipv6 RA: %s%s%s\n", ra.received ? "ok (" : "none",
				       ra.router, ra.received ? ")" : "");
			printf("remote: ssh=%s telnet=%s\n",
			       rs.ssh_ready ? "listening" : "off",
			       rs.telnet_ready ? "listening" : "off");
		}
		return (net_ok && dns_ok) ? 0 : 1;
	}

	if (o.renew_mode) {
		if (!rescue_load_state(&lease) || !lease.from_dhcp) {
			rescue_err(&o, "no active DHCPv4 lease in %s", RESCUE_STATE_FILE);
			return 1;
		}
		n = rescue_scan_ifaces(ifcs, RESCUE_MAX_IFACES, o.prefer);
		for (i = 0; i < n; i++) {
			if (strcmp(ifcs[i].name, lease.iface) == 0)
				break;
		}
		if (i == n) {
			rescue_err(&o, "interface %s no longer present", lease.iface);
			return 1;
		}
		if (rescue_dhcp_renew(&ifcs[i], &o, &lease) != 0) {
			rescue_err(&o, "DHCPv4 renewal failed on %s", lease.iface);
			return 1;
		}
		if (o.dns_override) rescue_parse_dns_list(o.dns_override, lease.dns, &lease.ndns);
		if (o.fallback_dns || lease.ndns == 0) rescue_append_fallback_dns(&lease);
		if (rescue_apply_ip_route(&lease, &o) != 0) return 1;
		if (!o.no_dns && lease.ndns > 0) (void)rescue_write_resolv(&lease, NULL, &o);
		rescue_save_state(&lease);
		rescue_run_checks_and_print(&o, &lease, ifcs[i].kind, &ra, &net_ok);
		return 0;
	}

	n = rescue_scan_ifaces(ifcs, RESCUE_MAX_IFACES, o.prefer);
	if (o.scan_only) {
		rescue_print_scan(ifcs, n, o.json);
		return 0;
	}

	if (o.dry_run) {
		size_t pick = n;
		for (i = 0; i < n; i++) {
			if (o.iface) {
				if (strcmp(ifcs[i].name, o.iface) == 0) { pick = i; break; }
			} else if (ifcs[i].score >= 0) {
				pick = i;
				break;
			}
		}
		if (pick == n) {
			rescue_err(&o, "no matching Ethernet/USB tethering interface found");
			return 1;
		}
		if (o.json) {
			fputs("{\"dry_run\":true,\"selected\":", stdout);
			rescue_json_str(ifcs[pick].name);
			fputs(",\"kind\":", stdout);
			rescue_json_str(rescue_kind_str(ifcs[pick].kind));
			fputs(",\"mode\":", stdout);
			rescue_json_str(o.static_cidr ? "static" : "dhcp");
			printf(",\"carrier\":%d}\n", ifcs[pick].carrier);
		} else {
			printf("dry-run: would bring up %s (%s, carrier=%s) and configure via %s\n",
			       ifcs[pick].name, rescue_kind_str(ifcs[pick].kind),
			       ifcs[pick].carrier == 1 ? "yes" : "no",
			       o.static_cidr ? o.static_cidr : "DHCPv4");
		}
		return 0;
	}

	rescue_ensure_loopback(&o);

	/* Hotplug --wait / --watch + --daemon DHCP renewal loop */
	if (o.wait_mode || o.watch_mode || o.daemon_mode) {
		int uevent_fd = rescue_open_uevent_sock();
		time_t wait_deadline = (o.wait_timeout > 0) ? (time(NULL) + o.wait_timeout) : 0;
		bool connected = false;
		time_t next_renew = 0;

		rescue_vlog(&o, "hotplug monitor using %s",
			    uevent_fd >= 0 ? "NETLINK_KOBJECT_UEVENT" : "sysfs polling");

		while (!g_rescue_stop) {
			if (!connected) {
				if (rescue_try_connect_once(&o, &lease, &active_kind, &ra)) {
					connected = true;
					next_renew = (lease.from_dhcp && lease.t1_time > 0)
						     ? (time(NULL) + (time_t)lease.t1_time) : 0;
					rescue_run_checks_and_print(&o, &lease, active_kind, &ra, &net_ok);
					if (o.wait_mode && !o.watch_mode && !o.daemon_mode) {
						if (uevent_fd >= 0) close(uevent_fd);
						return (!o.no_check && !net_ok) ? 1 : 0;
					}
					continue;
				}
				if (wait_deadline > 0 && time(NULL) >= wait_deadline) {
					if (uevent_fd >= 0) close(uevent_fd);
					rescue_err(&o, "timed out waiting for usable network interface");
					return 1;
				}
				rescue_wait_event_or_timeout(uevent_fd, 1500);
			} else {
				if (!rescue_iface_has_carrier(lease.iface)) {
					rescue_log(&o, "rescue: link lost on %s, re-scanning...", lease.iface);
					connected = false;
					next_renew = 0;
					continue;
				}
				if (next_renew > 0 && time(NULL) >= next_renew) {
					n = rescue_scan_ifaces(ifcs, RESCUE_MAX_IFACES, o.prefer);
					for (i = 0; i < n; i++) {
						if (strcmp(ifcs[i].name, lease.iface) == 0)
							break;
					}
					if (i < n && rescue_dhcp_renew(&ifcs[i], &o, &lease) == 0) {
						if (o.dns_override) rescue_parse_dns_list(o.dns_override, lease.dns, &lease.ndns);
						if (o.fallback_dns || lease.ndns == 0) rescue_append_fallback_dns(&lease);
						(void)rescue_apply_ip_route(&lease, &o);
						if (!o.no_dns && lease.ndns > 0)
							(void)rescue_write_resolv(&lease, &ra, &o);
						rescue_save_state(&lease);
						next_renew = lease.t1_time > 0
							     ? (time(NULL) + (time_t)lease.t1_time) : 0;
						rescue_log(&o, "rescue: renewed lease %s on %s (next T1 in %us)",
							   inet_ntoa(lease.ip), lease.iface, lease.t1_time);
					} else {
						connected = false;
						next_renew = 0;
					}
					continue;
				}
				rescue_wait_event_or_timeout(uevent_fd, 1000);
			}
		}
		if (uevent_fd >= 0) close(uevent_fd);
		return 0;
	}

	if (!rescue_try_connect_once(&o, &lease, &active_kind, &ra)) {
		rescue_err(&o, "could not establish a rescue network connection");
		return 1;
	}
	rescue_run_checks_and_print(&o, &lease, active_kind, &ra, &net_ok);
	return (!o.no_check && !net_ok) ? 1 : 0;
}
