/* vi: set sw=4 ts=4: */
/*
 * ipmon - Plug-and-play IPv4/IPv6 Netlink Change Event Monitor
 *
 * Listens on NETLINK_ROUTE for IPv4/IPv6 address (and optional link/route)
 * add/delete events with zero hardcoded targets, interfaces, or callbacks.
 * Can print human-readable or JSON-lines output and optionally invoke any
 * user-supplied PROG [ARGS...] with IPMON_* environment variables on each event.
 *
 * Licensed under GPLv2 or later.
 */

//config:config IPMON
//config:	bool "ipmon (Plug-and-play IPv4/IPv6 netlink event monitor)"
//config:	default y
//config:	help
//config:	  Monitors NETLINK_ROUTE for IPv4 and IPv6 address/link/route change
//config:	  events. Supports filtering by family (-4/-6), interface (-i), global
//config:	  scope (-g), JSON output (-j), and plug-and-play hook execution.

//applet:IF_IPMON(APPLET(ipmon, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_IPMON) += ipmon.o

//usage:#define ipmon_trivial_usage
//usage:       "[-46lrgj1DFRS] [-i IFACE] [-n COUNT] [-b KB] [-H PROC] [-u URL] [PROG ARGS...]"
//usage:#define ipmon_full_usage "\n\n"
//usage:       "Monitor IPv4/IPv6 netlink change events (plug-and-play).\n"
//usage:     "\nOptions:"
//usage:     "\n	-4		IPv4 address events only"
//usage:     "\n	-6		IPv6 address events only"
//usage:     "\n	-l		Also monitor link up/down events"
//usage:     "\n	-r		Also monitor IPv4/IPv6 route events"
//usage:     "\n	-g		Global-scope addresses only (skip link-local/host)"
//usage:     "\n	-D		Deduplicate consecutive identical NEWADDR IPs"
//usage:     "\n	-F		Flush stale route/neighbor caches & deprecated IPs on addr change"
//usage:     "\n	-R		Publish the interface's stable global address, not the event address"
//usage:     "\n	-S		Sync existing addresses on startup via RTM_GETADDR dump"
//usage:     "\n	-i IFACE	Filter by interface name"
//usage:     "\n	-H PROC		Send SIGHUP directly to PROC via /proc on NEWADDR (e.g. -H nginx)"
//usage:     "\n	-u URL		Native HTTP/HTTPS GET on NEWADDR ({addr},{iface},{family},{event})"
//usage:     "\n	-j		Output one JSON object per line"
//usage:     "\n	-1		Exit after 1 matching event (alias for -n 1)"
//usage:     "\n	-n COUNT	Exit after COUNT matching events"
//usage:     "\n	-b KB		Netlink socket receive buffer size in KiB"
//usage:     "\n"
//usage:     "\nHook:"
//usage:     "\n	If PROG [ARGS...] is given, runs it per event with:"
//usage:     "\n	IPMON_EVENT, IPMON_FAMILY, IPMON_IFACE, IPMON_ADDR,"
//usage:     "\n	IPMON_PREFIX, IPMON_SCOPE"

#include "libbb.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>

static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static const char *scope_name(uint8_t scope)
{
	switch (scope) {
	case RT_SCOPE_UNIVERSE: return "global";
	case RT_SCOPE_SITE:     return "site";
	case RT_SCOPE_LINK:     return "link";
	case RT_SCOPE_HOST:     return "host";
	case RT_SCOPE_NOWHERE:  return "nowhere";
	default:                return "other";
	}
}

static const char *family_name(uint8_t fam)
{
	if (fam == AF_INET)  return "ipv4";
	if (fam == AF_INET6) return "ipv6";
	return "other";
}

/*
 * Address flags from include/uapi/linux/if_addr.h as reported by
 * /proc/net/if_inet6.  Privacy addresses (RFC 4941) rotate every few hours,
 * so they must never be published as the interface's service address.
 */
#define IPMON_IFA_F_TEMPORARY   0x01
#define IPMON_IFA_F_DADFAILED  0x08
#define IPMON_IFA_F_DEPRECATED 0x20
#define IPMON_IFA_F_TENTATIVE  0x40
#define IPMON_IFA_F_PERMANENT  0x80

static bool parse_hex128(const char *hex, uint8_t out[16])
{
	int i;

	if (strlen(hex) != 32)
		return false;
	for (i = 0; i < 16; i++) {
		char byte[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
		char *end;
		unsigned long v = strtoul(byte, &end, 16);

		if (*end)
			return false;
		out[i] = (uint8_t)v;
	}
	return true;
}

/*
 * iface_stable_addr - Pick the preferred global address owned by @iface
 * @iface: Interface name taken from the netlink event
 * @family: AF_INET or AF_INET6
 * @out: Destination buffer
 * @out_sz: Destination capacity
 *
 * IPv6: reads /proc/net/if_inet6 - the same kernel table "ip -6 addr" renders -
 * and rejects temporary (RFC 4941 privacy), deprecated, tentative and
 * DAD-failed entries, preferring IFA_F_PERMANENT.  IPv4 has no such flags, so
 * getifaddrs() returns the first address of the interface.
 *
 * Return: true when a stable address was selected.
 */
static bool iface_stable_addr(const char *iface, uint8_t family,
			      char *out, size_t out_sz)
{
	if (!iface || !out || out_sz == 0)
		return false;

	if (family == AF_INET6) {
		FILE *f = fopen("/proc/net/if_inet6", "r");
		char line[128];
		unsigned best = 0;

		if (!f)
			return false;
		while (fgets(line, sizeof(line), f)) {
			char hex[40], name[IF_NAMESIZE + 1], cand[INET6_ADDRSTRLEN];
			unsigned idx, plen, scope, flags, score;
			uint8_t bin[16];

			if (sscanf(line, "%39s %x %x %x %x %16s",
				   hex, &idx, &plen, &scope, &flags, name) != 6)
				continue;
			if (strcmp(name, iface) != 0 || scope != RT_SCOPE_UNIVERSE)
				continue;
			if (flags & (IPMON_IFA_F_TEMPORARY | IPMON_IFA_F_DADFAILED |
				     IPMON_IFA_F_DEPRECATED | IPMON_IFA_F_TENTATIVE))
				continue;
			score = (flags & IPMON_IFA_F_PERMANENT) ? 2 : 1;
			if (score <= best)
				continue;
			if (!parse_hex128(hex, bin) ||
			    !inet_ntop(AF_INET6, bin, cand, sizeof(cand)))
				continue;
			snprintf(out, out_sz, "%s", cand);
			best = score;
		}
		fclose(f);
		return best > 0;
	}

	if (family == AF_INET) {
		struct ifaddrs *list = NULL, *ifa;
		bool found = false;

		if (getifaddrs(&list) != 0)
			return false;
		for (ifa = list; ifa; ifa = ifa->ifa_next) {
			const struct sockaddr_in *sin;
			uint32_t ip;

			if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET ||
			    strcmp(ifa->ifa_name, iface) != 0)
				continue;
			if (!(ifa->ifa_flags & IFF_UP))
				continue;
			sin = (const struct sockaddr_in *)ifa->ifa_addr;
			ip = ntohl(sin->sin_addr.s_addr);
			/* Skip loopback, unset and IPv4 link-local addresses:
			 * -R is meant to publish the interface's stable global address. */
			if ((ip & 0xff000000u) == 0x7f000000u ||
			    (ip & 0xffff0000u) == 0xa9fe0000u ||
			    (ip & 0xffff0000u) == 0x00000000u)
				continue;
			if (inet_ntop(AF_INET, &sin->sin_addr, out, out_sz)) {
				found = true;
				break;
			}
		}
		freeifaddrs(list);
		return found;
	}

	return false;
}

/* Resolve interface index to name: try libc if_indextoname(), then fall back
 * to NETLINK_ROUTE RTM_GETLINK (works on Android where SIOCGIFNAME may fail). */
static void resolve_ifname(unsigned int ifindex, char *out, size_t out_sz)
{
	int nl;
	struct {
		struct nlmsghdr nlh;
		struct ifinfomsg ifi;
	} req;
	char resp[4096];
	ssize_t n;

	if (if_indextoname(ifindex, out) != NULL)
		return;

	nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl >= 0) {
		memset(&req, 0, sizeof(req));
		req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifi));
		req.nlh.nlmsg_type = RTM_GETLINK;
		req.nlh.nlmsg_flags = NLM_F_REQUEST;
		req.nlh.nlmsg_seq = 1;
		req.ifi.ifi_family = AF_UNSPEC;
		req.ifi.ifi_index = (int)ifindex;

		if (send(nl, &req, req.nlh.nlmsg_len, 0) > 0) {
			n = recv(nl, resp, sizeof(resp), 0);
			if (n > 0) {
				struct nlmsghdr *h = (struct nlmsghdr *)resp;
				if (NLMSG_OK(h, (size_t)n) && h->nlmsg_type == RTM_NEWLINK) {
					struct ifinfomsg *ifi = NLMSG_DATA(h);
					struct rtattr *rta = IFLA_RTA(ifi);
					int rtalen = (int)IFLA_PAYLOAD(h);
					for (; RTA_OK(rta, rtalen); rta = RTA_NEXT(rta, rtalen)) {
						if (rta->rta_type == IFLA_IFNAME && RTA_PAYLOAD(rta) > 0) {
							snprintf(out, out_sz, "%.*s",
							         (int)RTA_PAYLOAD(rta), (const char *)RTA_DATA(rta));
							close(nl);
							return;
						}
					}
				}
			}
		}
		close(nl);
	}
	snprintf(out, out_sz, "if%u", ifindex);
}

static void run_hook(char **prog_argv,
                     const char *event, const char *fam,
                     const char *iface, const char *addr,
                     int prefix, const char *scope)
{
	pid_t pid;
	char pfx_buf[16];

	snprintf(pfx_buf, sizeof(pfx_buf), "%d", prefix);

	pid = fork();
	if (pid < 0) {
		bb_perror_msg("fork");
		return;
	}
	if (pid == 0) {
		setenv("IPMON_EVENT",  event, 1);
		setenv("IPMON_FAMILY", fam,   1);
		setenv("IPMON_IFACE",  iface, 1);
		setenv("IPMON_ADDR",   addr,  1);
		setenv("IPMON_PREFIX", pfx_buf, 1);
		setenv("IPMON_SCOPE",  scope, 1);
		execvp(prog_argv[0], prog_argv);
		bb_perror_msg_and_die("exec %s", prog_argv[0]);
	}
	while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
		;
}

/* Send SIGHUP directly via /proc scan (preferring master process if multiple match) */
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
				/* Skip worker processes if cmdline explicitly says "worker process" */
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
				if (!is_worker) {
					if (kill((pid_t)pid, SIGHUP) == 0)
						signaled++;
				}
			}
		}
		fclose(f);
	}
	closedir(d);

	if (signaled == 0)
		bb_error_msg("ipmon: no process matching '%s' signaled", proc_name);
}

/* Expand {addr}, {iface}, {family}, {event}, {prefix}, {scope} in URL template */
static void expand_url_template(const char *tmpl, char *out, size_t out_sz,
                                const char *event, const char *fam,
                                const char *iface, const char *addr,
                                int prefix, const char *scope)
{
	size_t o = 0;
	const char *p = tmpl;
	char pfx_buf[16];
	snprintf(pfx_buf, sizeof(pfx_buf), "%d", prefix);

	while (*p && o + 1 < out_sz) {
		const char *rep = NULL;
		size_t skip = 0;
		if (strncmp(p, "{addr}", 6) == 0)        { rep = addr;   skip = 6; }
		else if (strncmp(p, "{iface}", 7) == 0)  { rep = iface;  skip = 7; }
		else if (strncmp(p, "{family}", 8) == 0) { rep = fam;    skip = 8; }
		else if (strncmp(p, "{event}", 7) == 0)  { rep = event;  skip = 7; }
		else if (strncmp(p, "{prefix}", 8) == 0) { rep = pfx_buf;skip = 8; }
		else if (strncmp(p, "{scope}", 7) == 0)  { rep = scope;  skip = 7; }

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

/*
 * Minimal RFC 1035 UDP A-record lookup fallback when getaddrinfo() fails
 * (e.g. static musl binary on Android host where /etc/resolv.conf is absent).
 * Returns 0 on success with *out_sa / *out_len populated, -1 on failure.
 */
static int resolve_dns_udp_fallback(const char *host, const char *port_str,
				    struct sockaddr_storage *out_sa, socklen_t *out_len)
{
	static const char *const resolvers[] = { "1.1.1.1", "8.8.8.8" };
	uint8_t pkt[512];
	size_t qlen = 12;
	const char *p = host;
	int port_num = atoi(port_str);
	size_t r;

	if (!host || !host[0] || port_num <= 0 || port_num > 65535)
		return -1;

	memset(pkt, 0, sizeof(pkt));
	pkt[0] = 0x49; pkt[1] = 0x50; /* ID */
	pkt[2] = 0x01; pkt[3] = 0x00; /* RD=1 */
	pkt[4] = 0x00; pkt[5] = 0x01; /* QDCOUNT=1 */

	while (*p) {
		const char *dot = strchr(p, '.');
		size_t llen = dot ? (size_t)(dot - p) : strlen(p);
		if (llen == 0 || llen > 63 || qlen + 1 + llen + 5 >= sizeof(pkt))
			return -1;
		pkt[qlen++] = (uint8_t)llen;
		memcpy(pkt + qlen, p, llen);
		qlen += llen;
		p += llen;
		if (*p == '.')
			p++;
	}
	pkt[qlen++] = 0x00;
	pkt[qlen++] = 0x00; pkt[qlen++] = 0x01; /* QTYPE=A */
	pkt[qlen++] = 0x00; pkt[qlen++] = 0x01; /* QCLASS=IN */

	for (r = 0; r < sizeof(resolvers) / sizeof(resolvers[0]); r++) {
		struct sockaddr_in dst;
		struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
		uint8_t resp[512];
		ssize_t rlen;
		uint16_t qdcount, ancount;
		size_t pos;
		uint16_t i;
		int s;

		s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s < 0)
			continue;
		setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

		memset(&dst, 0, sizeof(dst));
		dst.sin_family = AF_INET;
		dst.sin_port = htons(53);
		inet_pton(AF_INET, resolvers[r], &dst.sin_addr);

		if (sendto(s, pkt, qlen, 0, (struct sockaddr *)&dst, sizeof(dst)) != (ssize_t)qlen) {
			close(s);
			continue;
		}
		rlen = recv(s, resp, sizeof(resp), 0);
		close(s);
		if (rlen < 12 || resp[0] != pkt[0] || resp[1] != pkt[1] || (resp[3] & 0x0f) != 0)
			continue;

		qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
		ancount = (uint16_t)((resp[6] << 8) | resp[7]);
		pos = 12;

		for (i = 0; i < qdcount && pos < (size_t)rlen; i++) {
			while (pos < (size_t)rlen && resp[pos] != 0) {
				if ((resp[pos] & 0xc0) == 0xc0) {
					pos += 2;
					goto q_done;
				}
				pos += (size_t)resp[pos] + 1;
			}
			pos++;
q_done:
			pos += 4;
		}

		for (i = 0; i < ancount && pos + 12 <= (size_t)rlen; i++) {
			uint16_t rtype, rdlen;
			while (pos < (size_t)rlen && resp[pos] != 0) {
				if ((resp[pos] & 0xc0) == 0xc0) {
					pos += 2;
					goto a_name_done;
				}
				pos += (size_t)resp[pos] + 1;
			}
			pos++;
a_name_done:
			if (pos + 10 > (size_t)rlen)
				break;
			rtype = (uint16_t)((resp[pos] << 8) | resp[pos + 1]);
			rdlen = (uint16_t)((resp[pos + 8] << 8) | resp[pos + 9]);
			pos += 10;
			if (pos + rdlen > (size_t)rlen)
				break;
			if (rtype == 1 && rdlen == 4) {
				struct sockaddr_in *sin = (struct sockaddr_in *)out_sa;
				memset(out_sa, 0, sizeof(*out_sa));
				sin->sin_family = AF_INET;
				sin->sin_port = htons((uint16_t)port_num);
				memcpy(&sin->sin_addr, resp + pos, 4);
				*out_len = sizeof(*sin);
				return 0;
			}
			pos += rdlen;
		}
	}
	return -1;
}

/* Native C HTTP/HTTPS GET (zero fork/wget) */
static void http_get_url(const char *url)
{
	int is_https = 0;
	const char *rest;
	const char *slash, *colon;
	char host[256], port[16], path[1024];
	struct addrinfo hints, *res = NULL, *rp;
	int fd = -1;
	struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
	char req[1536];
	int req_len;

	if (strncmp(url, "https://", 8) == 0) {
		is_https = 1;
		rest = url + 8;
		snprintf(port, sizeof(port), "443");
	} else if (strncmp(url, "http://", 7) == 0) {
		rest = url + 7;
		snprintf(port, sizeof(port), "80");
	} else {
		bb_error_msg("ipmon: unsupported URL scheme: %s", url);
		return;
	}

	slash = strchr(rest, '/');
	if (slash) {
		size_t hlen = (size_t)(slash - rest);
		if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
		memcpy(host, rest, hlen);
		host[hlen] = '\0';
		snprintf(path, sizeof(path), "%s", slash);
	} else {
		snprintf(host, sizeof(host), "%.*s", (int)(sizeof(host) - 1), rest);
		snprintf(path, sizeof(path), "/");
	}

	/* Handle optional :port (preserving IPv6 literal for Host header) */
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
	if (getaddrinfo(host, port, &hints, &res) == 0 && res) {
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
	} else {
		struct sockaddr_storage fb_sa;
		socklen_t fb_len = 0;
		if (resolve_dns_udp_fallback(host, port, &fb_sa, &fb_len) != 0) {
			bb_error_msg("ipmon: DNS failed for %s", host);
			return;
		}
		fd = socket(fb_sa.ss_family, SOCK_STREAM, 0);
		if (fd >= 0) {
			setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
			setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
			if (connect(fd, (struct sockaddr *)&fb_sa, fb_len) != 0) {
				close(fd);
				fd = -1;
			}
		}
	}
	if (fd < 0) {
		bb_error_msg("ipmon: connect failed for %s:%s", host, port);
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
			} else {
				bb_error_msg("ipmon: TLS handshake failed for %s", host);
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

static void run_quiet_cmd(char *const argv[])
{
	pid_t pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		int dn = open("/dev/null", O_RDWR);
		if (dn >= 0) {
			dup2(dn, STDOUT_FILENO);
			dup2(dn, STDERR_FILENO);
			if (dn > 2) close(dn);
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
		;
}

/* Flush kernel route/neighbor caches and remove deprecated IPv6 addresses on ifindex */
static void flush_stale_caches(unsigned int ifindex, uint8_t fam)
{
	int fd;

	fd = open("/proc/sys/net/ipv4/route/flush", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		(void)write(fd, "1\n", 2);
		close(fd);
	}

	{
		char *r4[] = { (char *)"ip", (char *)"route", (char *)"flush", (char *)"cache", NULL };
		char *r6[] = { (char *)"ip", (char *)"-6", (char *)"route", (char *)"flush", (char *)"cache", NULL };
		char *n4[] = { (char *)"ip", (char *)"neigh", (char *)"flush", (char *)"nud", (char *)"stale", NULL };
		char *n6[] = { (char *)"ip", (char *)"-6", (char *)"neigh", (char *)"flush", (char *)"nud", (char *)"stale", NULL };
		run_quiet_cmd(r4);
		run_quiet_cmd(r6);
		run_quiet_cmd(n4);
		run_quiet_cmd(n6);
	}

	/* Remove deprecated IPv6 global addresses on the affected interface via RTM_DELADDR */
	if (fam == AF_INET6 && ifindex > 0) {
		int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
		if (nl >= 0) {
			struct {
				struct nlmsghdr nlh;
				struct ifaddrmsg ifa;
			} req;
			char buf[8192];
			memset(&req, 0, sizeof(req));
			req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifa));
			req.nlh.nlmsg_type = RTM_GETADDR;
			req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
			req.nlh.nlmsg_seq = 2;
			req.ifa.ifa_family = AF_INET6;
			if (send(nl, &req, req.nlh.nlmsg_len, 0) > 0) {
				for (;;) {
					ssize_t len = recv(nl, buf, sizeof(buf), 0);
					struct nlmsghdr *h;
					int done = 0;
					if (len <= 0) break;
					for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)len); h = NLMSG_NEXT(h, len)) {
						if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
						if (h->nlmsg_type == RTM_NEWADDR) {
							struct ifaddrmsg *ifa = NLMSG_DATA(h);
							if (ifa->ifa_index == ifindex &&
							    ifa->ifa_scope == RT_SCOPE_UNIVERSE &&
							    (ifa->ifa_flags & IFA_F_DEPRECATED)) {
								h->nlmsg_type = RTM_DELADDR;
								h->nlmsg_flags = NLM_F_REQUEST;
								h->nlmsg_seq = 3;
								(void)send(nl, h, h->nlmsg_len, 0);
							}
						}
					}
					if (done) break;
				}
			}
			close(nl);
		}
	}
}

static void emit_event(int json_mode, char **prog_argv,
                       const char *sighup_proc, const char *url_tmpl,
                       const char *event, const char *fam,
                       const char *iface, const char *addr,
                       int prefix, const char *scope)
{
	if (json_mode) {
		printf("{\"event\":\"%s\",\"family\":\"%s\",\"iface\":\"%s\","
		       "\"addr\":\"%s\",\"prefix\":%d,\"scope\":\"%s\"}\n",
		       event, fam, iface, addr, prefix, scope);
	} else {
		struct timespec ts;
		struct tm tm;
		char tbuf[32];
		clock_gettime(CLOCK_REALTIME, &ts);
		localtime_r(&ts.tv_sec, &tm);
		strftime(tbuf, sizeof(tbuf), "%H:%M:%S", &tm);
		if (prefix >= 0) {
			printf("[%s.%03ld] %-8s %-4s %-12s %s/%d scope=%s\n",
			       tbuf, ts.tv_nsec / 1000000L,
			       event, fam, iface, addr, prefix, scope);
		} else {
			printf("[%s.%03ld] %-8s %-4s %-12s %s\n",
			       tbuf, ts.tv_nsec / 1000000L,
			       event, fam, iface, addr);
		}
	}
	fflush(stdout);

	if (strcmp(event, "NEWADDR") == 0) {
		if (sighup_proc && sighup_proc[0])
			sighup_proc_by_name(sighup_proc);
		if (url_tmpl && url_tmpl[0]) {
			char expanded[1280];
			expand_url_template(url_tmpl, expanded, sizeof(expanded),
			                    event, fam, iface, addr, prefix, scope);
			http_get_url(expanded);
		}
	}

	if (prog_argv && prog_argv[0])
		run_hook(prog_argv, event, fam, iface, addr, prefix, scope);
}

int ipmon_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int ipmon_main(int argc, char **argv)
{
	int want_v4 = 0, want_v6 = 0, want_link = 0, want_route = 0;
	int global_only = 0, json_mode = 0, dedup = 0, flush_caches = 0, sync_init = 0;
	int resolve_iface = 0;
	long max_count = 0;
	int rcvbuf_kb = 256;
	const char *filter_iface = NULL;
	const char *sighup_proc = NULL;
	const char *url_tmpl = NULL;
	char last_v4[INET6_ADDRSTRLEN] = "";
	char last_v6[INET6_ADDRSTRLEN] = "";
	unsigned int groups = 0;
	int fd;
	struct sockaddr_nl sa;
	char buf[16384];
	long seen = 0;
	int opt;
	char **prog_argv;

	while ((opt = getopt(argc, argv, "+46lrgj1DFRSi:n:b:H:u:")) != -1) {
		switch (opt) {
		case '4': want_v4 = 1; break;
		case '6': want_v6 = 1; break;
		case 'l': want_link = 1; break;
		case 'r': want_route = 1; break;
		case 'g': global_only = 1; break;
		case 'j': json_mode = 1; break;
		case '1': max_count = 1; break;
		case 'D': dedup = 1; break;
		case 'F': flush_caches = 1; break;
		case 'R': resolve_iface = 1; break;
		case 'S': sync_init = 1; break;
		case 'i': filter_iface = optarg; break;
		case 'H': sighup_proc = optarg; break;
		case 'u': url_tmpl = optarg; break;
		case 'n': max_count = xatol_range(optarg, 1, LONG_MAX); break;
		case 'b': rcvbuf_kb = xatoi_positive(optarg); break;
		default:  bb_show_usage();
		}
	}

	if (!want_v4 && !want_v6) {
		want_v4 = 1;
		want_v6 = 1;
	}
	if (want_v4) groups |= RTMGRP_IPV4_IFADDR;
	if (want_v6) groups |= RTMGRP_IPV6_IFADDR;
	if (want_link) groups |= RTMGRP_LINK;
	if (want_route) {
		if (want_v4) groups |= RTMGRP_IPV4_ROUTE;
		if (want_v6) groups |= RTMGRP_IPV6_ROUTE;
	}

	prog_argv = (optind < argc) ? (argv + optind) : NULL;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0)
		bb_perror_msg_and_die("socket(AF_NETLINK)");

	{
		int rcvbuf = rcvbuf_kb * 1024;
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
	}

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = groups;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		bb_perror_msg_and_die("bind(NETLINK_ROUTE)");
	}

	if (sync_init) {
		struct {
			struct nlmsghdr nlh;
			struct ifaddrmsg ifa;
		} req;
		memset(&req, 0, sizeof(req));
		req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifa));
		req.nlh.nlmsg_type = RTM_GETADDR;
		req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
		req.nlh.nlmsg_seq = 1;
		req.ifa.ifa_family = (want_v4 && !want_v6) ? AF_INET
				   : ((!want_v4 && want_v6) ? AF_INET6 : AF_UNSPEC);
		(void)send(fd, &req, req.nlh.nlmsg_len, 0);
	}

	while (!g_stop && (max_count <= 0 || seen < max_count)) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		struct nlmsghdr *nlh;

		if (len < 0) {
			if (errno == EINTR)
				continue;
			if (errno == ENOBUFS) {
				bb_error_msg("netlink buffer overrun (ENOBUFS)");
				continue;
			}
			bb_perror_msg("recv");
			break;
		}

		for (nlh = (struct nlmsghdr *)buf;
		     NLMSG_OK(nlh, (size_t)len);
		     nlh = NLMSG_NEXT(nlh, len)) {
			if (nlh->nlmsg_type == NLMSG_DONE)
				break;
			if (nlh->nlmsg_type == NLMSG_ERROR)
				continue;

			if (nlh->nlmsg_type == RTM_NEWADDR || nlh->nlmsg_type == RTM_DELADDR) {
				struct ifaddrmsg *ifa = NLMSG_DATA(nlh);
				struct rtattr *rta = IFA_RTA(ifa);
				int rtalen = (int)IFA_PAYLOAD(nlh);
				const void *addr_ptr = NULL;
				char ifname[IF_NAMESIZE] = "";
				char addr_str[INET6_ADDRSTRLEN] = "";
				const char *ev = (nlh->nlmsg_type == RTM_NEWADDR) ? "NEWADDR" : "DELADDR";

				if (ifa->ifa_family == AF_INET && !want_v4) continue;
				if (ifa->ifa_family == AF_INET6 && !want_v6) continue;
				if (global_only && ifa->ifa_scope != RT_SCOPE_UNIVERSE) continue;

				for (; RTA_OK(rta, rtalen); rta = RTA_NEXT(rta, rtalen)) {
					if (rta->rta_type == IFA_LOCAL)
						addr_ptr = RTA_DATA(rta);
					else if (rta->rta_type == IFA_ADDRESS && !addr_ptr)
						addr_ptr = RTA_DATA(rta);
					else if (rta->rta_type == IFA_LABEL && RTA_PAYLOAD(rta) > 0)
						snprintf(ifname, sizeof(ifname), "%.*s",
						         (int)RTA_PAYLOAD(rta), (const char *)RTA_DATA(rta));
				}

				if (!ifname[0])
					resolve_ifname(ifa->ifa_index, ifname, sizeof(ifname));
				if (filter_iface && strcmp(filter_iface, ifname) != 0)
					continue;
				if (!addr_ptr || !inet_ntop(ifa->ifa_family, addr_ptr, addr_str, sizeof(addr_str)))
					continue;

				/*
				 * -R: publish the interface's stable global address
				 * instead of the address carried by this event.  The
				 * kernel emits events for rotating privacy addresses
				 * too, and those must never reach the URL hook.
				 */
				if (resolve_iface) {
					char stable[INET6_ADDRSTRLEN];

					if (!iface_stable_addr(ifname, ifa->ifa_family,
							       stable, sizeof(stable)))
						continue;
					snprintf(addr_str, sizeof(addr_str), "%s", stable);
				}

				if (dedup) {
					char *last = (ifa->ifa_family == AF_INET) ? last_v4 : last_v6;
					if (nlh->nlmsg_type == RTM_NEWADDR) {
						if (strcmp(last, addr_str) == 0)
							continue;
						snprintf(last, INET6_ADDRSTRLEN, "%s", addr_str);
					} else if (strcmp(last, addr_str) == 0) {
						last[0] = '\0';
					}
				}

				if (flush_caches)
					flush_stale_caches(ifa->ifa_index, ifa->ifa_family);

				emit_event(json_mode, prog_argv, sighup_proc, url_tmpl,
				           ev, family_name(ifa->ifa_family),
				           ifname, addr_str, ifa->ifa_prefixlen, scope_name(ifa->ifa_scope));
				seen++;
			} else if (want_link && (nlh->nlmsg_type == RTM_NEWLINK || nlh->nlmsg_type == RTM_DELLINK)) {
				struct ifinfomsg *ifi = NLMSG_DATA(nlh);
				struct rtattr *rta = IFLA_RTA(ifi);
				int rtalen = (int)IFLA_PAYLOAD(nlh);
				char ifname[IF_NAMESIZE] = "";
				const char *ev = (nlh->nlmsg_type == RTM_NEWLINK) ? "NEWLINK" : "DELLINK";
				const char *state = (ifi->ifi_flags & IFF_UP) ? "UP" : "DOWN";

				for (; RTA_OK(rta, rtalen); rta = RTA_NEXT(rta, rtalen)) {
					if (rta->rta_type == IFLA_IFNAME && RTA_PAYLOAD(rta) > 0)
						snprintf(ifname, sizeof(ifname), "%.*s",
						         (int)RTA_PAYLOAD(rta), (const char *)RTA_DATA(rta));
				}
				if (!ifname[0])
					resolve_ifname((unsigned)ifi->ifi_index, ifname, sizeof(ifname));
				if (filter_iface && strcmp(filter_iface, ifname) != 0)
					continue;

				emit_event(json_mode, prog_argv, sighup_proc, url_tmpl,
				           ev, "link", ifname, state, -1, "link");
				seen++;
			} else if (want_route && (nlh->nlmsg_type == RTM_NEWROUTE || nlh->nlmsg_type == RTM_DELROUTE)) {
				struct rtmsg *rtm = NLMSG_DATA(nlh);
				struct rtattr *rta = RTM_RTA(rtm);
				int rtalen = (int)RTM_PAYLOAD(nlh);
				const void *dst_ptr = NULL;
				unsigned int oif = 0;
				char ifname[IF_NAMESIZE] = "-";
				char dst_str[INET6_ADDRSTRLEN] = "default";
				const char *ev = (nlh->nlmsg_type == RTM_NEWROUTE) ? "NEWROUTE" : "DELROUTE";

				if (rtm->rtm_family == AF_INET && !want_v4) continue;
				if (rtm->rtm_family == AF_INET6 && !want_v6) continue;

				for (; RTA_OK(rta, rtalen); rta = RTA_NEXT(rta, rtalen)) {
					if (rta->rta_type == RTA_DST)
						dst_ptr = RTA_DATA(rta);
					else if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(unsigned int))
						memcpy(&oif, RTA_DATA(rta), sizeof(oif));
				}
				if (oif > 0)
					resolve_ifname(oif, ifname, sizeof(ifname));
				if (filter_iface && strcmp(filter_iface, ifname) != 0)
					continue;
				if (dst_ptr)
					inet_ntop(rtm->rtm_family, dst_ptr, dst_str, sizeof(dst_str));

				emit_event(json_mode, prog_argv, sighup_proc, url_tmpl,
				           ev, family_name(rtm->rtm_family),
				           ifname, dst_str, rtm->rtm_dst_len, scope_name(rtm->rtm_scope));
				seen++;
			}

			if (max_count > 0 && seen >= max_count)
				break;
		}
	}

	close(fd);
	return 0;
}
