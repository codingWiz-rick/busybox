/* vi: set sw=4 ts=4: */
/*
 * Tailscale CLI applet for BusyBox
 *
 * Native C client speaking Tailscale's LocalAPI (/localapi/v0/...) over
 * Unix domain sockets (/data/tailscale/tailscaled.sock, /var/run/tailscale/tailscaled.sock,
 * or --socket / TS_SOCKET).
 *
 * Supports: up (including --adb TCP serve + iptables hardening), down, logout,
 * status, ip, ping, serve, netcheck, and version.
 *
 * Licensed under GPLv2 or later.
 */

//config:config TAILSCALE
//config:	bool "tailscale (Tailscale LocalAPI CLI client)"
//config:	default y
//config:	help
//config:	  Native C Tailscale CLI client communicating with tailscaled over
//config:	  LocalAPI Unix domain sockets. Supports up (with --adb), down,
//config:	  logout, status, ip, ping, serve, netcheck, and version.

//applet:IF_TAILSCALE(APPLET(tailscale, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_TAILSCALE) += tailscale.o

//usage:#define tailscale_trivial_usage
//usage:       "[--socket <path>] <command> [args...]"
//usage:#define tailscale_full_usage "\n\n"
//usage:       "Tailscale LocalAPI CLI client\n"
//usage:     "\nCommands:"
//usage:     "\n	up [flags]       Connect to Tailscale (supports --adb, --auth-key, --hostname, ...)"
//usage:     "\n	down             Disconnect from Tailscale"
//usage:     "\n	logout           Disconnect and expire current node key"
//usage:     "\n	status [flags]   Show state of tailscaled and peers (--json, --active, --peers=false)"
//usage:     "\n	ip [-1|-4|-6]    Show Tailscale IP addresses"
//usage:     "\n	ping <host|ip>   Ping a peer at the Tailscale layer"
//usage:     "\n	serve ...        Serve TCP/TLS ports over Tailnet (status, reset, --tcp <port> <dst>)"
//usage:     "\n	netcheck         Check DERP region reachability and latency"
//usage:     "\n	version          Print version (--daemon, --json)"
//usage:     "\n"
//usage:     "\nGlobal Options:"
//usage:     "\n	--socket <path>  Path to tailscaled Unix socket"

#include "libbb.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>

#define TS_CLIENT_VERSION "1.78.1-bb"
#define TS_CAP_VERSION    "109"
#define TS_LOCALAPI_HOST  "local-tailscaled.sock"

/* =========================================================================
 * Lightweight Recursive-Descent JSON Parser
 * ========================================================================= */

typedef enum {
	TS_JSON_NULL = 0,
	TS_JSON_BOOL,
	TS_JSON_NUM,
	TS_JSON_STR,
	TS_JSON_ARRAY,
	TS_JSON_OBJECT
} ts_json_type_t;

typedef struct ts_json {
	ts_json_type_t type;
	char *key; /* non-NULL only when element of an object */
	union {
		int bval;
		double nval;
		char *sval;
		struct {
			struct ts_json **items;
			size_t count;
			size_t cap;
		} arr;
	} u;
} ts_json_t;

static void ts_json_free(ts_json_t *v)
{
	size_t i;
	if (!v)
		return;
	free(v->key);
	if (v->type == TS_JSON_STR) {
		free(v->u.sval);
	} else if (v->type == TS_JSON_ARRAY || v->type == TS_JSON_OBJECT) {
		for (i = 0; i < v->u.arr.count; i++)
			ts_json_free(v->u.arr.items[i]);
		free(v->u.arr.items);
	}
	free(v);
}

static const char *skip_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	return p;
}

static char *parse_json_string(const char **pp)
{
	const char *p = *pp;
	size_t cap = 64;
	size_t len = 0;
	char *out;

	if (*p != '"')
		return NULL;
	p++;
	out = xmalloc(cap);

	while (*p && *p != '"') {
		unsigned char c = (unsigned char)*p++;
		if (c == '\\') {
			char esc = *p++;
			if (!esc) {
				free(out);
				return NULL;
			}
			switch (esc) {
			case '"':  c = '"';  break;
			case '\\': c = '\\'; break;
			case '/':  c = '/';  break;
			case 'b':  c = '\b'; break;
			case 'f':  c = '\f'; break;
			case 'n':  c = '\n'; break;
			case 'r':  c = '\r'; break;
			case 't':  c = '\t'; break;
			case 'u': {
				unsigned int code = 0;
				int k;
				for (k = 0; k < 4; k++) {
					char h = p[k];
					code <<= 4;
					if (h >= '0' && h <= '9') code |= (unsigned)(h - '0');
					else if (h >= 'a' && h <= 'f') code |= (unsigned)(h - 'a' + 10);
					else if (h >= 'A' && h <= 'F') code |= (unsigned)(h - 'A' + 10);
					else { free(out); return NULL; }
				}
				p += 4;
				if (code < 0x80) {
					c = (unsigned char)code;
				} else if (code < 0x800) {
					if (len + 4 >= cap) { cap *= 2; out = xrealloc(out, cap); }
					out[len++] = (char)(0xC0 | (code >> 6));
					c = (unsigned char)(0x80 | (code & 0x3F));
				} else {
					if (len + 4 >= cap) { cap *= 2; out = xrealloc(out, cap); }
					out[len++] = (char)(0xE0 | (code >> 12));
					out[len++] = (char)(0x80 | ((code >> 6) & 0x3F));
					c = (unsigned char)(0x80 | (code & 0x3F));
				}
				break;
			}
			default:
				c = (unsigned char)esc;
				break;
			}
		}
		if (len + 2 >= cap) {
			cap *= 2;
			out = xrealloc(out, cap);
		}
		out[len++] = (char)c;
	}
	if (*p != '"') {
		free(out);
		return NULL;
	}
	out[len] = '\0';
	*pp = p + 1;
	return out;
}

static ts_json_t *parse_json_val(const char **pp, int depth)
{
	const char *p;
	ts_json_t *v;

	if (depth > 64)
		return NULL;

	p = skip_ws(*pp);
	if (!*p)
		return NULL;

	if (*p == '{') {
		v = xzalloc(sizeof(*v));
		v->type = TS_JSON_OBJECT;
		p = skip_ws(p + 1);
		if (*p == '}') {
			*pp = p + 1;
			return v;
		}
		for (;;) {
			char *key;
			ts_json_t *child;
			p = skip_ws(p);
			key = parse_json_string(&p);
			if (!key) {
				ts_json_free(v);
				return NULL;
			}
			p = skip_ws(p);
			if (*p != ':') {
				free(key);
				ts_json_free(v);
				return NULL;
			}
			p++;
			child = parse_json_val(&p, depth + 1);
			if (!child) {
				free(key);
				ts_json_free(v);
				return NULL;
			}
			child->key = key;
			if (v->u.arr.count == v->u.arr.cap) {
				v->u.arr.cap = v->u.arr.cap ? v->u.arr.cap * 2 : 8;
				v->u.arr.items = xrealloc(v->u.arr.items, v->u.arr.cap * sizeof(ts_json_t *));
			}
			v->u.arr.items[v->u.arr.count++] = child;
			p = skip_ws(p);
			if (*p == ',') {
				p++;
				continue;
			}
			if (*p == '}') {
				*pp = p + 1;
				return v;
			}
			ts_json_free(v);
			return NULL;
		}
	}

	if (*p == '[') {
		v = xzalloc(sizeof(*v));
		v->type = TS_JSON_ARRAY;
		p = skip_ws(p + 1);
		if (*p == ']') {
			*pp = p + 1;
			return v;
		}
		for (;;) {
			ts_json_t *child = parse_json_val(&p, depth + 1);
			if (!child) {
				ts_json_free(v);
				return NULL;
			}
			if (v->u.arr.count == v->u.arr.cap) {
				v->u.arr.cap = v->u.arr.cap ? v->u.arr.cap * 2 : 8;
				v->u.arr.items = xrealloc(v->u.arr.items, v->u.arr.cap * sizeof(ts_json_t *));
			}
			v->u.arr.items[v->u.arr.count++] = child;
			p = skip_ws(p);
			if (*p == ',') {
				p++;
				continue;
			}
			if (*p == ']') {
				*pp = p + 1;
				return v;
			}
			ts_json_free(v);
			return NULL;
		}
	}

	if (*p == '"') {
		char *s = parse_json_string(&p);
		if (!s)
			return NULL;
		v = xzalloc(sizeof(*v));
		v->type = TS_JSON_STR;
		v->u.sval = s;
		*pp = p;
		return v;
	}

	if (strncmp(p, "true", 4) == 0 && !isalnum((unsigned char)p[4])) {
		v = xzalloc(sizeof(*v));
		v->type = TS_JSON_BOOL;
		v->u.bval = 1;
		*pp = p + 4;
		return v;
	}
	if (strncmp(p, "false", 5) == 0 && !isalnum((unsigned char)p[5])) {
		v = xzalloc(sizeof(*v));
		v->type = TS_JSON_BOOL;
		v->u.bval = 0;
		*pp = p + 5;
		return v;
	}
	if (strncmp(p, "null", 4) == 0 && !isalnum((unsigned char)p[4])) {
		v = xzalloc(sizeof(*v));
		v->type = TS_JSON_NULL;
		*pp = p + 4;
		return v;
	}

	if (*p == '-' || isdigit((unsigned char)*p)) {
		char *endp = NULL;
		double d = strtod(p, &endp);
		if (endp == p)
			return NULL;
		v = xzalloc(sizeof(*v));
		v->type = TS_JSON_NUM;
		v->u.nval = d;
		*pp = endp;
		return v;
	}

	return NULL;
}

static ts_json_t *ts_json_parse(const char *s)
{
	const char *p = s;
	if (!s)
		return NULL;
	return parse_json_val(&p, 0);
}

static ts_json_t *ts_json_get(const ts_json_t *obj, const char *key)
{
	size_t i;
	if (!obj || obj->type != TS_JSON_OBJECT || !key)
		return NULL;
	for (i = 0; i < obj->u.arr.count; i++) {
		ts_json_t *it = obj->u.arr.items[i];
		if (it->key && strcmp(it->key, key) == 0)
			return it;
	}
	return NULL;
}

static const char *ts_json_str(const ts_json_t *obj, const char *key, const char *def)
{
	ts_json_t *v = ts_json_get(obj, key);
	if (v && v->type == TS_JSON_STR && v->u.sval)
		return v->u.sval;
	return def;
}

static int ts_json_bool(const ts_json_t *obj, const char *key, int def)
{
	ts_json_t *v = ts_json_get(obj, key);
	if (v && v->type == TS_JSON_BOOL)
		return v->u.bval;
	return def;
}

static double ts_json_num(const ts_json_t *obj, const char *key, double def)
{
	ts_json_t *v = ts_json_get(obj, key);
	if (v && v->type == TS_JSON_NUM)
		return v->u.nval;
	return def;
}

/* Dynamic string builder with JSON string escaping */
typedef struct {
	char *buf;
	size_t len;
	size_t cap;
} ts_sb_t;

static void sb_init(ts_sb_t *sb)
{
	sb->cap = 256;
	sb->len = 0;
	sb->buf = xmalloc(sb->cap);
	sb->buf[0] = '\0';
}

static void sb_append_n(ts_sb_t *sb, const char *s, size_t n)
{
	if (sb->len + n + 1 > sb->cap) {
		while (sb->len + n + 1 > sb->cap)
			sb->cap *= 2;
		sb->buf = xrealloc(sb->buf, sb->cap);
	}
	memcpy(sb->buf + sb->len, s, n);
	sb->len += n;
	sb->buf[sb->len] = '\0';
}

static void sb_append(ts_sb_t *sb, const char *s)
{
	if (s)
		sb_append_n(sb, s, strlen(s));
}

static void sb_appendf(ts_sb_t *sb, const char *fmt, ...)
{
	va_list ap, ap2;
	int need;
	va_start(ap, fmt);
	va_copy(ap2, ap);
	need = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (need > 0) {
		if (sb->len + (size_t)need + 1 > sb->cap) {
			while (sb->len + (size_t)need + 1 > sb->cap)
				sb->cap *= 2;
			sb->buf = xrealloc(sb->buf, sb->cap);
		}
		vsnprintf(sb->buf + sb->len, (size_t)need + 1, fmt, ap2);
		sb->len += (size_t)need;
	}
	va_end(ap2);
}

static void sb_append_json_str(ts_sb_t *sb, const char *s)
{
	const unsigned char *p = (const unsigned char *)(s ? s : "");
	sb_append_n(sb, "\"", 1);
	while (*p) {
		unsigned char c = *p++;
		switch (c) {
		case '"':  sb_append(sb, "\\\""); break;
		case '\\': sb_append(sb, "\\\\"); break;
		case '\b': sb_append(sb, "\\b");  break;
		case '\f': sb_append(sb, "\\f");  break;
		case '\n': sb_append(sb, "\\n");  break;
		case '\r': sb_append(sb, "\\r");  break;
		case '\t': sb_append(sb, "\\t");  break;
		default:
			if (c < 0x20)
				sb_appendf(sb, "\\u%04x", c);
			else
				sb_append_n(sb, (const char *)&c, 1);
			break;
		}
	}
	sb_append_n(sb, "\"", 1);
}

/* =========================================================================
 * Socket Discovery & HTTP/1.1 LocalAPI Client
 * ========================================================================= */

static const char *resolve_socket_path(const char *explicit_sock)
{
	static const char *const candidates[] = {
		"/data/tailscale/tailscaled.sock",
		"/data/local/tmp/tailscale/tailscaled.sock",
		"/var/run/tailscale/tailscaled.sock",
		"/run/tailscale/tailscaled.sock",
		"tailscaled.sock",
		NULL
	};
	const char *env_sock;
	int i;

	if (explicit_sock && explicit_sock[0])
		return explicit_sock;

	env_sock = getenv("TS_SOCKET");
	if (env_sock && env_sock[0])
		return env_sock;

	for (i = 0; candidates[i]; i++) {
		if (access(candidates[i], F_OK) == 0)
			return candidates[i];
	}
	return candidates[1]; /* /var/run/tailscale/tailscaled.sock */
}

static int connect_unix_sock(const char *sock_path)
{
	struct sockaddr_un addr;
	int fd;

	if (strlen(sock_path) >= sizeof(addr.sun_path))
		bb_error_msg_and_die("socket path too long: %s", sock_path);

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		bb_perror_msg_and_die("socket(AF_UNIX)");

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);

	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int saved = errno;
		close(fd);
		errno = saved;
		bb_perror_msg("failed to connect to tailscaled at %s", sock_path);
		return -1;
	}
	return fd;
}

typedef struct {
	int status_code;
	char *etag;
	char *body;
	size_t body_len;
} ts_http_resp_t;

static void ts_http_resp_free(ts_http_resp_t *r)
{
	if (!r)
		return;
	free(r->etag);
	free(r->body);
	memset(r, 0, sizeof(*r));
}

static int write_all_fd(int fd, const char *buf, size_t len)
{
	size_t off = 0;
	while (off < len) {
		ssize_t w = write(fd, buf + off, len - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += (size_t)w;
	}
	return 0;
}

static char *decode_chunked_body(const char *raw, size_t raw_len, size_t *out_len)
{
	ts_sb_t sb;
	size_t pos = 0;
	sb_init(&sb);

	while (pos < raw_len) {
		size_t line_end = pos;
		unsigned long chunk_sz = 0;
		char *endp = NULL;

		while (line_end + 1 < raw_len && !(raw[line_end] == '\r' && raw[line_end + 1] == '\n'))
			line_end++;
		if (line_end + 1 >= raw_len)
			break;

		chunk_sz = strtoul(raw + pos, &endp, 16);
		if (endp == raw + pos)
			break;
		pos = line_end + 2;
		if (chunk_sz == 0)
			break;
		if (pos + chunk_sz > raw_len)
			chunk_sz = raw_len - pos;
		sb_append_n(&sb, raw + pos, chunk_sz);
		pos += chunk_sz;
		if (pos + 2 <= raw_len && raw[pos] == '\r' && raw[pos + 1] == '\n')
			pos += 2;
	}
	*out_len = sb.len;
	return sb.buf;
}

static int localapi_req(const char *sock_path, const char *method,
                        const char *uri, const char *extra_hdrs,
                        const char *body, size_t body_len,
                        ts_http_resp_t *resp)
{
	int fd;
	ts_sb_t req;
	ts_sb_t raw;
	char buf[4096];
	ssize_t n;
	char *hdr_end;
	int is_chunked = 0;
	long content_len = -1;

	memset(resp, 0, sizeof(*resp));
	fd = connect_unix_sock(sock_path);
	if (fd < 0)
		return -1;

	sb_init(&req);
	sb_appendf(&req,
		"%s %s HTTP/1.1\r\n"
		"Host: " TS_LOCALAPI_HOST "\r\n"
		"Tailscale-Cap: " TS_CAP_VERSION "\r\n"
		"Connection: close\r\n",
		method, uri);
	if (extra_hdrs && extra_hdrs[0])
		sb_append(&req, extra_hdrs);
	if (body && body_len > 0) {
		sb_appendf(&req,
			"Content-Type: application/json\r\n"
			"Content-Length: %zu\r\n",
			body_len);
	}
	sb_append(&req, "\r\n");
	if (body && body_len > 0)
		sb_append_n(&req, body, body_len);

	if (write_all_fd(fd, req.buf, req.len) < 0) {
		free(req.buf);
		close(fd);
		return -1;
	}
	free(req.buf);

	sb_init(&raw);
	for (;;) {
		n = read(fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		sb_append_n(&raw, buf, (size_t)n);
	}
	close(fd);

	hdr_end = strstr(raw.buf, "\r\n\r\n");
	if (!hdr_end) {
		free(raw.buf);
		return -1;
	}
	*hdr_end = '\0';

	/* Parse HTTP status line */
	{
		char *sp = strchr(raw.buf, ' ');
		if (sp)
			resp->status_code = atoi(sp + 1);
	}

	/* Parse headers */
	{
		char *line = strstr(raw.buf, "\r\n");
		while (line) {
			char *next;
			line += 2;
			next = strstr(line, "\r\n");
			if (next)
				*next = '\0';
			if (strncasecmp(line, "Transfer-Encoding:", 18) == 0 && strstr(line + 18, "chunked"))
				is_chunked = 1;
			else if (strncasecmp(line, "Content-Length:", 15) == 0)
				content_len = atol(line + 15);
			else if (strncasecmp(line, "Etag:", 5) == 0) {
				const char *v = line + 5;
				while (*v == ' ' || *v == '\t')
					v++;
				free(resp->etag);
				resp->etag = xstrdup(v);
			}
			line = next;
		}
	}

	{
		const char *bstart = hdr_end + 4;
		size_t blen = raw.len - (size_t)(bstart - raw.buf);
		if (is_chunked) {
			resp->body = decode_chunked_body(bstart, blen, &resp->body_len);
		} else {
			if (content_len >= 0 && (size_t)content_len < blen)
				blen = (size_t)content_len;
			resp->body = xmalloc(blen + 1);
			memcpy(resp->body, bstart, blen);
			resp->body[blen] = '\0';
			resp->body_len = blen;
		}
	}
	free(raw.buf);
	return 0;
}

static void url_encode_append(ts_sb_t *sb, const char *s)
{
	static const char hex[] = "0123456789ABCDEF";
	const unsigned char *p = (const unsigned char *)(s ? s : "");
	while (*p) {
		unsigned char c = *p++;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			sb_append_n(sb, (const char *)&c, 1);
		} else {
			char enc[3] = { '%', hex[c >> 4], hex[c & 0xF] };
			sb_append_n(sb, enc, 3);
		}
	}
}

/* =========================================================================
 * Helper: Find peer / self IP from /localapi/v0/status
 * ========================================================================= */

static int fetch_status_json(const char *sock_path, int with_peers, ts_json_t **out_root, char **out_raw)
{
	ts_http_resp_t resp;
	const char *uri = with_peers ? "/localapi/v0/status" : "/localapi/v0/status?peers=false";
	if (localapi_req(sock_path, "GET", uri, NULL, NULL, 0, &resp) < 0)
		return -1;
	if (resp.status_code != 200) {
		bb_error_msg("localapi status failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
		ts_http_resp_free(&resp);
		return -1;
	}
	if (out_root) {
		*out_root = ts_json_parse(resp.body);
		if (!*out_root) {
			bb_error_msg("failed to parse status JSON");
			ts_http_resp_free(&resp);
			return -1;
		}
	}
	if (out_raw) {
		*out_raw = resp.body;
		resp.body = NULL;
	}
	ts_http_resp_free(&resp);
	return 0;
}

static int str_eq_dns_or_host(const char *needle, const char *host, const char *dns)
{
	size_t nlen;
	if (!needle)
		return 0;
	if (host && strcasecmp(needle, host) == 0)
		return 1;
	if (dns) {
		nlen = strlen(needle);
		if (strcasecmp(needle, dns) == 0)
			return 1;
		/* Match short prefix before first dot */
		if (strncasecmp(needle, dns, nlen) == 0 && dns[nlen] == '.')
			return 1;
	}
	return 0;
}

static const ts_json_t *find_peer_by_arg(const ts_json_t *st, const char *arg, int *is_self)
{
	const ts_json_t *self_obj = ts_json_get(st, "Self");
	const ts_json_t *peers_obj = ts_json_get(st, "Peer");
	size_t i, j;

	*is_self = 0;
	if (!arg || !arg[0]) {
		*is_self = 1;
		return self_obj;
	}

	if (self_obj) {
		const ts_json_t *ips = ts_json_get(self_obj, "TailscaleIPs");
		if (str_eq_dns_or_host(arg, ts_json_str(self_obj, "HostName", NULL),
		                       ts_json_str(self_obj, "DNSName", NULL))) {
			*is_self = 1;
			return self_obj;
		}
		if (ips && ips->type == TS_JSON_ARRAY) {
			for (j = 0; j < ips->u.arr.count; j++) {
				if (ips->u.arr.items[j]->type == TS_JSON_STR &&
				    strcmp(ips->u.arr.items[j]->u.sval, arg) == 0) {
					*is_self = 1;
					return self_obj;
				}
			}
		}
	}

	if (peers_obj && peers_obj->type == TS_JSON_OBJECT) {
		for (i = 0; i < peers_obj->u.arr.count; i++) {
			const ts_json_t *p = peers_obj->u.arr.items[i];
			const ts_json_t *ips = ts_json_get(p, "TailscaleIPs");
			if (str_eq_dns_or_host(arg, ts_json_str(p, "HostName", NULL),
			                       ts_json_str(p, "DNSName", NULL)))
				return p;
			if (ips && ips->type == TS_JSON_ARRAY) {
				for (j = 0; j < ips->u.arr.count; j++) {
					if (ips->u.arr.items[j]->type == TS_JSON_STR &&
					    strcmp(ips->u.arr.items[j]->u.sval, arg) == 0)
						return p;
				}
			}
		}
	}
	return NULL;
}

static const char *first_ip_of(const ts_json_t *node)
{
	const ts_json_t *ips = ts_json_get(node, "TailscaleIPs");
	if (ips && ips->type == TS_JSON_ARRAY && ips->u.arr.count > 0 &&
	    ips->u.arr.items[0]->type == TS_JSON_STR)
		return ips->u.arr.items[0]->u.sval;
	return NULL;
}

/* =========================================================================
 * Subcommand: version
 * ========================================================================= */

static int cmd_version(const char *sock_path, int argc, char **argv)
{
	int want_daemon = 0;
	int want_json = 0;
	int i;
	const char *daemon_ver = NULL;
	ts_json_t *st = NULL;

	for (i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--daemon") == 0 || strcmp(argv[i], "-daemon") == 0)
			want_daemon = 1;
		else if (strcmp(argv[i], "--json") == 0 || strcmp(argv[i], "-json") == 0)
			want_json = 1;
		else
			bb_error_msg_and_die("version: unknown flag %s", argv[i]);
	}

	if (want_daemon) {
		if (fetch_status_json(sock_path, 0, &st, NULL) < 0)
			return 1;
		daemon_ver = ts_json_str(st, "Version", "");
	}

	if (want_json) {
		printf("{\n\t\"majorMinorPatch\": \"%s\",\n\t\"short\": \"%s\",\n\t\"long\": \"%s\"",
		       TS_CLIENT_VERSION, TS_CLIENT_VERSION, TS_CLIENT_VERSION);
		if (daemon_ver)
			printf(",\n\t\"daemonLong\": \"%s\"", daemon_ver);
		printf("\n}\n");
	} else {
		printf("%s\n", TS_CLIENT_VERSION);
		if (daemon_ver)
			printf("  tailscaled: %s\n", daemon_ver);
	}

	ts_json_free(st);
	return 0;
}

/* =========================================================================
 * Subcommand: ip
 * ========================================================================= */

static int cmd_ip(const char *sock_path, int argc, char **argv)
{
	int want1 = 0, want4 = 0, want6 = 0;
	const char *target = NULL;
	ts_json_t *st = NULL;
	const ts_json_t *node;
	const ts_json_t *ips;
	int is_self = 0;
	int i;
	size_t j;
	int matched = 0;

	for (i = 0; i < argc; i++) {
		if (strcmp(argv[i], "-1") == 0 || strcmp(argv[i], "--1") == 0)
			want1 = 1;
		else if (strcmp(argv[i], "-4") == 0 || strcmp(argv[i], "--4") == 0)
			want4 = 1;
		else if (strcmp(argv[i], "-6") == 0 || strcmp(argv[i], "--6") == 0)
			want6 = 1;
		else if (argv[i][0] == '-')
			bb_error_msg_and_die("ip: unknown flag %s", argv[i]);
		else if (!target)
			target = argv[i];
		else
			bb_error_msg_and_die("ip: too many arguments");
	}

	if (want1 + want4 + want6 > 1)
		bb_error_msg_and_die("tailscale ip -1, -4, and -6 are mutually exclusive");
	if (!want4 && !want6) {
		want4 = 1;
		want6 = 1;
	}

	if (fetch_status_json(sock_path, target != NULL, &st, NULL) < 0)
		return 1;

	node = find_peer_by_arg(st, target, &is_self);
	if (!node) {
		bb_error_msg("no peer found matching %s", target ? target : "(self)");
		ts_json_free(st);
		return 1;
	}

	ips = ts_json_get(node, "TailscaleIPs");
	if (!ips || ips->type != TS_JSON_ARRAY || ips->u.arr.count == 0) {
		bb_error_msg("no current Tailscale IPs; state: %s", ts_json_str(st, "BackendState", "unknown"));
		ts_json_free(st);
		return 1;
	}

	for (j = 0; j < ips->u.arr.count; j++) {
		const char *ip_s;
		int is_v6;
		if (ips->u.arr.items[j]->type != TS_JSON_STR)
			continue;
		ip_s = ips->u.arr.items[j]->u.sval;
		is_v6 = (strchr(ip_s, ':') != NULL);
		if ((!is_v6 && want4) || (is_v6 && want6)) {
			printf("%s\n", ip_s);
			matched = 1;
			if (want1)
				break;
		}
	}

	ts_json_free(st);
	if (!matched) {
		bb_error_msg("no matching Tailscale IP address");
		return 1;
	}
	return 0;
}

/* =========================================================================
 * Subcommand: status
 * ========================================================================= */

static void print_peer_line(const ts_json_t *p, const ts_json_t *users, int is_self)
{
	const char *ip = first_ip_of(p);
	const char *dns = ts_json_str(p, "DNSName", NULL);
	const char *host = ts_json_str(p, "HostName", "-");
	const char *os = ts_json_str(p, "OS", "-");
	const char *cur_addr = ts_json_str(p, "CurAddr", "");
	const char *relay = ts_json_str(p, "Relay", "");
	int online = ts_json_bool(p, "Online", 0);
	int active = ts_json_bool(p, "Active", 0);
	int exit_node = ts_json_bool(p, "ExitNode", 0);
	int exit_opt = ts_json_bool(p, "ExitNodeOption", 0);
	long long rx = (long long)ts_json_num(p, "RxBytes", 0);
	long long tx = (long long)ts_json_num(p, "TxBytes", 0);
	char name_buf[64];
	char user_buf[32] = "-";
	char status_buf[128] = "";

	/* Short DNS name without trailing dot/suffix if available */
	if (dns && dns[0]) {
		const char *dot = strchr(dns, '.');
		size_t n = dot ? (size_t)(dot - dns) : strlen(dns);
		if (n >= sizeof(name_buf)) n = sizeof(name_buf) - 1;
		memcpy(name_buf, dns, n);
		name_buf[n] = '\0';
	} else {
		snprintf(name_buf, sizeof(name_buf), "%s", host);
	}

	/* Lookup user login name from User map if present */
	if (users && users->type == TS_JSON_OBJECT) {
		ts_json_t *uid_v = ts_json_get(p, "UserID");
		if (uid_v && uid_v->type == TS_JSON_NUM) {
			char uid_str[32];
			const ts_json_t *uobj;
			snprintf(uid_str, sizeof(uid_str), "%.0f", uid_v->u.nval);
			uobj = ts_json_get(users, uid_str);
			if (uobj) {
				const char *login = ts_json_str(uobj, "LoginName", NULL);
				if (login) {
					const char *at = strchr(login, '@');
					size_t n = at ? (size_t)(at - login) : strlen(login);
					if (n >= sizeof(user_buf)) n = sizeof(user_buf) - 1;
					memcpy(user_buf, login, n);
					user_buf[n] = '\0';
				}
			}
		}
	}

	if (is_self) {
		snprintf(status_buf, sizeof(status_buf), "-");
	} else if (!online) {
		snprintf(status_buf, sizeof(status_buf), "offline");
	} else if (active) {
		if (cur_addr[0])
			snprintf(status_buf, sizeof(status_buf), "active; direct %s, tx %lld rx %lld", cur_addr, tx, rx);
		else if (relay[0])
			snprintf(status_buf, sizeof(status_buf), "active; relay \"%s\", tx %lld rx %lld", relay, tx, rx);
		else
			snprintf(status_buf, sizeof(status_buf), "active; tx %lld rx %lld", tx, rx);
	} else {
		snprintf(status_buf, sizeof(status_buf), "idle%s", exit_node ? "; exit node" : (exit_opt ? "; offers exit node" : ""));
	}

	printf("%-15s %-20s %-12s %-10s %s\n",
	       ip ? ip : "-", name_buf, user_buf, os, status_buf);
}

static int cmd_status(const char *sock_path, int argc, char **argv)
{
	int want_json = 0;
	int want_active = 0;
	int want_self = 1;
	int want_peers = 1;
	int i;
	ts_json_t *st = NULL;
	char *raw = NULL;
	const char *bstate;

	for (i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--json") == 0) want_json = 1;
		else if (strcmp(argv[i], "--active") == 0) want_active = 1;
		else if (strcmp(argv[i], "--self=false") == 0) want_self = 0;
		else if (strcmp(argv[i], "--self=true") == 0 || strcmp(argv[i], "--self") == 0) want_self = 1;
		else if (strcmp(argv[i], "--peers=false") == 0) want_peers = 0;
		else if (strcmp(argv[i], "--peers=true") == 0 || strcmp(argv[i], "--peers") == 0) want_peers = 1;
		else bb_error_msg_and_die("status: unknown flag %s", argv[i]);
	}

	if (fetch_status_json(sock_path, want_peers, &st, want_json ? &raw : NULL) < 0)
		return 1;

	if (want_json) {
		printf("%s\n", raw);
		free(raw);
		ts_json_free(st);
		return 0;
	}

	bstate = ts_json_str(st, "BackendState", "Unknown");
	if (strcmp(bstate, "Stopped") == 0) {
		printf("Tailscale is stopped.\n");
		ts_json_free(st);
		return 0;
	}
	if (strcmp(bstate, "NeedsLogin") == 0) {
		const char *auth_url = ts_json_str(st, "AuthURL", "");
		printf("Logged out.\n");
		if (auth_url[0])
			printf("Log in at: %s\n", auth_url);
		ts_json_free(st);
		return 0;
	}

	{
		const ts_json_t *users = ts_json_get(st, "User");
		const ts_json_t *self_obj = ts_json_get(st, "Self");
		const ts_json_t *peers_obj = ts_json_get(st, "Peer");
		const ts_json_t *health = ts_json_get(st, "Health");

		if (want_self && self_obj)
			print_peer_line(self_obj, users, 1);

		if (want_peers && peers_obj && peers_obj->type == TS_JSON_OBJECT) {
			size_t k;
			for (k = 0; k < peers_obj->u.arr.count; k++) {
				const ts_json_t *p = peers_obj->u.arr.items[k];
				if (want_active && !ts_json_bool(p, "Active", 0))
					continue;
				print_peer_line(p, users, 0);
			}
		}

		if (health && health->type == TS_JSON_ARRAY && health->u.arr.count > 0) {
			size_t k;
			printf("\n# Health check:\n");
			for (k = 0; k < health->u.arr.count; k++) {
				if (health->u.arr.items[k]->type == TS_JSON_STR)
					printf("#     - %s\n", health->u.arr.items[k]->u.sval);
			}
		}
	}

	ts_json_free(st);
	return 0;
}

/* =========================================================================
 * Subcommand: down & logout
 * ========================================================================= */

static int cmd_down(const char *sock_path, int argc, char **argv)
{
	ts_json_t *st = NULL;
	ts_http_resp_t resp;
	const char *body = "{\"WantRunning\":false,\"WantRunningSet\":true}";

	(void)argv;
	if (argc > 0)
		bb_error_msg_and_die("down: unexpected arguments");

	if (fetch_status_json(sock_path, 0, &st, NULL) < 0)
		return 1;

	if (strcmp(ts_json_str(st, "BackendState", ""), "Stopped") == 0) {
		fprintf(stderr, "Tailscale was already stopped.\n");
		ts_json_free(st);
		return 0;
	}
	ts_json_free(st);

	if (localapi_req(sock_path, "PATCH", "/localapi/v0/prefs", NULL, body, strlen(body), &resp) < 0)
		return 1;
	if (resp.status_code != 200) {
		bb_error_msg("down failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
		ts_http_resp_free(&resp);
		return 1;
	}
	ts_http_resp_free(&resp);
	return 0;
}

static int cmd_logout(const char *sock_path, int argc, char **argv)
{
	ts_http_resp_t resp;
	(void)argv;
	if (argc > 0)
		bb_error_msg_and_die("logout: unexpected arguments");

	if (localapi_req(sock_path, "POST", "/localapi/v0/logout", NULL, NULL, 0, &resp) < 0)
		return 1;
	if (resp.status_code != 204 && resp.status_code != 200) {
		bb_error_msg("logout failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
		ts_http_resp_free(&resp);
		return 1;
	}
	ts_http_resp_free(&resp);
	return 0;
}

/* =========================================================================
 * Subcommand: ping
 * ========================================================================= */

static int cmd_ping(const char *sock_path, int argc, char **argv)
{
	int count = 10;
	int until_direct = 1;
	int size = 0;
	const char *ptype = "disco";
	const char *target = NULL;
	ts_json_t *st = NULL;
	const ts_json_t *node;
	const char *dst_ip = NULL;
	int is_self = 0;
	int i, n = 0, any_pong = 0;

	for (i = 0; i < argc; i++) {
		if (strcmp(argv[i], "-c") == 0 && i + 1 < argc)
			count = atoi(argv[++i]);
		else if (strncmp(argv[i], "-c=", 3) == 0)
			count = atoi(argv[i] + 3);
		else if (strcmp(argv[i], "--until-direct=false") == 0)
			until_direct = 0;
		else if (strcmp(argv[i], "--until-direct=true") == 0 || strcmp(argv[i], "--until-direct") == 0)
			until_direct = 1;
		else if (strcmp(argv[i], "--tsmp") == 0)
			ptype = "TSMP";
		else if (strcmp(argv[i], "--icmp") == 0)
			ptype = "ICMP";
		else if (strcmp(argv[i], "--peerapi") == 0)
			ptype = "peerapi";
		else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc)
			size = atoi(argv[++i]);
		else if (strcmp(argv[i], "--verbose") == 0)
			; /* accepted */
		else if (argv[i][0] == '-')
			bb_error_msg_and_die("ping: unknown flag %s", argv[i]);
		else if (!target)
			target = argv[i];
		else
			bb_error_msg_and_die("ping: too many arguments");
	}

	if (!target)
		bb_error_msg_and_die("usage: tailscale ping <hostname-or-IP>");

	if (fetch_status_json(sock_path, 1, &st, NULL) < 0)
		return 1;

	node = find_peer_by_arg(st, target, &is_self);
	if (node) {
		if (is_self) {
			printf("%s is local Tailscale IP\n", first_ip_of(node));
			ts_json_free(st);
			return 0;
		}
		dst_ip = first_ip_of(node);
	} else {
		/* Allow raw IP (e.g. subnet router IP) */
		dst_ip = target;
	}

	for (;;) {
		ts_sb_t uri;
		ts_http_resp_t resp;
		ts_json_t *pr;
		const char *err_s, *ep, *derp_code, *node_ip, *node_name;
		double lat_ms;

		n++;
		sb_init(&uri);
		sb_append(&uri, "/localapi/v0/ping?ip=");
		url_encode_append(&uri, dst_ip);
		sb_appendf(&uri, "&size=%d&type=", size);
		url_encode_append(&uri, ptype);

		if (localapi_req(sock_path, "POST", uri.buf, NULL, NULL, 0, &resp) < 0) {
			free(uri.buf);
			ts_json_free(st);
			return 1;
		}
		free(uri.buf);

		if (resp.status_code != 200) {
			bb_error_msg("ping error (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
			ts_http_resp_free(&resp);
			ts_json_free(st);
			return 1;
		}

		pr = ts_json_parse(resp.body);
		ts_http_resp_free(&resp);
		if (!pr) {
			bb_error_msg("failed to parse ping response");
			ts_json_free(st);
			return 1;
		}

		err_s = ts_json_str(pr, "Err", "");
		if (err_s[0]) {
			printf("ping %s: %s\n", dst_ip, err_s);
			ts_json_free(pr);
		} else {
			any_pong = 1;
			node_ip = ts_json_str(pr, "NodeIP", dst_ip);
			node_name = ts_json_str(pr, "NodeName", "");
			ep = ts_json_str(pr, "Endpoint", "");
			derp_code = ts_json_str(pr, "DERPRegionCode", "");
			lat_ms = ts_json_num(pr, "LatencySeconds", 0.0) * 1000.0;

			if (ep[0]) {
				printf("pong from %s (%s) via %s in %.1fms\n",
				       node_name[0] ? node_name : node_ip, node_ip, ep, lat_ms);
				ts_json_free(pr);
				if (until_direct)
					break;
			} else {
				printf("pong from %s (%s) via DERP(%s) in %.1fms\n",
				       node_name[0] ? node_name : node_ip, node_ip,
				       derp_code[0] ? derp_code : "?", lat_ms);
				ts_json_free(pr);
			}
		}

		if (count > 0 && n >= count)
			break;
		sleep(1);
	}

	ts_json_free(st);
	return any_pong ? 0 : 1;
}

/* =========================================================================
 * Subcommand: serve (status, reset, --tcp <port> <target>)
 * ========================================================================= */

static int serve_set_tcp_forward(const char *sock_path, unsigned int port,
                                 const char *target, const char *terminate_tls)
{
	ts_http_resp_t resp;
	ts_json_t *cur = NULL;
	const char *hostport = target;
	ts_sb_t body, hdr;
	char port_str[16];
	int first = 1;

	/* Strip tcp:// prefix if present */
	if (strncmp(hostport, "tcp://", 6) == 0)
		hostport += 6;
	/* If just a port number, expand to 127.0.0.1:<port> */
	{
		char expanded[64];
		int all_digits = 1;
		const char *p = hostport;
		if (!*p) all_digits = 0;
		while (*p) {
			if (!isdigit((unsigned char)*p)) { all_digits = 0; break; }
			p++;
		}
		if (all_digits) {
			snprintf(expanded, sizeof(expanded), "127.0.0.1:%s", hostport);
			hostport = expanded;
		}

		if (localapi_req(sock_path, "GET", "/localapi/v0/serve-config", NULL, NULL, 0, &resp) < 0)
			return -1;
		if (resp.status_code != 200) {
			bb_error_msg("get serve-config failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
			ts_http_resp_free(&resp);
			return -1;
		}
		if (resp.body && resp.body[0])
			cur = ts_json_parse(resp.body);

		sb_init(&hdr);
		if (resp.etag && resp.etag[0])
			sb_appendf(&hdr, "If-Match: %s\r\n", resp.etag);
		ts_http_resp_free(&resp);

		snprintf(port_str, sizeof(port_str), "%u", port);
		sb_init(&body);
		sb_append(&body, "{\"TCP\":{");

		/* Preserve existing TCP entries except the port being updated */
		if (cur) {
			const ts_json_t *tcp_map = ts_json_get(cur, "TCP");
			if (tcp_map && tcp_map->type == TS_JSON_OBJECT) {
				size_t i;
				for (i = 0; i < tcp_map->u.arr.count; i++) {
					const ts_json_t *ent = tcp_map->u.arr.items[i];
					if (!ent->key || strcmp(ent->key, port_str) == 0)
						continue;
					if (!first) sb_append(&body, ",");
					first = 0;
					sb_append_json_str(&body, ent->key);
					sb_append(&body, ":{");
					{
						int sub_first = 1;
						if (ts_json_bool(ent, "HTTPS", 0)) {
							sb_append(&body, "\"HTTPS\":true");
							sub_first = 0;
						}
						if (ts_json_bool(ent, "HTTP", 0)) {
							sb_appendf(&body, "%s\"HTTP\":true", sub_first ? "" : ",");
							sub_first = 0;
						}
						{
							const char *fwd = ts_json_str(ent, "TCPForward", NULL);
							const char *ttls = ts_json_str(ent, "TerminateTLS", NULL);
							if (fwd) {
								sb_appendf(&body, "%s\"TCPForward\":", sub_first ? "" : ",");
								sb_append_json_str(&body, fwd);
								sub_first = 0;
							}
							if (ttls) {
								sb_appendf(&body, "%s\"TerminateTLS\":", sub_first ? "" : ",");
								sb_append_json_str(&body, ttls);
							}
						}
					}
					sb_append(&body, "}");
				}
			}
		}

		if (!first) sb_append(&body, ",");
		sb_append_json_str(&body, port_str);
		sb_append(&body, ":{\"TCPForward\":");
		sb_append_json_str(&body, hostport);
		if (terminate_tls && terminate_tls[0]) {
			sb_append(&body, ",\"TerminateTLS\":");
			sb_append_json_str(&body, terminate_tls);
		}
		sb_append(&body, "}}");
		if (cur) {
			/* Note: Web/AllowFunnel preserved only if empty/omitted when simple TCP serve */
			ts_json_free(cur);
		}
		sb_append(&body, "}");

		if (localapi_req(sock_path, "POST", "/localapi/v0/serve-config",
		                 hdr.buf, body.buf, body.len, &resp) < 0) {
			free(hdr.buf);
			free(body.buf);
			return -1;
		}
		free(hdr.buf);
		free(body.buf);

		if (resp.status_code != 200) {
			bb_error_msg("set serve-config failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
			ts_http_resp_free(&resp);
			return -1;
		}
		ts_http_resp_free(&resp);
		return 0;
	}
}

static int cmd_serve(const char *sock_path, int argc, char **argv)
{
	int i;
	int tcp_port = -1;
	int want_tls_term = 0;
	int want_json = 0;
	const char *target = NULL;

	if (argc == 0 || strcmp(argv[0], "status") == 0) {
		ts_http_resp_t resp;
		ts_json_t *sc;
		for (i = 1; i < argc; i++) {
			if (strcmp(argv[i], "--json") == 0) want_json = 1;
		}
		if (localapi_req(sock_path, "GET", "/localapi/v0/serve-config", NULL, NULL, 0, &resp) < 0)
			return 1;
		if (resp.status_code != 200) {
			bb_error_msg("serve status failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
			ts_http_resp_free(&resp);
			return 1;
		}
		if (want_json) {
			printf("%s\n", resp.body ? resp.body : "{}");
			ts_http_resp_free(&resp);
			return 0;
		}
		sc = ts_json_parse(resp.body);
		ts_http_resp_free(&resp);
		if (!sc) {
			printf("No serve config.\n");
			return 0;
		}
		{
			const ts_json_t *tcp = ts_json_get(sc, "TCP");
			if (!tcp || tcp->type != TS_JSON_OBJECT || tcp->u.arr.count == 0) {
				printf("No active serve handlers.\n");
			} else {
				size_t k;
				for (k = 0; k < tcp->u.arr.count; k++) {
					const ts_json_t *ent = tcp->u.arr.items[k];
					const char *fwd = ts_json_str(ent, "TCPForward", NULL);
					if (fwd)
						printf("tcp://:%s -> tcp://%s\n", ent->key ? ent->key : "?", fwd);
					else if (ts_json_bool(ent, "HTTPS", 0))
						printf("https://:%s\n", ent->key ? ent->key : "?");
					else if (ts_json_bool(ent, "HTTP", 0))
						printf("http://:%s\n", ent->key ? ent->key : "?");
				}
			}
		}
		ts_json_free(sc);
		return 0;
	}

	if (strcmp(argv[0], "reset") == 0) {
		ts_http_resp_t resp;
		ts_sb_t hdr;
		if (localapi_req(sock_path, "GET", "/localapi/v0/serve-config", NULL, NULL, 0, &resp) < 0)
			return 1;
		sb_init(&hdr);
		if (resp.etag && resp.etag[0])
			sb_appendf(&hdr, "If-Match: %s\r\n", resp.etag);
		ts_http_resp_free(&resp);

		if (localapi_req(sock_path, "POST", "/localapi/v0/serve-config", hdr.buf, "{}", 2, &resp) < 0) {
			free(hdr.buf);
			return 1;
		}
		free(hdr.buf);
		if (resp.status_code != 200) {
			bb_error_msg("serve reset failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
			ts_http_resp_free(&resp);
			return 1;
		}
		ts_http_resp_free(&resp);
		return 0;
	}

	for (i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--bg") == 0)
			continue;
		else if ((strcmp(argv[i], "--tcp") == 0 || strncmp(argv[i], "--tcp=", 6) == 0)) {
			const char *v = (argv[i][5] == '=') ? argv[i] + 6 : (i + 1 < argc ? argv[++i] : NULL);
			if (!v) bb_error_msg_and_die("serve: --tcp requires a port");
			tcp_port = atoi(v);
		} else if ((strcmp(argv[i], "--tls-terminated-tcp") == 0 || strncmp(argv[i], "--tls-terminated-tcp=", 21) == 0)) {
			const char *v = (argv[i][20] == '=') ? argv[i] + 21 : (i + 1 < argc ? argv[++i] : NULL);
			if (!v) bb_error_msg_and_die("serve: --tls-terminated-tcp requires a port");
			tcp_port = atoi(v);
			want_tls_term = 1;
		} else if (argv[i][0] == '-') {
			bb_error_msg_and_die("serve: unknown flag %s", argv[i]);
		} else if (!target) {
			target = argv[i];
		} else {
			bb_error_msg_and_die("serve: unexpected argument %s", argv[i]);
		}
	}

	if (tcp_port <= 0 || tcp_port > 65535 || !target)
		bb_error_msg_and_die("usage: tailscale serve [--bg] --tcp <port> <target>");

	{
		const char *dns_name = NULL;
		ts_json_t *st = NULL;
		if (want_tls_term) {
			if (fetch_status_json(sock_path, 0, &st, NULL) == 0) {
				const ts_json_t *self_obj = ts_json_get(st, "Self");
				dns_name = ts_json_str(self_obj, "DNSName", NULL);
			}
		}
		if (serve_set_tcp_forward(sock_path, (unsigned int)tcp_port, target, dns_name) < 0) {
			ts_json_free(st);
			return 1;
		}
		ts_json_free(st);
	}
	return 0;
}

/* =========================================================================
 * Subcommand: up (including --adb from 0001-add-adb-flag.patch)
 * ========================================================================= */

static int run_cmd_quiet(char *const argv[])
{
	pid_t pid = fork();
	int status = 0;
	if (pid < 0)
		return -1;
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void apply_adb_hardening(const char *sock_path)
{
	fprintf(stderr, "Configuring ADB proxy over Tailnet...\n");
	if (serve_set_tcp_forward(sock_path, 5555, "tcp://127.0.0.1:5555", NULL) < 0) {
		fprintf(stderr, "Warning: failed to configure ADB proxy.\n");
		return;
	}
	fprintf(stderr, "ADB proxy to Tailnet configured.\n");

	/* Harden port 5555 via iptables: ACCEPT on lo, DROP all other ingress */
	{
		char *rule1[] = { (char *)"iptables", (char *)"-I", (char *)"INPUT", (char *)"1",
			(char *)"-i", (char *)"lo", (char *)"-p", (char *)"tcp", (char *)"--dport", (char *)"5555",
			(char *)"-j", (char *)"ACCEPT", NULL };
		char *rule2[] = { (char *)"iptables", (char *)"-I", (char *)"INPUT", (char *)"2",
			(char *)"-p", (char *)"tcp", (char *)"--dport", (char *)"5555",
			(char *)"-j", (char *)"DROP", NULL };
		if (run_cmd_quiet(rule1) != 0 || run_cmd_quiet(rule2) != 0) {
			fprintf(stderr, "Warning: iptables ADB hardening failed.\n");
		} else {
			fprintf(stderr, "ADB port 5555 hardened: lo ACCEPT + DROP all other interfaces.\n");
		}
	}
}

static int watch_ipn_until_running(const char *sock_path, int timeout_sec)
{
	int fd;
	ts_sb_t req;
	char buf[4096];
	ts_sb_t linebuf;
	time_t start_t = time(NULL);
	char last_url[512] = "";
	int printed_url = 0;

	fd = connect_unix_sock(sock_path);
	if (fd < 0)
		return -1;

	sb_init(&req);
	sb_append(&req,
		"GET /localapi/v0/watch-ipn-bus?mask=1 HTTP/1.1\r\n"
		"Host: " TS_LOCALAPI_HOST "\r\n"
		"Tailscale-Cap: " TS_CAP_VERSION "\r\n\r\n");
	if (write_all_fd(fd, req.buf, req.len) < 0) {
		free(req.buf);
		close(fd);
		return -1;
	}
	free(req.buf);

	sb_init(&linebuf);
	/* Skip HTTP response headers */
	{
		int hdr_done = 0;
		for (;;) {
			struct pollfd pfd = { .fd = fd, .events = POLLIN };
			int pr;
			ssize_t n;
			int rem_ms = -1;
			if (timeout_sec > 0) {
				long elapsed = (long)(time(NULL) - start_t);
				if (elapsed >= timeout_sec) {
					free(linebuf.buf);
					close(fd);
					bb_error_msg("timed out waiting for tailscaled");
					return -1;
				}
				rem_ms = (int)((timeout_sec - elapsed) * 1000);
			}
			pr = poll(&pfd, 1, (rem_ms >= 0 && rem_ms < 1000) ? rem_ms : 1000);
			if (pr == 0) {
				ts_json_t *chk = NULL;
				if (fetch_status_json(sock_path, 0, &chk, NULL) == 0) {
					int is_run = (strcmp(ts_json_str(chk, "BackendState", ""), "Running") == 0);
					ts_json_free(chk);
					if (is_run) {
						if (printed_url)
							fprintf(stderr, "Success.\n");
						free(linebuf.buf);
						close(fd);
						return 0;
					}
				}
				continue;
			}
			if (pr < 0) {
				if (errno == EINTR) continue;
				free(linebuf.buf);
				close(fd);
				bb_error_msg("poll failed");
				return -1;
			}
			n = read(fd, buf, sizeof(buf));
			if (n <= 0) {
				free(linebuf.buf);
				close(fd);
				return -1;
			}
			sb_append_n(&linebuf, buf, (size_t)n);
			if (!hdr_done) {
				char *he = strstr(linebuf.buf, "\r\n\r\n");
				if (he) {
					size_t drop = (size_t)(he + 4 - linebuf.buf);
					memmove(linebuf.buf, linebuf.buf + drop, linebuf.len - drop + 1);
					linebuf.len -= drop;
					hdr_done = 1;
				} else {
					continue;
				}
			}

			/* Process complete lines (chunked hex lines are ignored, JSON lines start with '{') */
			for (;;) {
				char *nl = memchr(linebuf.buf, '\n', linebuf.len);
				size_t linelen;
				char *line;
				if (!nl)
					break;
				linelen = (size_t)(nl - linebuf.buf);
				line = xmalloc(linelen + 1);
				memcpy(line, linebuf.buf, linelen);
				line[linelen] = '\0';
				memmove(linebuf.buf, nl + 1, linebuf.len - linelen);
				linebuf.len -= (linelen + 1);

				if (line[0] == '{') {
					ts_json_t *ev = ts_json_parse(line);
					if (ev) {
						const char *err_s = ts_json_str(ev, "ErrMessage", NULL);
						const char *burl = ts_json_str(ev, "BrowseToURL", NULL);
						ts_json_t *st_v = ts_json_get(ev, "State");
						if (err_s && err_s[0]) {
							bb_error_msg("backend error: %s", err_s);
							ts_json_free(ev);
							free(line);
							free(linebuf.buf);
							close(fd);
							return -1;
						}
						if (burl && burl[0] && strcmp(burl, last_url) != 0) {
							snprintf(last_url, sizeof(last_url), "%s", burl);
							fprintf(stderr, "\nTo authenticate, visit:\n\n\t%s\n\n", burl);
							printed_url = 1;
						}
						if (st_v && st_v->type == TS_JSON_NUM && (int)st_v->u.nval == 6 /* Running */) {
							if (printed_url)
								fprintf(stderr, "Success.\n");
							ts_json_free(ev);
							free(line);
							free(linebuf.buf);
							close(fd);
							return 0;
						}
						ts_json_free(ev);
					}
				}
				free(line);
			}
		}
	}
}

static void append_csv_json_array(ts_sb_t *sb, const char *csv)
{
	const char *p = csv;
	int first = 1;
	sb_append(sb, "[");
	while (p && *p) {
		const char *comma = strchr(p, ',');
		size_t n = comma ? (size_t)(comma - p) : strlen(p);
		if (n > 0) {
			char *item = xstrndup(p, n);
			if (!first) sb_append(sb, ",");
			first = 0;
			sb_append_json_str(sb, item);
			free(item);
		}
		p = comma ? comma + 1 : NULL;
	}
	sb_append(sb, "]");
}

static int cmd_up(const char *sock_path, int argc, char **argv)
{
	const char *auth_key = NULL;
	const char *hostname = NULL;
	const char *login_server = NULL;
	const char *adv_routes = NULL;
	const char *adv_tags = NULL;
	const char *exit_node = NULL;
	int set_ssh = -1, set_shields = -1, set_accept_routes = -1, set_exit_lan = -1;
	int want_reset = 0, want_reauth = 0, want_adb = 0;
	int timeout_sec = 0;
	int any_pref_flag = 0;
	int i;
	ts_json_t *st = NULL;
	ts_http_resp_t resp;

	for (i = 0; i < argc; i++) {
		const char *a = argv[i];
		const char *eq = strchr(a, '=');
		if (strcmp(a, "--adb") == 0) {
			want_adb = 1;
		} else if (strcmp(a, "--reset") == 0) {
			want_reset = 1; any_pref_flag = 1;
		} else if (strcmp(a, "--force-reauth") == 0) {
			want_reauth = 1; any_pref_flag = 1;
		} else if (strcmp(a, "--ssh") == 0 || strcmp(a, "--ssh=true") == 0) {
			set_ssh = 1; any_pref_flag = 1;
		} else if (strcmp(a, "--ssh=false") == 0) {
			set_ssh = 0; any_pref_flag = 1;
		} else if (strcmp(a, "--shields-up") == 0 || strcmp(a, "--shields-up=true") == 0) {
			set_shields = 1; any_pref_flag = 1;
		} else if (strcmp(a, "--shields-up=false") == 0) {
			set_shields = 0; any_pref_flag = 1;
		} else if (strcmp(a, "--accept-routes") == 0 || strcmp(a, "--accept-routes=true") == 0) {
			set_accept_routes = 1; any_pref_flag = 1;
		} else if (strcmp(a, "--accept-routes=false") == 0) {
			set_accept_routes = 0; any_pref_flag = 1;
		} else if (strcmp(a, "--exit-node-allow-lan-access") == 0 || strcmp(a, "--exit-node-allow-lan-access=true") == 0) {
			set_exit_lan = 1; any_pref_flag = 1;
		} else if (strcmp(a, "--exit-node-allow-lan-access=false") == 0) {
			set_exit_lan = 0; any_pref_flag = 1;
		} else if (strncmp(a, "--auth-key", 10) == 0 || strncmp(a, "--authkey", 9) == 0) {
			auth_key = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : NULL);
			any_pref_flag = 1;
		} else if (strncmp(a, "--hostname", 10) == 0) {
			hostname = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : NULL);
			any_pref_flag = 1;
		} else if (strncmp(a, "--login-server", 14) == 0) {
			login_server = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : NULL);
			any_pref_flag = 1;
		} else if (strncmp(a, "--advertise-routes", 18) == 0) {
			adv_routes = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : NULL);
			any_pref_flag = 1;
		} else if (strncmp(a, "--advertise-tags", 16) == 0) {
			adv_tags = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : NULL);
			any_pref_flag = 1;
		} else if (strncmp(a, "--exit-node", 11) == 0) {
			exit_node = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : NULL);
			any_pref_flag = 1;
		} else if (strncmp(a, "--timeout", 9) == 0) {
			const char *tv = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : "0");
			timeout_sec = atoi(tv);
		} else if (strcmp(a, "--json") == 0) {
			; /* accepted */
		} else {
			bb_error_msg_and_die("up: unknown flag %s", a);
		}
	}

	if (fetch_status_json(sock_path, 0, &st, NULL) < 0)
		return 1;

	/* Simple bare `tailscale up` (or `tailscale up --adb` when already logged in):
	 * just set WantRunning=true via EditPrefs */
	if (!any_pref_flag && !want_reset) {
		const char *patch = "{\"WantRunning\":true,\"WantRunningSet\":true}";
		if (localapi_req(sock_path, "PATCH", "/localapi/v0/prefs", NULL, patch, strlen(patch), &resp) < 0) {
			ts_json_free(st);
			return 1;
		}
		if (resp.status_code != 200) {
			bb_error_msg("up failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
			ts_http_resp_free(&resp);
			ts_json_free(st);
			return 1;
		}
		ts_http_resp_free(&resp);
		if (!ts_json_bool(st, "HaveNodeKey", 0)) {
			localapi_req(sock_path, "POST", "/localapi/v0/login-interactive", NULL, NULL, 0, &resp);
			ts_http_resp_free(&resp);
		}
	} else {
		/* Build ipn.Options with UpdatePrefs */
		ts_sb_t opts;
		sb_init(&opts);
		sb_append(&opts, "{");
		if (auth_key) {
			sb_append(&opts, "\"AuthKey\":");
			sb_append_json_str(&opts, auth_key);
			sb_append(&opts, ",");
		}
		sb_append(&opts, "\"UpdatePrefs\":{\"WantRunning\":true");
		if (hostname) {
			sb_append(&opts, ",\"Hostname\":");
			sb_append_json_str(&opts, hostname);
		}
		if (login_server) {
			sb_append(&opts, ",\"ControlURL\":");
			sb_append_json_str(&opts, login_server);
		}
		if (set_ssh >= 0)
			sb_appendf(&opts, ",\"RunSSH\":%s", set_ssh ? "true" : "false");
		if (set_shields >= 0)
			sb_appendf(&opts, ",\"ShieldsUp\":%s", set_shields ? "true" : "false");
		if (set_accept_routes >= 0)
			sb_appendf(&opts, ",\"RouteAll\":%s", set_accept_routes ? "true" : "false");
		if (set_exit_lan >= 0)
			sb_appendf(&opts, ",\"ExitNodeAllowLANAccess\":%s", set_exit_lan ? "true" : "false");
		if (exit_node) {
			sb_append(&opts, ",\"ExitNodeIP\":");
			sb_append_json_str(&opts, exit_node);
		}
		if (adv_routes) {
			sb_append(&opts, ",\"AdvertiseRoutes\":");
			append_csv_json_array(&opts, adv_routes);
		}
		if (adv_tags) {
			sb_append(&opts, ",\"AdvertiseTags\":");
			append_csv_json_array(&opts, adv_tags);
		}
		sb_append(&opts, "}}");

		if (localapi_req(sock_path, "POST", "/localapi/v0/start", NULL, opts.buf, opts.len, &resp) < 0) {
			free(opts.buf);
			ts_json_free(st);
			return 1;
		}
		free(opts.buf);
		if (resp.status_code != 204 && resp.status_code != 200) {
			bb_error_msg("start failed (HTTP %d): %s", resp.status_code, resp.body ? resp.body : "");
			ts_http_resp_free(&resp);
			ts_json_free(st);
			return 1;
		}
		ts_http_resp_free(&resp);

		if (want_reauth || (!auth_key && !ts_json_bool(st, "HaveNodeKey", 0))) {
			if (localapi_req(sock_path, "POST", "/localapi/v0/login-interactive", NULL, NULL, 0, &resp) == 0)
				ts_http_resp_free(&resp);
		}
	}
	ts_json_free(st);

	if (watch_ipn_until_running(sock_path, timeout_sec) < 0) {
		/* If tailscaled was already Running (e.g. pref update like --ssh),
		 * verify BackendState directly so we don't falsely fail on watch timeout. */
		ts_json_t *chk = NULL;
		int is_running = 0;
		if (fetch_status_json(sock_path, 0, &chk, NULL) == 0) {
			if (strcmp(ts_json_str(chk, "BackendState", ""), "Running") == 0)
				is_running = 1;
			ts_json_free(chk);
		}
		if (!is_running)
			return 1;
	}

	if (want_adb)
		apply_adb_hardening(sock_path);

	return 0;
}

/* =========================================================================
 * Subcommand: netcheck (DERP region TCP/443 latency probe via /localapi/v0/derpmap)
 * ========================================================================= */

static double tcp_connect_ms(const char *host, int port, int timeout_ms)
{
	struct addrinfo hints, *res = NULL, *rp;
	char pstr[16];
	struct timespec t0, t1;
	double best = -1.0;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(pstr, sizeof(pstr), "%d", port);

	if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res)
		return -1.0;

	for (rp = res; rp; rp = rp->ai_next) {
		int fd = socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK, rp->ai_protocol);
		int rc;
		if (fd < 0)
			continue;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		rc = connect(fd, rp->ai_addr, rp->ai_addrlen);
		if (rc < 0 && errno == EINPROGRESS) {
			struct pollfd pfd = { .fd = fd, .events = POLLOUT };
			if (poll(&pfd, 1, timeout_ms) > 0) {
				int err = 0;
				socklen_t elen = sizeof(err);
				if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0)
					rc = 0;
			}
		}
		clock_gettime(CLOCK_MONOTONIC, &t1);
		close(fd);
		if (rc == 0) {
			best = ((double)(t1.tv_sec - t0.tv_sec) * 1000.0) +
			       ((double)(t1.tv_nsec - t0.tv_nsec) / 1e6);
			break;
		}
	}
	freeaddrinfo(res);
	return best;
}

static int cmd_netcheck(const char *sock_path, int argc, char **argv)
{
	ts_http_resp_t resp;
	ts_json_t *dm, *regions;
	int want_json = 0;
	int i;
	size_t k;

	for (i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--format=json") == 0) want_json = 1;
	}

	if (localapi_req(sock_path, "GET", "/localapi/v0/derpmap", NULL, NULL, 0, &resp) < 0)
		return 1;
	if (resp.status_code != 200) {
		bb_error_msg("derpmap failed (HTTP %d)", resp.status_code);
		ts_http_resp_free(&resp);
		return 1;
	}
	dm = ts_json_parse(resp.body);
	ts_http_resp_free(&resp);
	if (!dm) {
		bb_error_msg("failed to parse derpmap JSON");
		return 1;
	}

	regions = ts_json_get(dm, "Regions");
	if (want_json)
		printf("{\n\t\"RegionLatency\": {\n");
	else
		printf("DERP latency:\n");

	if (regions && regions->type == TS_JSON_OBJECT) {
		int first = 1;
		for (k = 0; k < regions->u.arr.count; k++) {
			const ts_json_t *reg = regions->u.arr.items[k];
			const char *code = ts_json_str(reg, "RegionCode", "?");
			const char *name = ts_json_str(reg, "RegionName", "");
			const ts_json_t *nodes = ts_json_get(reg, "Nodes");
			const char *host = NULL;
			double ms = -1.0;

			if (nodes && nodes->type == TS_JSON_ARRAY && nodes->u.arr.count > 0) {
				const ts_json_t *n0 = nodes->u.arr.items[0];
				host = ts_json_str(n0, "IPv4", NULL);
				if (!host || !host[0])
					host = ts_json_str(n0, "HostName", NULL);
			}
			if (host && host[0])
				ms = tcp_connect_ms(host, 443, 1500);

			if (want_json) {
				if (ms >= 0.0) {
					printf("%s\t\t\"%s\": %.1f", first ? "" : ",\n", reg->key ? reg->key : code, ms);
					first = 0;
				}
			} else {
				if (ms >= 0.0)
					printf("\t- %4s (%s): %.1fms\n", code, name, ms);
				else
					printf("\t- %4s (%s): timeout\n", code, name);
			}
		}
	}
	if (want_json)
		printf("\n\t}\n}\n");

	ts_json_free(dm);
	return 0;
}

/* =========================================================================
 * Main Entrypoint
 * ========================================================================= */

int tailscale_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int tailscale_main(int argc, char **argv)
{
	const char *explicit_sock = NULL;
	const char *sock_path;
	int i = 1;
	const char *subcmd;

	while (i < argc && argv[i][0] == '-') {
		if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
			explicit_sock = argv[++i];
			i++;
		} else if (strncmp(argv[i], "--socket=", 9) == 0) {
			explicit_sock = argv[i] + 9;
			i++;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			bb_show_usage();
		} else {
			bb_error_msg_and_die("unknown global flag: %s", argv[i]);
		}
	}

	if (i >= argc)
		bb_show_usage();

	subcmd = argv[i++];
	sock_path = resolve_socket_path(explicit_sock);

	if (strcmp(subcmd, "version") == 0)
		return cmd_version(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "status") == 0)
		return cmd_status(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "ip") == 0)
		return cmd_ip(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "down") == 0)
		return cmd_down(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "logout") == 0)
		return cmd_logout(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "ping") == 0)
		return cmd_ping(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "serve") == 0)
		return cmd_serve(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "up") == 0)
		return cmd_up(sock_path, argc - i, argv + i);
	if (strcmp(subcmd, "netcheck") == 0)
		return cmd_netcheck(sock_path, argc - i, argv + i);

	bb_error_msg_and_die("unknown subcommand: %s", subcmd);
}
