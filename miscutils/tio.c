/* vi: set sw=4 ts=4: */
/*
 * tio - a simple serial device I/O tool
 *
 * Single-file native BusyBox applet ported from upstream tio 3.9
 * (https://github.com/tio/tio, Copyright (c) 2014-2025 Martin Lund).
 * Adapted for zero external dependencies (no glib, lua, or inih).
 *
 * Licensed under GPLv2+ (matching BusyBox and upstream tio).
 */

//config:config TIO
//config:	bool "tio (serial device I/O tool)"
//config:	default y
//config:	help
//config:	Simple serial device I/O tool modeled on upstream tio 3.9.
//config:	Supports standard and arbitrary baud rates (termios2/BOTHER),
//config:	flow control, parity (incl. mark/space), RS-485 mode, auto-reconnect,
//config:	device listing and profiles, timestamps, character mapping, ANSI/ctrl
//config:	log stripping, hex/line I/O modes, Unix/TCP sockets, XMODEM-1K and
//config:	YMODEM file send, modem line control, and ctrl-t session commands.

//applet:IF_TIO(APPLET(tio, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_TIO) += tio.o

//usage:#define tio_trivial_usage
//usage:       "[OPTIONS] <tty-device|profile|tid>"
//usage:#define tio_full_usage "\n\n"
//usage:       "Connect to TTY device directly or via configuration profile\n"
//usage:     "\n	-b, --baudrate BPS		Baud rate (default: 115200)"
//usage:     "\n	-d, --databits 5|6|7|8		Data bits (default: 8)"
//usage:     "\n	-f, --flow hard|soft|none	Flow control (default: none)"
//usage:     "\n	-s, --stopbits 1|2		Stop bits (default: 1)"
//usage:     "\n	-p, --parity odd|even|none|mark|space  Parity (default: none)"
//usage:     "\n	-o, --output-delay MS		Output character delay (default: 0)"
//usage:     "\n	-O, --output-line-delay MS	Output line delay (default: 0)"
//usage:     "\n	    --line-pulse-duration SPEC	Set line pulse duration (e.g. DTR=100)"
//usage:     "\n	-a, --auto-connect STRAT	new|latest|direct (default: direct)"
//usage:     "\n	    --exclude-devices PAT	Exclude devices by pattern"
//usage:     "\n	    --exclude-drivers PAT	Exclude drivers by pattern"
//usage:     "\n	    --exclude-tids PAT		Exclude topology IDs by pattern"
//usage:     "\n	-n, --no-reconnect		Do not reconnect"
//usage:     "\n	-e, --local-echo		Enable local echo"
//usage:     "\n	    --input-mode MODE		normal|hex|line (default: normal)"
//usage:     "\n	    --output-mode MODE		normal|hex|hexN (default: normal)"
//usage:     "\n	-t, --timestamp			Enable line timestamp"
//usage:     "\n	    --timestamp-format FMT	24hour|24hour-start|24hour-delta|iso8601|epoch|epoch-usec"
//usage:     "\n	    --timestamp-timeout MS	Set timestamp timeout (default: 200)"
//usage:     "\n	-l, --list			List available serial devices and profiles"
//usage:     "\n	-L, --log			Enable log to file"
//usage:     "\n	    --log-file FILE		Set log filename"
//usage:     "\n	    --log-directory PATH	Set log directory for auto-named logs"
//usage:     "\n	    --log-append		Append to log file"
//usage:     "\n	    --log-strip			Strip control chars and escape sequences"
//usage:     "\n	-m, --map FLAGS			Map chars (INLCR,ICRNL,IGNCR,OCRNL,...)"
//usage:     "\n	-c, --color 0..255|bold|none|list  Colorize tio text (default: bold)"
//usage:     "\n	-S, --socket SPEC		Redirect I/O (unix:PATH|inet:PORT|inet6:PORT)"
//usage:     "\n	    --rs-485			Enable RS-485 mode"
//usage:     "\n	    --rs-485-config SPEC	RS-485 options (RTS_ON_SEND=high,...)"
//usage:     "\n	    --alert bell|blink|none	Alert on connect/disconnect"
//usage:     "\n	    --mute			Mute tio messages"
//usage:     "\n	    --exec CMD			Run shell command with I/O on device"
//usage:     "\n	    --complete-profiles		Print config profile names"
//usage:     "\n	-v, --version			Display version"
//usage:     "\n\nIn session press ctrl-t ? to list available key commands."

#include "libbb.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <getopt.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/serial.h>
#endif

#define TIO_VERSION "3.9"

/* Linux generic termios2 ABI for arbitrary baud rates (matches upstream setspeed.c). */
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__) || \
    defined(__aarch64__) || defined(__arm__) || defined(__riscv))
#define TIO_HAVE_TERMIOS2 1
#define TIO_NCCS          19
#define TIO_BOTHER        0x00001000U
struct tio_termios2 {
	unsigned int c_iflag;
	unsigned int c_oflag;
	unsigned int c_cflag;
	unsigned int c_lflag;
	unsigned char c_line;
	unsigned char c_cc[TIO_NCCS];
	unsigned int c_ispeed;
	unsigned int c_ospeed;
};
#define TIO_TCGETS2 _IOR('T', 0x2A, struct tio_termios2)
#define TIO_TCSETS2 _IOW('T', 0x2B, struct tio_termios2)
#endif

#define TIO_HEX_N_MAX      4096
#define TIO_LINE_BUF_MAX   4096
#define TIO_TIME_STR_MAX   64
#define TIO_MAX_PROFILES   64
#define TIO_MAX_DEV_LIST   128

enum {
	FLOW_NONE = 0,
	FLOW_HARD,
	FLOW_SOFT
};

enum {
	PARITY_NONE = 0,
	PARITY_ODD,
	PARITY_EVEN,
	PARITY_MARK,
	PARITY_SPACE
};

enum {
	INPUT_MODE_NORMAL = 0,
	INPUT_MODE_HEX,
	INPUT_MODE_LINE,
	INPUT_MODE_END
};

enum {
	OUTPUT_MODE_NORMAL = 0,
	OUTPUT_MODE_HEX,
	OUTPUT_MODE_HEX_N,
	OUTPUT_MODE_END
};

enum {
	TIMESTAMP_NONE = 0,
	TIMESTAMP_24HOUR,
	TIMESTAMP_24HOUR_START,
	TIMESTAMP_24HOUR_DELTA,
	TIMESTAMP_ISO8601,
	TIMESTAMP_EPOCH,
	TIMESTAMP_EPOCH_USEC,
	TIMESTAMP_END
};

enum {
	ALERT_NONE = 0,
	ALERT_BELL,
	ALERT_BLINK
};

enum {
	AUTO_CONNECT_DIRECT = 0,
	AUTO_CONNECT_NEW,
	AUTO_CONNECT_LATEST
};

struct tio_option {
	const char *target;
	char target_buf[256];
	int baudrate;
	int databits;
	int flow;
	int stopbits;
	int parity;
	int output_delay;
	int output_line_delay;
	int dtr_pulse_duration;
	int rts_pulse_duration;
	int cts_pulse_duration;
	int dsr_pulse_duration;
	int dcd_pulse_duration;
	int ri_pulse_duration;
	bool no_reconnect;
	int auto_connect;
	bool log;
	bool log_append;
	char *log_filename;
	char *log_directory;
	bool log_strip;
	bool local_echo;
	int timestamp;
	int timestamp_saved;
	int timestamp_timeout;
	char *socket_spec;
	int color; /* -1 none, 256 bold, 0..255 xterm256 */
	int input_mode;
	int output_mode;
	int hex_n_value;
	unsigned char prefix_code;
	char prefix_key;
	bool mute;
	bool rs485;
	unsigned int rs485_config_flags;
	int rs485_delay_rts_before_send;
	int rs485_delay_rts_after_send;
	int alert;
	bool list_devices;
	bool complete_profiles;
	char *exclude_devices;
	char *exclude_drivers;
	char *exclude_tids;
	char *exec_cmd;
	/* Character mapping flags (upstream tio 3.9). */
	bool map_i_nl_cr;
	bool map_i_cr_nl;
	bool map_ign_cr;
	bool map_i_ff_escc;
	bool map_i_nl_crnl;
	bool map_i_cr_crnl;
	bool map_o_cr_nl;
	bool map_o_nl_crnl;
	bool map_o_del_bs;
	bool map_o_ltu;
	bool map_o_nulbrk;
	bool map_i_msb2lsb;
	bool map_o_ign_cr;
};

struct tio_state {
	struct tio_option opt;
	volatile sig_atomic_t stop;
	int tty_fd;
	int sock_listen_fd;
	int sock_client_fd;
	bool stdin_is_tty;
	bool term_saved;
	struct termios term_orig;
	bool tty_term_saved;
	struct termios tty_term_orig;
	bool print_tainted;
	char ansi_format[32];
	FILE *log_fp;
	char log_active_path[512];
	char log_strip_prev;
	bool log_strip_esc;
	bool ts_first;
	struct timeval ts_start;
	struct timeval ts_prev;
	unsigned long long tx_bytes;
	unsigned long long rx_bytes;
	int hex_n_col;
	bool ts_need_prefix;
	struct timeval last_rx_tv;
	bool has_last_rx;
	bool rs485_written;
#ifdef __linux__
	struct serial_rs485 rs485_saved;
#endif
	char *owned_strs[64];
	size_t nowned;
};

static struct tio_state g_tio;

/* Helper to track heap strings so exit cleans up neatly. */
static char *tio_own_strdup(const char *s)
{
	char *dup = xstrdup(s);
	if (g_tio.nowned < 64)
		g_tio.owned_strs[g_tio.nowned++] = dup;
	return dup;
}

static void tio_free_owned(void)
{
	size_t i;
	for (i = 0; i < g_tio.nowned; i++)
		free(g_tio.owned_strs[i]);
	g_tio.nowned = 0;
}

/* ---- ANSI formatted messaging (matching upstream print.c) ---- */

static void tio_init_ansi(void)
{
	if (g_tio.opt.color < 0)
		g_tio.ansi_format[0] = '\0';
	else if (g_tio.opt.color == 256)
		snprintf(g_tio.ansi_format, sizeof(g_tio.ansi_format), "\033[1m");
	else
		snprintf(g_tio.ansi_format, sizeof(g_tio.ansi_format),
			 "\033[1;38;5;%dm", g_tio.opt.color);
}

static void tio_msg(const char *fmt, ...)
{
	va_list ap;
	if (g_tio.opt.mute)
		return;
	if (g_tio.print_tainted) {
		fputs("\r\n", stdout);
		g_tio.print_tainted = false;
	}
	if (g_tio.ansi_format[0])
		fputs(g_tio.ansi_format, stdout);
	fputs("[", stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fputs("]", stdout);
	if (g_tio.ansi_format[0])
		fputs("\033[0m", stdout);
	fputs("\r\n", stdout);
	fflush(stdout);
}

static void tio_warn(const char *fmt, ...)
{
	va_list ap;
	if (g_tio.print_tainted) {
		fputs("\r\n", stdout);
		g_tio.print_tainted = false;
	}
	fputs("Warning: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputs("\r\n", stderr);
	fflush(stderr);
}

static void tio_err(const char *fmt, ...)
{
	va_list ap;
	fputs("Error: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	fflush(stderr);
}

static const char *tio_flow_str(int f)
{
	switch (f) {
	case FLOW_HARD: return "hard";
	case FLOW_SOFT: return "soft";
	default:        return "none";
	}
}

static const char *tio_parity_str(int p)
{
	switch (p) {
	case PARITY_ODD:   return "odd";
	case PARITY_EVEN:  return "even";
	case PARITY_MARK:  return "mark";
	case PARITY_SPACE: return "space";
	default:           return "none";
	}
}

static const char *tio_input_mode_str(int m)
{
	switch (m) {
	case INPUT_MODE_HEX:  return "hex";
	case INPUT_MODE_LINE: return "line";
	default:              return "normal";
	}
}

static const char *tio_output_mode_str(int m)
{
	switch (m) {
	case OUTPUT_MODE_HEX:   return "hex";
	case OUTPUT_MODE_HEX_N: return "hexN";
	default:                return "normal";
	}
}

static const char *tio_ts_str(int t)
{
	switch (t) {
	case TIMESTAMP_24HOUR:       return "24hour";
	case TIMESTAMP_24HOUR_START: return "24hour-start";
	case TIMESTAMP_24HOUR_DELTA: return "24hour-delta";
	case TIMESTAMP_ISO8601:      return "iso8601";
	case TIMESTAMP_EPOCH:        return "epoch";
	case TIMESTAMP_EPOCH_USEC:   return "epoch-usec";
	default:                     return "none";
	}
}

static const char *tio_alert_str(int a)
{
	switch (a) {
	case ALERT_BELL:  return "bell";
	case ALERT_BLINK: return "blink";
	default:          return "none";
	}
}

static const char *tio_autoconn_str(int a)
{
	switch (a) {
	case AUTO_CONNECT_NEW:    return "new";
	case AUTO_CONNECT_LATEST: return "latest";
	default:                  return "direct";
	}
}

/* ---- Alerts (upstream alert.c) ---- */

static void tio_alert_blink(void)
{
	fputs("\033[?5h", stdout);
	fflush(stdout);
	usleep(200000);
	fputs("\033[?5l", stdout);
	fflush(stdout);
}

static void tio_alert_bell(void)
{
	putchar('\a');
	fflush(stdout);
}

static void tio_alert_connect(void)
{
	if (g_tio.opt.alert == ALERT_BELL) tio_alert_bell();
	else if (g_tio.opt.alert == ALERT_BLINK) tio_alert_blink();
}

static void tio_alert_disconnect(void)
{
	if (g_tio.opt.alert == ALERT_BELL) {
		tio_alert_bell();
		usleep(200000);
		tio_alert_bell();
	} else if (g_tio.opt.alert == ALERT_BLINK) {
		tio_alert_blink();
		usleep(200000);
		tio_alert_blink();
	}
}

/* ---- Timestamps (upstream timestamp.c) ---- */

static const char *tio_timestamp_now(void)
{
	static char buf[TIO_TIME_STR_MAX];
	struct timeval tv_now, tv;
	struct tm *tm;
	size_t len = 0;

	gettimeofday(&tv_now, NULL);
	if (g_tio.ts_first) {
		g_tio.ts_start = tv_now;
		g_tio.ts_prev = tv_now;
		g_tio.ts_first = false;
	}
	switch (g_tio.opt.timestamp) {
	case TIMESTAMP_NONE:
	case TIMESTAMP_24HOUR:
		tv = tv_now;
		tm = localtime(&tv.tv_sec);
		len = tm ? strftime(buf, sizeof(buf), "%H:%M:%S", tm) : 0;
		break;
	case TIMESTAMP_24HOUR_START:
		timersub(&tv_now, &g_tio.ts_start, &tv);
		tm = gmtime(&tv.tv_sec);
		len = tm ? strftime(buf, sizeof(buf), "%H:%M:%S", tm) : 0;
		break;
	case TIMESTAMP_24HOUR_DELTA:
		timersub(&tv_now, &g_tio.ts_prev, &tv);
		tm = gmtime(&tv.tv_sec);
		len = tm ? strftime(buf, sizeof(buf), "%H:%M:%S", tm) : 0;
		break;
	case TIMESTAMP_ISO8601:
		tv = tv_now;
		tm = localtime(&tv.tv_sec);
		len = tm ? strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", tm) : 0;
		break;
	case TIMESTAMP_EPOCH:
	case TIMESTAMP_EPOCH_USEC:
		tv = tv_now;
		len = (size_t)snprintf(buf, sizeof(buf), "%lld", (long long)tv.tv_sec);
		break;
	default:
		return NULL;
	}
	if (len > 0 && len < sizeof(buf)) {
		if (g_tio.opt.timestamp == TIMESTAMP_EPOCH_USEC)
			snprintf(buf + len, sizeof(buf) - len, ".%06ld", (long)tv.tv_usec);
		else
			snprintf(buf + len, sizeof(buf) - len, ".%03ld", (long)(tv.tv_usec / 1000));
	}
	g_tio.ts_prev = tv_now;
	return buf;
}

/* ---- Logging (upstream log.c) ---- */

static bool tio_log_strip_char(unsigned char c)
{
	bool strip = false;
	if (c == 0x0a) {
		g_tio.log_strip_esc = false;
	} else if (c == 0x1b) {
		strip = true;
	} else if (c == 0x5b && g_tio.log_strip_prev == 0x1b) {
		g_tio.log_strip_esc = true;
		strip = true;
	} else if (c <= 0x1f) {
		strip = true;
	} else if (g_tio.log_strip_esc && c >= 0x20 && c <= 0x3f) {
		strip = true;
	} else if (g_tio.log_strip_esc && c >= 0x30 && c <= 0x7e) {
		g_tio.log_strip_esc = false;
		strip = true;
	}
	g_tio.log_strip_prev = (char)c;
	return strip;
}

static int tio_log_open(void)
{
	if (g_tio.log_fp)
		return 0;
	if (g_tio.opt.log_filename && g_tio.opt.log_filename[0]) {
		snprintf(g_tio.log_active_path, sizeof(g_tio.log_active_path),
			 "%s", g_tio.opt.log_filename);
	} else {
		char tmp_target[256], dt[40];
		struct timeval tv;
		struct tm *tm;
		const char *base;
		snprintf(tmp_target, sizeof(tmp_target), "%s",
			 (g_tio.opt.auto_connect == AUTO_CONNECT_DIRECT && g_tio.opt.target && g_tio.opt.target[0])
			 ? g_tio.opt.target : tio_autoconn_str(g_tio.opt.auto_connect));
		base = bb_basename(tmp_target);
		gettimeofday(&tv, NULL);
		tm = localtime(&tv.tv_sec);
		if (tm) strftime(dt, sizeof(dt), "%Y-%m-%dT%H:%M:%S", tm);
		else dt[0] = '0', dt[1] = '\0';
		if (g_tio.opt.log_directory && g_tio.opt.log_directory[0]) {
			struct stat st;
			if (stat(g_tio.opt.log_directory, &st) != 0 || !S_ISDIR(st.st_mode)) {
				tio_err("Log directory not found: %s", g_tio.opt.log_directory);
				return -1;
			}
			snprintf(g_tio.log_active_path, sizeof(g_tio.log_active_path),
				 "%s/tio_%s_%s.log", g_tio.opt.log_directory, base, dt);
		} else {
			snprintf(g_tio.log_active_path, sizeof(g_tio.log_active_path),
				 "tio_%s_%s.log", base, dt);
		}
	}
	g_tio.log_fp = fopen(g_tio.log_active_path, g_tio.opt.log_append ? "a+" : "w+");
	if (!g_tio.log_fp) {
		tio_warn("Could not open log file %s (%s)", g_tio.log_active_path, strerror(errno));
		return -1;
	}
	setvbuf(g_tio.log_fp, NULL, _IOLBF, BUFSIZ);
	return 0;
}

static void tio_log_close(void)
{
	if (g_tio.log_fp) {
		fclose(g_tio.log_fp);
		g_tio.log_fp = NULL;
		tio_msg("Saved log to file %s", g_tio.log_active_path);
	}
}

static void tio_log_write_byte(unsigned char c)
{
	if (!g_tio.log_fp)
		return;
	if (g_tio.opt.output_mode == OUTPUT_MODE_HEX ||
	    g_tio.opt.output_mode == OUTPUT_MODE_HEX_N) {
		fprintf(g_tio.log_fp, "%02x ", c);
	} else if (!g_tio.opt.log_strip || !tio_log_strip_char(c)) {
		fputc(c, g_tio.log_fp);
	}
}

static void tio_log_write_str(const char *s)
{
	if (g_tio.log_fp && s)
		fputs(s, g_tio.log_fp);
}

/* ---- Option parsers (upstream options.c) ---- */

static int tio_parse_int(const char *s, int *out, const char *desc, int minv, int maxv)
{
	char *end = NULL;
	long v;
	if (!s || !*s) {
		tio_err("Invalid %s '%s'", desc, s ? s : "");
		return -1;
	}
	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || !end || *end != '\0' || v < minv || v > maxv) {
		tio_err("Invalid %s '%s' (expected %d..%d)", desc, s, minv, maxv);
		return -1;
	}
	*out = (int)v;
	return 0;
}

static int tio_parse_flow(const char *s, int *out)
{
	if (strcmp(s, "none") == 0) *out = FLOW_NONE;
	else if (strcmp(s, "hard") == 0) *out = FLOW_HARD;
	else if (strcmp(s, "soft") == 0) *out = FLOW_SOFT;
	else { tio_err("Invalid flow control '%s'", s); return -1; }
	return 0;
}

static int tio_parse_parity(const char *s, int *out)
{
	if (strcmp(s, "none") == 0) *out = PARITY_NONE;
	else if (strcmp(s, "odd") == 0) *out = PARITY_ODD;
	else if (strcmp(s, "even") == 0) *out = PARITY_EVEN;
	else if (strcmp(s, "mark") == 0) *out = PARITY_MARK;
	else if (strcmp(s, "space") == 0) *out = PARITY_SPACE;
	else { tio_err("Invalid parity '%s'", s); return -1; }
	return 0;
}

static int tio_parse_input_mode(const char *s, int *out)
{
	if (strcmp(s, "normal") == 0) *out = INPUT_MODE_NORMAL;
	else if (strcmp(s, "hex") == 0) *out = INPUT_MODE_HEX;
	else if (strcmp(s, "line") == 0) *out = INPUT_MODE_LINE;
	else { tio_err("Invalid input mode '%s'", s); return -1; }
	return 0;
}

static int tio_parse_output_mode(const char *s, int *out, int *hex_n)
{
	if (strcmp(s, "normal") == 0) {
		*out = OUTPUT_MODE_NORMAL;
	} else if (strcmp(s, "hex") == 0) {
		*out = OUTPUT_MODE_HEX;
	} else if (strncmp(s, "hex", 3) == 0 && s[3] != '\0') {
		int n = 0;
		if (tio_parse_int(s + 3, &n, "hexN width", 1, TIO_HEX_N_MAX) != 0)
			return -1;
		*out = OUTPUT_MODE_HEX_N;
		*hex_n = n;
	} else {
		tio_err("Invalid output mode '%s'", s);
		return -1;
	}
	return 0;
}

static int tio_parse_timestamp(const char *s, int *out)
{
	if (strcmp(s, "24hour") == 0) *out = TIMESTAMP_24HOUR;
	else if (strcmp(s, "24hour-start") == 0) *out = TIMESTAMP_24HOUR_START;
	else if (strcmp(s, "24hour-delta") == 0) *out = TIMESTAMP_24HOUR_DELTA;
	else if (strcmp(s, "iso8601") == 0) *out = TIMESTAMP_ISO8601;
	else if (strcmp(s, "epoch") == 0) *out = TIMESTAMP_EPOCH;
	else if (strcmp(s, "epoch-usec") == 0) *out = TIMESTAMP_EPOCH_USEC;
	else { tio_err("Invalid timestamp format '%s'", s); return -1; }
	return 0;
}

static int tio_parse_alert(const char *s, int *out)
{
	if (strcmp(s, "none") == 0) *out = ALERT_NONE;
	else if (strcmp(s, "bell") == 0) *out = ALERT_BELL;
	else if (strcmp(s, "blink") == 0) *out = ALERT_BLINK;
	else { tio_err("Invalid alert '%s'", s); return -1; }
	return 0;
}

static int tio_parse_autoconnect(const char *s, int *out)
{
	if (strcmp(s, "direct") == 0) *out = AUTO_CONNECT_DIRECT;
	else if (strcmp(s, "new") == 0) *out = AUTO_CONNECT_NEW;
	else if (strcmp(s, "latest") == 0) *out = AUTO_CONNECT_LATEST;
	else { tio_err("Invalid auto-connect strategy '%s'", s); return -1; }
	return 0;
}

static int tio_parse_color(const char *s, int *out, bool *exited)
{
	if (strcmp(s, "list") == 0) {
		int i;
		printf("Available color codes:\n");
		for (i = 0; i <= 255; i++)
			printf(" \033[1;38;5;%dmThis is color code %d\033[0m\n", i, i);
		*exited = true;
		return 0;
	}
	if (strcmp(s, "none") == 0) { *out = -1; return 0; }
	if (strcmp(s, "bold") == 0) { *out = 256; return 0; }
	return tio_parse_int(s, out, "color code", 0, 255);
}

static int tio_parse_mappings(const char *map)
{
	char *buf, *tok, *save = NULL;
	if (!map) return 0;
	buf = xstrdup(map);
	for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		if (strcmp(tok, "INLCR") == 0)        g_tio.opt.map_i_nl_cr = true;
		else if (strcmp(tok, "IGNCR") == 0)   g_tio.opt.map_ign_cr = true;
		else if (strcmp(tok, "ICRNL") == 0)   g_tio.opt.map_i_cr_nl = true;
		else if (strcmp(tok, "OCRNL") == 0)   g_tio.opt.map_o_cr_nl = true;
		else if (strcmp(tok, "ODELBS") == 0)  g_tio.opt.map_o_del_bs = true;
		else if (strcmp(tok, "IFFESCC") == 0) g_tio.opt.map_i_ff_escc = true;
		else if (strcmp(tok, "INLCRNL") == 0) g_tio.opt.map_i_nl_crnl = true;
		else if (strcmp(tok, "ICRCRNL") == 0) g_tio.opt.map_i_cr_crnl = true;
		else if (strcmp(tok, "ONLCRNL") == 0) g_tio.opt.map_o_nl_crnl = true;
		else if (strcmp(tok, "OLTU") == 0)    g_tio.opt.map_o_ltu = true;
		else if (strcmp(tok, "ONULBRK") == 0) g_tio.opt.map_o_nulbrk = true;
		else if (strcmp(tok, "OIGNCR") == 0)  g_tio.opt.map_o_ign_cr = true;
		else if (strcmp(tok, "IMSB2LSB") == 0)g_tio.opt.map_i_msb2lsb = true;
		else {
			tio_err("Unknown mapping flag %s", tok);
			free(buf);
			return -1;
		}
	}
	free(buf);
	return 0;
}

static int tio_parse_pulse_duration(const char *arg)
{
	char *buf, *tok, *save = NULL;
	buf = xstrdup(arg);
	for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		char *eq = strchr(tok, '=');
		int val = 0;
		if (!eq) {
			tio_err("Invalid line-pulse-duration '%s'", tok);
			free(buf);
			return -1;
		}
		*eq = '\0';
		if (tio_parse_int(eq + 1, &val, "pulse duration (ms)", 0, 60000) != 0) {
			free(buf);
			return -1;
		}
		if (strcasecmp(tok, "DTR") == 0)      g_tio.opt.dtr_pulse_duration = val;
		else if (strcasecmp(tok, "RTS") == 0) g_tio.opt.rts_pulse_duration = val;
		else if (strcasecmp(tok, "CTS") == 0) g_tio.opt.cts_pulse_duration = val;
		else if (strcasecmp(tok, "DSR") == 0) g_tio.opt.dsr_pulse_duration = val;
		else if (strcasecmp(tok, "DCD") == 0) g_tio.opt.dcd_pulse_duration = val;
		else if (strcasecmp(tok, "RI") == 0)  g_tio.opt.ri_pulse_duration = val;
		else {
			tio_err("Unknown serial line '%s'", tok);
			free(buf);
			return -1;
		}
	}
	free(buf);
	return 0;
}

static int tio_parse_rs485_config(const char *arg)
{
#ifdef __linux__
	char *buf, *tok, *save = NULL;
	buf = xstrdup(arg);
	for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		char *eq = strchr(tok, '=');
		if (eq) {
			*eq = '\0';
			if (strcmp(tok, "RTS_ON_SEND") == 0) {
				if (strcmp(eq + 1, "high") == 0)
					g_tio.opt.rs485_config_flags |= SER_RS485_RTS_ON_SEND;
				else
					g_tio.opt.rs485_config_flags &= ~SER_RS485_RTS_ON_SEND;
			} else if (strcmp(tok, "RTS_AFTER_SEND") == 0) {
				if (strcmp(eq + 1, "high") == 0)
					g_tio.opt.rs485_config_flags |= SER_RS485_RTS_AFTER_SEND;
				else
					g_tio.opt.rs485_config_flags &= ~SER_RS485_RTS_AFTER_SEND;
			} else if (strcmp(tok, "RTS_DELAY_BEFORE_SEND") == 0) {
				g_tio.opt.rs485_delay_rts_before_send = atoi(eq + 1);
			} else if (strcmp(tok, "RTS_DELAY_AFTER_SEND") == 0) {
				g_tio.opt.rs485_delay_rts_after_send = atoi(eq + 1);
			} else {
				tio_err("Unknown RS-485 option '%s'", tok);
				free(buf);
				return -1;
			}
		} else if (strcmp(tok, "RX_DURING_TX") == 0) {
			g_tio.opt.rs485_config_flags |= SER_RS485_RX_DURING_TX;
		} else {
			tio_err("Unknown RS-485 option '%s'", tok);
			free(buf);
			return -1;
		}
	}
	free(buf);
	return 0;
#else
	(void)arg;
	tio_err("RS-485 mode is not supported on this system");
	return -1;
#endif
}

/* ---- Config file / profile loader (pure C replacement for glib GKeyFile) ---- */

static char *tio_trim(char *s)
{
	size_t n;
	while (*s == ' ' || *s == '\t') s++;
	n = strlen(s);
	while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t'))
		s[--n] = '\0';
	return s;
}

static bool tio_find_config_file(char *out, size_t outsz)
{
	const char *xdg = getenv("XDG_CONFIG_HOME");
	const char *home = getenv("HOME");
	struct stat st;
	if (xdg && xdg[0]) {
		snprintf(out, outsz, "%s/tio/config", xdg);
		if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
	}
	if (home && home[0]) {
		snprintf(out, outsz, "%s/.config/tio/config", home);
		if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
		snprintf(out, outsz, "%s/.tiorc", home);
		if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
	}
	snprintf(out, outsz, "/etc/tio/config");
	return (stat(out, &st) == 0 && S_ISREG(st.st_mode));
}

static size_t tio_list_profiles(char names[][64], size_t max_names)
{
	char cfg[512], line[512];
	FILE *fp;
	size_t count = 0;

	if (!tio_find_config_file(cfg, sizeof(cfg)))
		return 0;
	fp = fopen(cfg, "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp) && count < max_names) {
		char *s = tio_trim(line);
		if (*s == '[') {
			char *rb = strchr(s + 1, ']');
			if (rb) {
				*rb = '\0';
				if (strcmp(s + 1, "default") != 0 && s[1] != '\0')
					snprintf(names[count++], 64, "%s", s + 1);
			}
		}
	}
	fclose(fp);
	return count;
}

static bool tio_apply_profile_kv(const char *key, const char *val)
{
	bool dummy = false;
	if (strcmp(key, "device") == 0 || strcmp(key, "tty") == 0) {
		snprintf(g_tio.opt.target_buf, sizeof(g_tio.opt.target_buf), "%s", val);
		g_tio.opt.target = g_tio.opt.target_buf;
	} else if (strcmp(key, "baudrate") == 0) {
		tio_parse_int(val, &g_tio.opt.baudrate, "baudrate", 0, 10000000);
	} else if (strcmp(key, "databits") == 0) {
		tio_parse_int(val, &g_tio.opt.databits, "databits", 5, 8);
	} else if (strcmp(key, "flow") == 0) {
		tio_parse_flow(val, &g_tio.opt.flow);
	} else if (strcmp(key, "stopbits") == 0) {
		tio_parse_int(val, &g_tio.opt.stopbits, "stopbits", 1, 2);
	} else if (strcmp(key, "parity") == 0) {
		tio_parse_parity(val, &g_tio.opt.parity);
	} else if (strcmp(key, "output-delay") == 0) {
		tio_parse_int(val, &g_tio.opt.output_delay, "output-delay", 0, 60000);
	} else if (strcmp(key, "output-line-delay") == 0) {
		tio_parse_int(val, &g_tio.opt.output_line_delay, "output-line-delay", 0, 60000);
	} else if (strcmp(key, "no-reconnect") == 0) {
		g_tio.opt.no_reconnect = (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
	} else if (strcmp(key, "local-echo") == 0) {
		g_tio.opt.local_echo = (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
	} else if (strcmp(key, "timestamp") == 0) {
		if (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0)
			g_tio.opt.timestamp = TIMESTAMP_24HOUR;
	} else if (strcmp(key, "timestamp-format") == 0) {
		tio_parse_timestamp(val, &g_tio.opt.timestamp);
	} else if (strcmp(key, "log") == 0) {
		g_tio.opt.log = (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
	} else if (strcmp(key, "log-file") == 0) {
		g_tio.opt.log_filename = tio_own_strdup(val);
	} else if (strcmp(key, "log-directory") == 0) {
		g_tio.opt.log_directory = tio_own_strdup(val);
	} else if (strcmp(key, "log-append") == 0) {
		g_tio.opt.log_append = (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
	} else if (strcmp(key, "log-strip") == 0) {
		g_tio.opt.log_strip = (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
	} else if (strcmp(key, "map") == 0) {
		tio_parse_mappings(val);
	} else if (strcmp(key, "color") == 0) {
		tio_parse_color(val, &g_tio.opt.color, &dummy);
	} else if (strcmp(key, "socket") == 0) {
		g_tio.opt.socket_spec = tio_own_strdup(val);
	} else if (strcmp(key, "alert") == 0) {
		tio_parse_alert(val, &g_tio.opt.alert);
	} else if (strcmp(key, "mute") == 0) {
		g_tio.opt.mute = (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
	} else if (strcmp(key, "input-mode") == 0) {
		tio_parse_input_mode(val, &g_tio.opt.input_mode);
	} else if (strcmp(key, "output-mode") == 0) {
		tio_parse_output_mode(val, &g_tio.opt.output_mode, &g_tio.opt.hex_n_value);
	} else if (strcmp(key, "rs-485") == 0) {
		g_tio.opt.rs485 = (strcmp(val, "enable") == 0 || strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
	} else if (strcmp(key, "rs-485-config") == 0) {
		tio_parse_rs485_config(val);
	} else if (strcmp(key, "prefix-ctrl-key") == 0 && val[0]) {
		char k = (char)tolower((unsigned char)val[0]);
		if (k >= 'a' && k <= 'z') {
			g_tio.opt.prefix_key = k;
			g_tio.opt.prefix_code = (unsigned char)(k - 'a' + 1);
		}
	} else {
		return false;
	}
	return true;
}

static bool tio_load_profile(const char *section)
{
	char cfg[512], line[512];
	FILE *fp;
	bool in_sec = false, matched = false;

	if (!tio_find_config_file(cfg, sizeof(cfg)))
		return false;
	fp = fopen(cfg, "r");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp)) {
		char *s = tio_trim(line);
		char *eq;
		if (*s == '\0' || *s == '#' || *s == ';')
			continue;
		if (*s == '[') {
			char *rb = strchr(s + 1, ']');
			if (rb) {
				*rb = '\0';
				in_sec = (strcmp(s + 1, section) == 0);
				if (in_sec) matched = true;
			}
			continue;
		}
		if (!in_sec)
			continue;
		eq = strchr(s, '=');
		if (!eq)
			continue;
		*eq = '\0';
		tio_apply_profile_kv(tio_trim(s), tio_trim(eq + 1));
	}
	fclose(fp);
	return matched;
}

/* ---- Serial device discovery & listing ---- */

struct tio_dev_info {
	char path[128];
	char driver[64];
	time_t mtime;
};

static bool tio_is_serial_name(const char *name)
{
	static const char *const prefixes[] = {
		"ttyUSB", "ttyACM", "ttyAMA", "ttyGS", "ttySAC", "ttyMSM",
		"ttyHS", "ttyO", "ttyS", "rfcomm", NULL
	};
	int i;
	for (i = 0; prefixes[i]; i++) {
		size_t pl = strlen(prefixes[i]);
		if (strncmp(name, prefixes[i], pl) == 0 && isdigit((unsigned char)name[pl]))
			return true;
	}
	return false;
}

static void tio_read_driver_name(const char *devname, char *out, size_t outsz)
{
	char linkpath[320], resolved[256];
	ssize_t n;
	out[0] = '\0';
	snprintf(linkpath, sizeof(linkpath), "/sys/class/tty/%.*s/device/driver", 255, devname);
	n = readlink(linkpath, resolved, sizeof(resolved) - 1);
	if (n > 0) {
		char *b;
		resolved[n] = '\0';
		b = strrchr(resolved, '/');
		snprintf(out, outsz, "%.*s", (int)(outsz - 1), b ? b + 1 : resolved);
	}
}

static size_t tio_scan_devices(struct tio_dev_info *devs, size_t max_devs)
{
	DIR *dir = opendir("/dev");
	struct dirent *de;
	size_t n = 0;
	if (!dir)
		return 0;
	while ((de = readdir(dir)) != NULL && n < max_devs) {
		char full[300], drv[64];
		struct stat st;
		if (!tio_is_serial_name(de->d_name))
			continue;
		snprintf(full, sizeof(full), "/dev/%.*s", 255, de->d_name);
		if (stat(full, &st) != 0 || !S_ISCHR(st.st_mode))
			continue;
		tio_read_driver_name(de->d_name, drv, sizeof(drv));
		if (g_tio.opt.exclude_devices && fnmatch(g_tio.opt.exclude_devices, full, 0) == 0)
			continue;
		if (g_tio.opt.exclude_drivers && drv[0] &&
		    fnmatch(g_tio.opt.exclude_drivers, drv, 0) == 0)
			continue;
		snprintf(devs[n].path, sizeof(devs[n].path), "%.*s", (int)(sizeof(devs[n].path) - 1), full);
		snprintf(devs[n].driver, sizeof(devs[n].driver), "%.*s", (int)(sizeof(devs[n].driver) - 1), drv);
		devs[n].mtime = st.st_mtime;
		n++;
	}
	closedir(dir);
	return n;
}

static void tio_print_device_list(void)
{
	struct tio_dev_info devs[TIO_MAX_DEV_LIST];
	char profiles[TIO_MAX_PROFILES][64];
	size_t nd = tio_scan_devices(devs, TIO_MAX_DEV_LIST);
	size_t np = tio_list_profiles(profiles, TIO_MAX_PROFILES);
	DIR *byid;
	size_t i;

	printf("Device               Driver               Description\n");
	printf("-------------------- -------------------- ------------------------------\n");
	for (i = 0; i < nd; i++) {
		printf("%-20s %-20s serial device\n",
		       devs[i].path, devs[i].driver[0] ? devs[i].driver : "-");
	}
	byid = opendir("/dev/serial/by-id");
	if (byid) {
		struct dirent *de;
		printf("\nBy-ID symlinks:\n");
		while ((de = readdir(byid)) != NULL) {
			char lp[300], tgt[256];
			ssize_t rl;
			if (de->d_name[0] == '.') continue;
			snprintf(lp, sizeof(lp), "/dev/serial/by-id/%s", de->d_name);
			rl = readlink(lp, tgt, sizeof(tgt) - 1);
			if (rl > 0) tgt[rl] = '\0';
			else tgt[0] = '\0';
			printf("  %s -> %s\n", lp, tgt);
		}
		closedir(byid);
	}
	if (np > 0) {
		printf("\nProfiles:\n");
		for (i = 0; i < np; i++)
			printf("  %s\n", profiles[i]);
	}
}

/* ---- RS-485 mode (upstream rs485.c) ---- */

static int tio_rs485_enable(int fd)
{
#ifdef __linux__
	struct serial_rs485 cfg;
	memset(&cfg, 0, sizeof(cfg));
	if (ioctl(fd, TIOCGRS485, &g_tio.rs485_saved) < 0)
		memset(&g_tio.rs485_saved, 0, sizeof(g_tio.rs485_saved));
	cfg.flags = SER_RS485_ENABLED | g_tio.opt.rs485_config_flags;
	cfg.delay_rts_before_send = (g_tio.opt.rs485_delay_rts_before_send >= 0)
		? (unsigned int)g_tio.opt.rs485_delay_rts_before_send
		: g_tio.rs485_saved.delay_rts_before_send;
	cfg.delay_rts_after_send = (g_tio.opt.rs485_delay_rts_after_send >= 0)
		? (unsigned int)g_tio.opt.rs485_delay_rts_after_send
		: g_tio.rs485_saved.delay_rts_after_send;
	if (ioctl(fd, TIOCSRS485, &cfg) < 0) {
		tio_warn("RS-485 mode is not supported by your device (%s)", strerror(errno));
		return -1;
	}
	g_tio.rs485_written = true;
	return 0;
#else
	(void)fd;
	return -1;
#endif
}

static void tio_rs485_restore(int fd)
{
#ifdef __linux__
	if (g_tio.rs485_written && fd >= 0) {
		(void)ioctl(fd, TIOCSRS485, &g_tio.rs485_saved);
		g_tio.rs485_written = false;
	}
#else
	(void)fd;
#endif
}

/* ---- Baud rate + termios configuration ---- */

static speed_t tio_baud_to_speed(int baud)
{
	switch (baud) {
	case 0:      return B0;
	case 50:     return B50;
	case 75:     return B75;
	case 110:    return B110;
	case 134:    return B134;
	case 150:    return B150;
	case 200:    return B200;
	case 300:    return B300;
	case 600:    return B600;
	case 1200:   return B1200;
	case 1800:   return B1800;
	case 2400:   return B2400;
	case 4800:   return B4800;
	case 9600:   return B9600;
	case 19200:  return B19200;
	case 38400:  return B38400;
	case 57600:  return B57600;
	case 115200: return B115200;
	case 230400: return B230400;
#ifdef B460800
	case 460800: return B460800;
#endif
#ifdef B500000
	case 500000: return B500000;
#endif
#ifdef B576000
	case 576000: return B576000;
#endif
#ifdef B921600
	case 921600: return B921600;
#endif
#ifdef B1000000
	case 1000000: return B1000000;
#endif
#ifdef B1152000
	case 1152000: return B1152000;
#endif
#ifdef B1500000
	case 1500000: return B1500000;
#endif
#ifdef B2000000
	case 2000000: return B2000000;
#endif
#ifdef B2500000
	case 2500000: return B2500000;
#endif
#ifdef B3000000
	case 3000000: return B3000000;
#endif
#ifdef B3500000
	case 3500000: return B3500000;
#endif
#ifdef B4000000
	case 4000000: return B4000000;
#endif
	default:     return (speed_t)-1;
	}
}

static int tio_setspeed_custom(int fd, int baudrate)
{
#ifdef TIO_HAVE_TERMIOS2
	struct tio_termios2 t2;
	if (ioctl(fd, TIO_TCGETS2, &t2) < 0)
		return -1;
	t2.c_cflag &= ~CBAUD;
	t2.c_cflag |= TIO_BOTHER;
	t2.c_ispeed = (unsigned int)baudrate;
	t2.c_ospeed = (unsigned int)baudrate;
	return ioctl(fd, TIO_TCSETS2, &t2);
#else
	(void)fd;
	(void)baudrate;
	errno = EINVAL;
	return -1;
#endif
}

static int tio_configure_tty(int fd)
{
	struct termios t;
	speed_t spd;

	if (tcgetattr(fd, &g_tio.tty_term_orig) < 0)
		return -1;
	g_tio.tty_term_saved = true;
	t = g_tio.tty_term_orig;

	cfmakeraw(&t);
	t.c_cflag |= (CLOCAL | CREAD);

	/* Data bits */
	t.c_cflag &= ~CSIZE;
	switch (g_tio.opt.databits) {
	case 5: t.c_cflag |= CS5; break;
	case 6: t.c_cflag |= CS6; break;
	case 7: t.c_cflag |= CS7; break;
	default: t.c_cflag |= CS8; break;
	}

	/* Stop bits */
	if (g_tio.opt.stopbits == 2) t.c_cflag |= CSTOPB;
	else t.c_cflag &= ~CSTOPB;

	/* Parity (incl. mark/space via CMSPAR when available) */
	t.c_cflag &= ~(PARENB | PARODD);
#ifdef CMSPAR
	t.c_cflag &= ~CMSPAR;
#endif
	switch (g_tio.opt.parity) {
	case PARITY_ODD:
		t.c_cflag |= (PARENB | PARODD);
		break;
	case PARITY_EVEN:
		t.c_cflag |= PARENB;
		break;
	case PARITY_MARK:
#ifdef CMSPAR
		t.c_cflag |= (PARENB | PARODD | CMSPAR);
#else
		tio_warn("Mark parity unsupported on this platform");
#endif
		break;
	case PARITY_SPACE:
#ifdef CMSPAR
		t.c_cflag |= (PARENB | CMSPAR);
#else
		tio_warn("Space parity unsupported on this platform");
#endif
		break;
	default:
		break;
	}

	/* Flow control */
	t.c_iflag &= ~(IXON | IXOFF | IXANY);
#ifdef CRTSCTS
	t.c_cflag &= ~CRTSCTS;
#endif
	if (g_tio.opt.flow == FLOW_SOFT) {
		t.c_iflag |= (IXON | IXOFF);
	} else if (g_tio.opt.flow == FLOW_HARD) {
#ifdef CRTSCTS
		t.c_cflag |= CRTSCTS;
#endif
	}

	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;

	spd = tio_baud_to_speed(g_tio.opt.baudrate);
	if (spd != (speed_t)-1) {
		cfsetispeed(&t, spd);
		cfsetospeed(&t, spd);
	}
	if (tcsetattr(fd, TCSANOW, &t) < 0)
		return -1;
	if (spd == (speed_t)-1 && tio_setspeed_custom(fd, g_tio.opt.baudrate) < 0) {
		tio_warn("Custom baud rate %d failed (%s)", g_tio.opt.baudrate, strerror(errno));
	}
	if (g_tio.opt.rs485)
		tio_rs485_enable(fd);
	return 0;
}

static void tio_restore_stdin(void)
{
	if (g_tio.term_saved) {
		tcsetattr(STDIN_FILENO, TCSANOW, &g_tio.term_orig);
		g_tio.term_saved = false;
	}
}

static void tio_set_raw_stdin(void)
{
	struct termios t;
	if (!isatty(STDIN_FILENO)) {
		g_tio.stdin_is_tty = false;
		return;
	}
	g_tio.stdin_is_tty = true;
	if (tcgetattr(STDIN_FILENO, &g_tio.term_orig) == 0) {
		g_tio.term_saved = true;
		t = g_tio.term_orig;
		cfmakeraw(&t);
		t.c_lflag &= ~ISIG;
		t.c_cc[VMIN] = 1;
		t.c_cc[VTIME] = 0;
		tcsetattr(STDIN_FILENO, TCSANOW, &t);
	}
}

/* ---- Sockets (-S unix:PATH | inet:PORT | inet6:PORT) ---- */

static int tio_parse_socket_port(const char *s, uint16_t *out)
{
	char *end = NULL;
	unsigned long v;

	if (!s || !*s)
		return -1;
	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535)
		return -1;
	*out = (uint16_t)v;
	return 0;
}

static int tio_socket_open(const char *spec)
{
	int fd = -1, yes = 1;
	if (!spec || !spec[0])
		return -1;

	if (strncmp(spec, "unix:", 5) == 0) {
		struct sockaddr_un addr;
		struct stat st;
		const char *path = spec + 5;

		if (!*path || strlen(path) >= sizeof(addr.sun_path)) {
			tio_err("Invalid unix socket path '%s'", path);
			return -1;
		}
		if (lstat(path, &st) == 0) {
			/* Never unlink a regular file or symlink the user did not
			 * identify as a stale socket. */
			if (!S_ISSOCK(st.st_mode)) {
				tio_err("Refusing to replace non-socket path %s", path);
				return -1;
			}
			if (unlink(path) < 0) {
				tio_err("Cannot remove stale unix socket %s: %s", path, strerror(errno));
				return -1;
			}
		} else if (errno != ENOENT) {
			tio_err("Cannot inspect unix socket %s: %s", path, strerror(errno));
			return -1;
		}
		fd = socket(AF_UNIX, SOCK_STREAM, 0);
		if (fd < 0) return -1;
		memset(&addr, 0, sizeof(addr));
		addr.sun_family = AF_UNIX;
		snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
		if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			tio_warn("Cannot bind unix socket %s: %s", path, strerror(errno));
			close(fd);
			return -1;
		}
		if (listen(fd, 1) < 0) {
			tio_warn("Cannot listen on unix socket %s: %s", path, strerror(errno));
			close(fd);
			unlink(path);
			return -1;
		}
		tio_msg("Listening on unix socket %s", path);
		return fd;
	}
	if (strncmp(spec, "inet:", 5) == 0) {
		struct sockaddr_in addr;
		uint16_t port;
		if (tio_parse_socket_port(spec + 5, &port) != 0) {
			tio_err("Invalid TCP port '%s' (use 1..65535)", spec + 5);
			return -1;
		}
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0) return -1;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
		memset(&addr, 0, sizeof(addr));
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		addr.sin_port = htons(port);
		if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 1) < 0) {
			tio_warn("Cannot bind inet socket port %u: %s", port, strerror(errno));
			close(fd);
			return -1;
		}
		tio_msg("Listening on TCP port %u", port);
		return fd;
	}
	if (strncmp(spec, "inet6:", 6) == 0) {
		struct sockaddr_in6 addr;
		uint16_t port;
		if (tio_parse_socket_port(spec + 6, &port) != 0) {
			tio_err("Invalid TCPv6 port '%s' (use 1..65535)", spec + 6);
			return -1;
		}
		fd = socket(AF_INET6, SOCK_STREAM, 0);
		if (fd < 0) return -1;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
		memset(&addr, 0, sizeof(addr));
		addr.sin6_family = AF_INET6;
		addr.sin6_addr = in6addr_loopback;
		addr.sin6_port = htons(port);
		if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 1) < 0) {
			tio_warn("Cannot bind inet6 socket port %u: %s", port, strerror(errno));
			close(fd);
			return -1;
		}
		tio_msg("Listening on TCPv6 port %u", port);
		return fd;
	}
	tio_err("Invalid socket specification '%s' (use unix:PATH, inet:PORT, or inet6:PORT)", spec);
	return -1;
}

static void tio_socket_broadcast(const void *buf, size_t len)
{
	const unsigned char *p = (const unsigned char *)buf;
	size_t off = 0;

	if (g_tio.sock_client_fd < 0 || len == 0)
		return;
	while (off < len) {
		ssize_t w = write(g_tio.sock_client_fd, p + off, len - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			/* EAGAIN or a dead client must not stall the serial loop. */
			break;
		}
		if (w == 0)
			break;
		off += (size_t)w;
	}
	if (off != len) {
		close(g_tio.sock_client_fd);
		g_tio.sock_client_fd = -1;
	}
}

/* ---- XMODEM-1K & YMODEM sender (upstream xymodem.c) ---- */

#define XY_SOH 0x01
#define XY_STX 0x02
#define XY_EOT 0x04
#define XY_ACK 0x06
#define XY_NAK 0x15
#define XY_CAN 0x18

struct xy_packet_1k {
	uint8_t type;
	uint8_t seq;
	uint8_t nseq;
	uint8_t data[1024];
	uint8_t crc_hi;
	uint8_t crc_lo;
} __attribute__((packed));

struct xy_packet_128 {
	uint8_t type;
	uint8_t seq;
	uint8_t nseq;
	uint8_t data[128];
	uint8_t crc_hi;
	uint8_t crc_lo;
} __attribute__((packed));

static uint16_t tio_crc16(const uint8_t *data, uint16_t size)
{
	uint16_t crc = 0, s;
	while (size-- > 0) {
		s = (uint16_t)(*data++ ^ (crc >> 8));
		s ^= (uint16_t)(s >> 4);
		crc = (uint16_t)((crc << 8) ^ s ^ (s << 5) ^ (s << 12));
	}
	return crc;
}

static int tio_xy_read_byte(int fd, uint8_t *out, int timeout_ms)
{
	struct pollfd pfd;
	pfd.fd = fd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLIN)) {
		ssize_t r = read(fd, out, 1);
		return (r == 1) ? 0 : -1;
	}
	return 1; /* timeout */
}

static int tio_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0) {
		ssize_t w = write(fd, p, len);
		if (w < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (w == 0) {
			errno = EIO;
			return -1;
		}
		p += w;
		len -= (size_t)w;
		g_tio.tx_bytes += (unsigned long long)w;
	}
	return 0;
}

static int tio_send_xmodem_1k(int sio, const char *path, bool ymodem)
{
	int f = open(path, O_RDONLY);
	struct stat st;
	uint8_t *data = NULL;
	uint8_t resp = 0;
	int retries = 0;
	size_t off = 0;
	uint8_t seq = 1;
	struct xy_packet_1k pkt;

	if (f < 0 || fstat(f, &st) != 0) {
		tio_warn("Cannot open '%s' (%s)", path, strerror(errno));
		if (f >= 0) close(f);
		return -1;
	}
	if (!S_ISREG(st.st_mode)) {
		tio_warn("Not a regular file: '%s'", path);
		close(f);
		return -1;
	}
	if (st.st_size > 0) {
		size_t total = (size_t)st.st_size;
		size_t got = 0;

		data = (uint8_t *)xmalloc(total);
		while (got < total) {
			ssize_t r = read(f, data + got, total - got);
			if (r < 0 && errno == EINTR)
				continue;
			if (r <= 0) {
				tio_warn("Read failed for '%s'", path);
				free(data);
				close(f);
				return -1;
			}
			got += (size_t)r;
		}
	}
	close(f);

	tio_msg("Waiting for receiver 'C' (%s: %s, %lld bytes)...",
		ymodem ? "YMODEM" : "XMODEM-1K", path, (long long)st.st_size);
	while (retries < 120) {
		int rc = tio_xy_read_byte(sio, &resp, 500);
		if (rc == 0) {
			if (resp == 'C') break;
			if (resp == XY_CAN) { free(data); return -1; }
		}
		retries++;
	}
	if (resp != 'C') {
		tio_warn("Receiver did not sync with 'C'");
		free(data);
		return -1;
	}

	if (ymodem) {
		struct xy_packet_128 hdr;
		char pcopy[256];
		const char *bname;
		size_t blen;
		uint16_t crc;
		memset(&hdr, 0, sizeof(hdr));
		hdr.type = XY_SOH;
		hdr.seq = 0;
		hdr.nseq = 0xff;
		snprintf(pcopy, sizeof(pcopy), "%s", path);
		bname = bb_basename(pcopy);
		blen = strlen(bname);
		if (blen > sizeof(hdr.data) - 16)
			blen = sizeof(hdr.data) - 16;
		memcpy(hdr.data, bname, blen);
		snprintf((char *)hdr.data + blen + 1, sizeof(hdr.data) - blen - 1,
			 "%lld", (long long)st.st_size);
		crc = tio_crc16(hdr.data, sizeof(hdr.data));
		hdr.crc_hi = (uint8_t)(crc >> 8);
		hdr.crc_lo = (uint8_t)crc;
		if (tio_write_all(sio, &hdr, sizeof(hdr)) != 0 ||
		    tio_xy_read_byte(sio, &resp, 5000) != 0 || resp != XY_ACK) {
			tio_warn("YMODEM header rejected");
			free(data);
			return -1;
		}
		(void)tio_xy_read_byte(sio, &resp, 5000); /* expect 'C' */
	}

	while (off < (size_t)st.st_size) {
		size_t chunk = (size_t)st.st_size - off;
		uint16_t crc;
		if (chunk > sizeof(pkt.data)) chunk = sizeof(pkt.data);
		pkt.type = XY_STX;
		pkt.seq = seq;
		pkt.nseq = (uint8_t)(0xff - seq);
		memcpy(pkt.data, data + off, chunk);
		if (chunk < sizeof(pkt.data))
			memset(pkt.data + chunk, 0x1a, sizeof(pkt.data) - chunk);
		crc = tio_crc16(pkt.data, sizeof(pkt.data));
		pkt.crc_hi = (uint8_t)(crc >> 8);
		pkt.crc_lo = (uint8_t)crc;

		for (retries = 0; retries < 10; retries++) {
			if (tio_write_all(sio, &pkt, sizeof(pkt)) != 0) {
				free(data);
				return -1;
			}
			if (tio_xy_read_byte(sio, &resp, 5000) == 0) {
				if (resp == XY_ACK) break;
				if (resp == XY_CAN) { free(data); return -1; }
			}
		}
		if (resp != XY_ACK) {
			tio_warn("Transfer aborted after retries");
			free(data);
			return -1;
		}
		off += chunk;
		seq++;
	}

	resp = XY_EOT;
	(void)tio_write_all(sio, &resp, 1);
	(void)tio_xy_read_byte(sio, &resp, 5000);

	if (ymodem) {
		struct xy_packet_128 endp;
		uint16_t crc;
		memset(&endp, 0, sizeof(endp));
		endp.type = XY_SOH;
		endp.seq = 0;
		endp.nseq = 0xff;
		crc = tio_crc16(endp.data, sizeof(endp.data));
		endp.crc_hi = (uint8_t)(crc >> 8);
		endp.crc_lo = (uint8_t)crc;
		(void)tio_write_all(sio, &endp, sizeof(endp));
		(void)tio_xy_read_byte(sio, &resp, 5000);
	}
	free(data);
	tio_msg("Transfer complete (%lld bytes)", (long long)st.st_size);
	return 0;
}

/* ---- Interactive prompt helper (temporarily cooked mode) ---- */

static bool tio_prompt_line(const char *prompt, char *out, size_t outsz)
{
	if (g_tio.term_saved)
		tcsetattr(STDIN_FILENO, TCSANOW, &g_tio.term_orig);
	fputs(prompt, stdout);
	fflush(stdout);
	if (!fgets(out, (int)outsz, stdin)) {
		tio_set_raw_stdin();
		return false;
	}
	tio_trim(out);
	tio_set_raw_stdin();
	return (out[0] != '\0');
}

/* ---- Character mapping helpers (upstream tty.c) ---- */

static unsigned char tio_reverse_bits(unsigned char b)
{
	b = (unsigned char)(((b & 0xf0) >> 4) | ((b & 0x0f) << 4));
	b = (unsigned char)(((b & 0xcc) >> 2) | ((b & 0x33) << 2));
	b = (unsigned char)(((b & 0xaa) >> 1) | ((b & 0x55) << 1));
	return b;
}

static void tio_emit_output_byte(unsigned char c)
{
	if (g_tio.opt.map_o_ign_cr && c == '\r')
		return;
	if (g_tio.opt.map_o_nulbrk && c == '\0') {
		tio_msg("Break");
		return;
	}
	if (g_tio.opt.map_o_del_bs && c == 0x7f)
		c = '\b';
	if (g_tio.opt.map_o_ltu && islower(c))
		c = (unsigned char)toupper(c);

	/* Line timestamping */
	if (g_tio.opt.timestamp != TIMESTAMP_NONE) {
		struct timeval now;
		gettimeofday(&now, NULL);
		if (g_tio.has_last_rx && g_tio.opt.timestamp_timeout > 0) {
			long long diff_ms = (long long)(now.tv_sec - g_tio.last_rx_tv.tv_sec) * 1000LL +
					    (long long)(now.tv_usec - g_tio.last_rx_tv.tv_usec) / 1000LL;
			if (diff_ms >= g_tio.opt.timestamp_timeout && !g_tio.ts_need_prefix) {
				fputs("\r\n", stdout);
				tio_log_write_str("\n");
				g_tio.ts_need_prefix = true;
			}
		}
		g_tio.last_rx_tv = now;
		g_tio.has_last_rx = true;
		if (g_tio.ts_need_prefix && c != '\r' && c != '\n') {
			const char *ts = tio_timestamp_now();
			if (ts) {
				if (g_tio.ansi_format[0]) fputs(g_tio.ansi_format, stdout);
				printf("[%s] ", ts);
				if (g_tio.ansi_format[0]) fputs("\033[0m", stdout);
				tio_log_write_str("[");
				tio_log_write_str(ts);
				tio_log_write_str("] ");
			}
			g_tio.ts_need_prefix = false;
		}
	}

	if (g_tio.opt.output_mode == OUTPUT_MODE_HEX ||
	    g_tio.opt.output_mode == OUTPUT_MODE_HEX_N) {
		printf("%02x ", c);
		tio_log_write_byte(c);
		g_tio.print_tainted = true;
		if (g_tio.opt.output_mode == OUTPUT_MODE_HEX_N && g_tio.opt.hex_n_value > 0) {
			if (++g_tio.hex_n_col >= g_tio.opt.hex_n_value) {
				fputs("\r\n", stdout);
				tio_log_write_str("\n");
				g_tio.hex_n_col = 0;
				g_tio.ts_need_prefix = true;
			}
		}
		return;
	}

	if (g_tio.opt.map_o_cr_nl && c == '\r') {
		putchar('\n');
		tio_log_write_byte('\n');
		g_tio.ts_need_prefix = true;
	} else if (g_tio.opt.map_o_nl_crnl && c == '\n') {
		fputs("\r\n", stdout);
		tio_log_write_byte('\r');
		tio_log_write_byte('\n');
		g_tio.ts_need_prefix = true;
	} else {
		putchar(c);
		tio_log_write_byte(c);
		if (c == '\n')
			g_tio.ts_need_prefix = true;
	}
	g_tio.print_tainted = true;
}

static void tio_send_mapped_byte(int fd, unsigned char c)
{
	unsigned char out[2];
	size_t n = 1;

	if (g_tio.opt.map_ign_cr && c == '\r')
		return;
	if (g_tio.opt.map_i_msb2lsb)
		c = tio_reverse_bits(c);
	if (g_tio.opt.map_i_ff_escc && c == 0x0c) {
		out[0] = 0x1b; out[1] = 'c'; n = 2;
	} else if (g_tio.opt.map_i_nl_crnl && c == '\n') {
		out[0] = '\r'; out[1] = '\n'; n = 2;
	} else if (g_tio.opt.map_i_cr_crnl && c == '\r') {
		out[0] = '\r'; out[1] = '\n'; n = 2;
	} else if (g_tio.opt.map_i_nl_cr && c == '\n') {
		out[0] = '\r';
	} else if (g_tio.opt.map_i_cr_nl && c == '\r') {
		out[0] = '\n';
	} else {
		out[0] = c;
	}

	if (tio_write_all(fd, out, n) == 0 && g_tio.opt.local_echo) {
		size_t i;
		for (i = 0; i < n; i++)
			tio_emit_output_byte(out[i]);
		fflush(stdout);
	}
	if (g_tio.opt.output_delay > 0)
		usleep((useconds_t)g_tio.opt.output_delay * 1000U);
	if (g_tio.opt.output_line_delay > 0 && (out[n - 1] == '\r' || out[n - 1] == '\n'))
		usleep((useconds_t)g_tio.opt.output_line_delay * 1000U);
}

/* ---- Modem line inspection & control ---- */

static int tio_modem_flag(const char *name)
{
	if (strcasecmp(name, "DTR") == 0) return TIOCM_DTR;
	if (strcasecmp(name, "RTS") == 0) return TIOCM_RTS;
	if (strcasecmp(name, "CTS") == 0) return TIOCM_CTS;
	if (strcasecmp(name, "DSR") == 0) return TIOCM_DSR;
	if (strcasecmp(name, "DCD") == 0) return TIOCM_CAR;
	if (strcasecmp(name, "RI") == 0)  return TIOCM_RNG;
	return 0;
}

static int tio_modem_pulse_ms(const char *name)
{
	if (strcasecmp(name, "DTR") == 0) return g_tio.opt.dtr_pulse_duration;
	if (strcasecmp(name, "RTS") == 0) return g_tio.opt.rts_pulse_duration;
	if (strcasecmp(name, "CTS") == 0) return g_tio.opt.cts_pulse_duration;
	if (strcasecmp(name, "DSR") == 0) return g_tio.opt.dsr_pulse_duration;
	if (strcasecmp(name, "DCD") == 0) return g_tio.opt.dcd_pulse_duration;
	if (strcasecmp(name, "RI") == 0)  return g_tio.opt.ri_pulse_duration;
	return 100;
}

static void tio_show_config(void)
{
	tio_msg("Configuration:");
	tio_msg(" Device: %s", g_tio.opt.target);
	tio_msg(" Baudrate: %d", g_tio.opt.baudrate);
	tio_msg(" Databits: %d", g_tio.opt.databits);
	tio_msg(" Flow: %s", tio_flow_str(g_tio.opt.flow));
	tio_msg(" Stopbits: %d", g_tio.opt.stopbits);
	tio_msg(" Parity: %s", tio_parity_str(g_tio.opt.parity));
	tio_msg(" Local echo: %s", g_tio.opt.local_echo ? "enabled" : "disabled");
	tio_msg(" Timestamp: %s", tio_ts_str(g_tio.opt.timestamp));
	tio_msg(" Input mode: %s", tio_input_mode_str(g_tio.opt.input_mode));
	tio_msg(" Output mode: %s", tio_output_mode_str(g_tio.opt.output_mode));
	tio_msg(" Output delay: %d ms", g_tio.opt.output_delay);
	tio_msg(" Output line delay: %d ms", g_tio.opt.output_line_delay);
	tio_msg(" Log: %s", g_tio.log_fp ? g_tio.log_active_path : "disabled");
	tio_msg(" Alert: %s", tio_alert_str(g_tio.opt.alert));
}

static void tio_show_lines(int fd)
{
	int st = 0;
	if (ioctl(fd, TIOCMGET, &st) < 0) {
		tio_warn("TIOCMGET failed: %s", strerror(errno));
		return;
	}
	tio_msg("Line states: DTR=%s RTS=%s CTS=%s DSR=%s DCD=%s RI=%s",
		(st & TIOCM_DTR) ? "high" : "low",
		(st & TIOCM_RTS) ? "high" : "low",
		(st & TIOCM_CTS) ? "high" : "low",
		(st & TIOCM_DSR) ? "high" : "low",
		(st & TIOCM_CAR) ? "high" : "low",
		(st & TIOCM_RNG) ? "high" : "low");
}

static void tio_toggle_line(int fd, bool pulse)
{
	char name[32];
	int flag, st = 0;
	if (!tio_prompt_line("Line (DTR|RTS): ", name, sizeof(name)))
		return;
	flag = tio_modem_flag(name);
	if (!flag) {
		tio_warn("Unknown line '%s'", name);
		return;
	}
	if (ioctl(fd, TIOCMGET, &st) < 0) {
		tio_warn("TIOCMGET failed: %s", strerror(errno));
		return;
	}
	st ^= flag;
	if (ioctl(fd, TIOCMSET, &st) < 0) {
		tio_warn("TIOCMSET failed: %s", strerror(errno));
		return;
	}
	if (pulse) {
		usleep((useconds_t)tio_modem_pulse_ms(name) * 1000U);
		st ^= flag;
		(void)ioctl(fd, TIOCMSET, &st);
		tio_msg("Pulsed %s (%d ms)", name, tio_modem_pulse_ms(name));
	} else {
		tio_msg("Toggled %s -> %s", name, (st & flag) ? "high" : "low");
	}
}

/* ---- Prefix key handler (ctrl-t <key>) ---- */

static bool tio_handle_prefix_key(int fd, unsigned char k)
{
	char buf[256];
	if (k == g_tio.opt.prefix_code) {
		tio_send_mapped_byte(fd, k);
		return true;
	}
	switch (k) {
	case '?':
		tio_msg("ctrl-%c ?       List available key commands", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c b       Send break", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c c       Show configuration", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c e       Toggle local echo mode", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c f       Toggle log to file", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c F       Flush data I/O buffers", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c g       Toggle serial port line", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c i       Toggle input mode", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c l       Clear screen", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c L       Show line states", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c m       Change mapping of characters", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c o       Toggle output mode", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c p       Pulse serial port line", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c q       Quit", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c s       Show statistics", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c t       Toggle line timestamp mode", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c v       Show version", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c x       Send file via Xmodem-1K", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c y       Send file via Ymodem", g_tio.opt.prefix_key);
		tio_msg("ctrl-%c ctrl-%c  Send ctrl-%c character",
			g_tio.opt.prefix_key, g_tio.opt.prefix_key, g_tio.opt.prefix_key);
		break;
	case 'b':
		tcsendbreak(fd, 0);
		tio_msg("Break sent");
		break;
	case 'c':
		tio_show_config();
		break;
	case 'e':
		g_tio.opt.local_echo = !g_tio.opt.local_echo;
		tio_msg("Local echo %s", g_tio.opt.local_echo ? "enabled" : "disabled");
		break;
	case 'f':
		if (g_tio.log_fp) {
			tio_log_close();
		} else if (tio_log_open() == 0) {
			tio_msg("Logging to file %s", g_tio.log_active_path);
		}
		break;
	case 'F':
		tcflush(fd, TCIOFLUSH);
		tio_msg("Flushed I/O buffers");
		break;
	case 'g':
		tio_toggle_line(fd, false);
		break;
	case 'i':
		g_tio.opt.input_mode = (g_tio.opt.input_mode + 1) % INPUT_MODE_END;
		tio_msg("Input mode: %s", tio_input_mode_str(g_tio.opt.input_mode));
		break;
	case 'l':
		fputs("\033[2J\033[H", stdout);
		fflush(stdout);
		g_tio.print_tainted = false;
		break;
	case 'L':
		tio_show_lines(fd);
		break;
	case 'm':
		if (tio_prompt_line("Map flags: ", buf, sizeof(buf))) {
			if (tio_parse_mappings(buf) == 0)
				tio_msg("Applied map flags: %s", buf);
		}
		break;
	case 'o':
		g_tio.opt.output_mode = (g_tio.opt.output_mode + 1) % OUTPUT_MODE_END;
		if (g_tio.opt.output_mode == OUTPUT_MODE_HEX_N && g_tio.opt.hex_n_value <= 0)
			g_tio.opt.hex_n_value = 16;
		g_tio.hex_n_col = 0;
		tio_msg("Output mode: %s", tio_output_mode_str(g_tio.opt.output_mode));
		break;
	case 'p':
		tio_toggle_line(fd, true);
		break;
	case 'q':
		g_tio.stop = 1;
		return false;
	case 's':
		tio_msg("Statistics: tx=%llu bytes  rx=%llu bytes",
			g_tio.tx_bytes, g_tio.rx_bytes);
		break;
	case 't':
		if (g_tio.opt.timestamp == TIMESTAMP_NONE) {
			g_tio.opt.timestamp = (g_tio.opt.timestamp_saved != TIMESTAMP_NONE)
				? g_tio.opt.timestamp_saved : TIMESTAMP_24HOUR;
			g_tio.ts_need_prefix = true;
		} else {
			g_tio.opt.timestamp_saved = g_tio.opt.timestamp;
			g_tio.opt.timestamp = TIMESTAMP_NONE;
		}
		tio_msg("Timestamp: %s", tio_ts_str(g_tio.opt.timestamp));
		break;
	case 'v':
		tio_msg("tio %s", TIO_VERSION);
		break;
	case 'x':
		if (tio_prompt_line("XMODEM-1K file to send: ", buf, sizeof(buf)))
			tio_send_xmodem_1k(fd, buf, false);
		break;
	case 'y':
		if (tio_prompt_line("YMODEM file to send: ", buf, sizeof(buf)))
			tio_send_xmodem_1k(fd, buf, true);
		break;
	default:
		break;
	}
	return true;
}

/* ---- Hex/Line input mode helpers ---- */

static void tio_send_hex_string(int fd, const char *s)
{
	while (*s) {
		unsigned int val = 0;
		int consumed = 0;
		while (*s == ' ' || *s == '\t' || *s == ',' || *s == ':') s++;
		if (!*s) break;
		if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
		if (sscanf(s, "%2x%n", &val, &consumed) == 1 && consumed > 0) {
			unsigned char b = (unsigned char)val;
			tio_send_mapped_byte(fd, b);
			s += consumed;
		} else {
			tio_warn("Invalid hex byte near '%s'", s);
			break;
		}
	}
}

static void tio_run_exec(int tty_fd, const char *cmd)
{
	pid_t pid = fork();
	if (pid < 0) {
		tio_warn("fork failed: %s", strerror(errno));
		return;
	}
	if (pid == 0) {
		dup2(tty_fd, STDIN_FILENO);
		dup2(tty_fd, STDOUT_FILENO);
		execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(127);
	}
	waitpid(pid, NULL, 0);
}

static void tio_sig_handler(int sig)
{
	(void)sig;
	g_tio.stop = 1;
}

/* ---- Target resolution (direct / profile / auto-connect) ---- */

static bool tio_resolve_target(char *out, size_t outsz)
{
	struct tio_dev_info devs[TIO_MAX_DEV_LIST];
	size_t n, i;
	if (g_tio.opt.auto_connect == AUTO_CONNECT_DIRECT) {
		snprintf(out, outsz, "%s", g_tio.opt.target);
		return (out[0] != '\0');
	}
	n = tio_scan_devices(devs, TIO_MAX_DEV_LIST);
	if (n == 0)
		return false;
	if (g_tio.opt.auto_connect == AUTO_CONNECT_LATEST ||
	    g_tio.opt.auto_connect == AUTO_CONNECT_NEW) {
		size_t best = 0;
		for (i = 1; i < n; i++) {
			if (devs[i].mtime >= devs[best].mtime)
				best = i;
		}
		snprintf(out, outsz, "%.*s", (int)(outsz - 1), devs[best].path);
		return true;
	}
	snprintf(out, outsz, "%.*s", (int)(outsz - 1), devs[0].path);
	return true;
}

/* ---- Main I/O session loop ---- */

static int tio_session_loop(int tty_fd)
{
	struct pollfd pfds[4];
	nfds_t nfds;
	bool prefix_armed = false;
	char line_buf[TIO_LINE_BUF_MAX];
	size_t line_len = 0;

	if (g_tio.opt.exec_cmd) {
		tio_run_exec(tty_fd, g_tio.opt.exec_cmd);
		return 0;
	}

	g_tio.ts_need_prefix = (g_tio.opt.timestamp != TIMESTAMP_NONE);
	g_tio.has_last_rx = false;

	while (!g_tio.stop) {
		int idx_in = -1, idx_tty = -1, idx_srv = -1, idx_cli = -1;
		int pr;
		nfds = 0;

		idx_tty = (int)nfds;
		pfds[nfds].fd = tty_fd;
		pfds[nfds].events = POLLIN;
		nfds++;

		idx_in = (int)nfds;
		pfds[nfds].fd = STDIN_FILENO;
		pfds[nfds].events = POLLIN;
		nfds++;

		if (g_tio.sock_listen_fd >= 0) {
			idx_srv = (int)nfds;
			pfds[nfds].fd = g_tio.sock_listen_fd;
			pfds[nfds].events = POLLIN;
			nfds++;
		}
		if (g_tio.sock_client_fd >= 0) {
			idx_cli = (int)nfds;
			pfds[nfds].fd = g_tio.sock_client_fd;
			pfds[nfds].events = POLLIN;
			nfds++;
		}

		pr = poll(pfds, nfds, 250);
		if (pr < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (pr == 0)
			continue;

		/* Accept incoming socket client */
		if (idx_srv >= 0 && (pfds[idx_srv].revents & POLLIN)) {
			int cfd = accept(g_tio.sock_listen_fd, NULL, NULL);
			if (cfd >= 0) {
				int fl = fcntl(cfd, F_GETFL, 0);
				if (fl >= 0)
					fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
				if (g_tio.sock_client_fd >= 0)
					close(g_tio.sock_client_fd);
				g_tio.sock_client_fd = cfd;
			}
		}

		/* Data from serial device */
		if (idx_tty >= 0 && (pfds[idx_tty].revents & (POLLERR | POLLHUP | POLLNVAL))) {
			return 1; /* disconnected */
		}
		if (idx_tty >= 0 && (pfds[idx_tty].revents & POLLIN)) {
			unsigned char rbuf[512];
			ssize_t r = read(tty_fd, rbuf, sizeof(rbuf));
			ssize_t i;
			if (r <= 0)
				return 1; /* disconnected */
			g_tio.rx_bytes += (unsigned long long)r;
			tio_socket_broadcast(rbuf, (size_t)r);
			for (i = 0; i < r; i++)
				tio_emit_output_byte(rbuf[i]);
			fflush(stdout);
		}

		/* Data from socket client -> serial device */
		if (idx_cli >= 0 && (pfds[idx_cli].revents & (POLLIN | POLLHUP | POLLERR))) {
			unsigned char sbuf[512];
			ssize_t r = read(g_tio.sock_client_fd, sbuf, sizeof(sbuf));
			ssize_t i;
			if (r <= 0) {
				close(g_tio.sock_client_fd);
				g_tio.sock_client_fd = -1;
			} else {
				for (i = 0; i < r; i++)
					tio_send_mapped_byte(tty_fd, sbuf[i]);
			}
		}

		/* Data from local stdin -> serial device */
		if (idx_in >= 0 && (pfds[idx_in].revents & (POLLIN | POLLHUP))) {
			unsigned char ibuf[256];
			ssize_t r = read(STDIN_FILENO, ibuf, sizeof(ibuf));
			ssize_t i;
			if (r <= 0) {
				if (!g_tio.stdin_is_tty)
					g_tio.stop = 1;
				continue;
			}
			for (i = 0; i < r; i++) {
				unsigned char c = ibuf[i];
				if (prefix_armed) {
					prefix_armed = false;
					if (!tio_handle_prefix_key(tty_fd, c))
						return 0;
					continue;
				}
				if (g_tio.stdin_is_tty && c == g_tio.opt.prefix_code) {
					prefix_armed = true;
					continue;
				}
				if (g_tio.opt.input_mode == INPUT_MODE_NORMAL) {
					tio_send_mapped_byte(tty_fd, c);
				} else {
					if (c == '\r' || c == '\n') {
						line_buf[line_len] = '\0';
						if (g_tio.stdin_is_tty) fputs("\r\n", stdout);
						if (g_tio.opt.input_mode == INPUT_MODE_HEX) {
							tio_send_hex_string(tty_fd, line_buf);
						} else {
							size_t j;
							for (j = 0; j < line_len; j++)
								tio_send_mapped_byte(tty_fd, (unsigned char)line_buf[j]);
							tio_send_mapped_byte(tty_fd, '\r');
						}
						line_len = 0;
						fflush(stdout);
					} else if ((c == 0x7f || c == '\b') && line_len > 0) {
						line_len--;
						if (g_tio.stdin_is_tty) { fputs("\b \b", stdout); fflush(stdout); }
					} else if (line_len + 1 < sizeof(line_buf)) {
						line_buf[line_len++] = (char)c;
						if (g_tio.stdin_is_tty) { putchar(c); fflush(stdout); }
					}
				}
			}
		}
	}
	return 0;
}

int tio_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int tio_main(int argc, char **argv)
{
	enum {
		OPT_LINE_PULSE = 256,
		OPT_EXCLUDE_DEV,
		OPT_EXCLUDE_DRV,
		OPT_EXCLUDE_TID,
		OPT_INPUT_MODE,
		OPT_OUTPUT_MODE,
		OPT_TS_FORMAT,
		OPT_TS_TIMEOUT,
		OPT_LOG_FILE,
		OPT_LOG_DIR,
		OPT_LOG_APPEND,
		OPT_LOG_STRIP,
		OPT_RS485,
		OPT_RS485_CFG,
		OPT_ALERT,
		OPT_MUTE,
		OPT_EXEC,
		OPT_COMPLETE_PROFILES,
	};
	static const struct option longopts[] = {
		{ "baudrate",             required_argument, NULL, 'b' },
		{ "databits",             required_argument, NULL, 'd' },
		{ "flow",                 required_argument, NULL, 'f' },
		{ "stopbits",             required_argument, NULL, 's' },
		{ "parity",               required_argument, NULL, 'p' },
		{ "output-delay",         required_argument, NULL, 'o' },
		{ "output-line-delay",    required_argument, NULL, 'O' },
		{ "line-pulse-duration",  required_argument, NULL, OPT_LINE_PULSE },
		{ "auto-connect",         required_argument, NULL, 'a' },
		{ "exclude-devices",      required_argument, NULL, OPT_EXCLUDE_DEV },
		{ "exclude-drivers",      required_argument, NULL, OPT_EXCLUDE_DRV },
		{ "exclude-tids",         required_argument, NULL, OPT_EXCLUDE_TID },
		{ "no-reconnect",         no_argument,       NULL, 'n' },
		{ "local-echo",           no_argument,       NULL, 'e' },
		{ "input-mode",           required_argument, NULL, OPT_INPUT_MODE },
		{ "output-mode",          required_argument, NULL, OPT_OUTPUT_MODE },
		{ "timestamp",            no_argument,       NULL, 't' },
		{ "timestamp-format",     required_argument, NULL, OPT_TS_FORMAT },
		{ "timestamp-timeout",    required_argument, NULL, OPT_TS_TIMEOUT },
		{ "list",                 no_argument,       NULL, 'l' },
		{ "log",                  no_argument,       NULL, 'L' },
		{ "log-file",             required_argument, NULL, OPT_LOG_FILE },
		{ "log-directory",        required_argument, NULL, OPT_LOG_DIR },
		{ "log-append",           no_argument,       NULL, OPT_LOG_APPEND },
		{ "log-strip",            no_argument,       NULL, OPT_LOG_STRIP },
		{ "map",                  required_argument, NULL, 'm' },
		{ "color",                required_argument, NULL, 'c' },
		{ "socket",               required_argument, NULL, 'S' },
		{ "rs-485",               no_argument,       NULL, OPT_RS485 },
		{ "rs-485-config",        required_argument, NULL, OPT_RS485_CFG },
		{ "alert",                required_argument, NULL, OPT_ALERT },
		{ "mute",                 no_argument,       NULL, OPT_MUTE },
		{ "exec",                 required_argument, NULL, OPT_EXEC },
		{ "complete-profiles",    no_argument,       NULL, OPT_COMPLETE_PROFILES },
		{ "version",              no_argument,       NULL, 'v' },
		{ "help",                 no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	int opt, ret = 0;
	bool exited = false;
	bool first_wait_msg = true;

	memset(&g_tio, 0, sizeof(g_tio));
	g_tio.tty_fd = -1;
	g_tio.sock_listen_fd = -1;
	g_tio.sock_client_fd = -1;
	g_tio.ts_first = true;
	g_tio.opt.target = "";
	g_tio.opt.baudrate = 115200;
	g_tio.opt.databits = 8;
	g_tio.opt.flow = FLOW_NONE;
	g_tio.opt.stopbits = 1;
	g_tio.opt.parity = PARITY_NONE;
	g_tio.opt.dtr_pulse_duration = 100;
	g_tio.opt.rts_pulse_duration = 100;
	g_tio.opt.cts_pulse_duration = 100;
	g_tio.opt.dsr_pulse_duration = 100;
	g_tio.opt.dcd_pulse_duration = 100;
	g_tio.opt.ri_pulse_duration = 100;
	g_tio.opt.auto_connect = AUTO_CONNECT_DIRECT;
	g_tio.opt.timestamp = TIMESTAMP_NONE;
	g_tio.opt.timestamp_saved = TIMESTAMP_24HOUR;
	g_tio.opt.timestamp_timeout = 200;
	g_tio.opt.color = 256;
	g_tio.opt.prefix_code = 20; /* ctrl-t */
	g_tio.opt.prefix_key = 't';
	g_tio.opt.rs485_delay_rts_before_send = -1;
	g_tio.opt.rs485_delay_rts_after_send = -1;

	/* Load [default] profile from config file before CLI overrides. */
	(void)tio_load_profile("default");

	optind = 1;
	while ((opt = getopt_long(argc, argv, "b:d:f:s:p:o:O:a:netlLm:c:S:vh", longopts, NULL)) != -1) {
		switch (opt) {
		case 'b':
			if (tio_parse_int(optarg, &g_tio.opt.baudrate, "baudrate", 0, 10000000) != 0)
				{ ret = 1; goto done; }
			break;
		case 'd':
			if (tio_parse_int(optarg, &g_tio.opt.databits, "databits", 5, 8) != 0)
				{ ret = 1; goto done; }
			break;
		case 'f':
			if (tio_parse_flow(optarg, &g_tio.opt.flow) != 0) { ret = 1; goto done; }
			break;
		case 's':
			if (tio_parse_int(optarg, &g_tio.opt.stopbits, "stopbits", 1, 2) != 0)
				{ ret = 1; goto done; }
			break;
		case 'p':
			if (tio_parse_parity(optarg, &g_tio.opt.parity) != 0) { ret = 1; goto done; }
			break;
		case 'o':
			if (tio_parse_int(optarg, &g_tio.opt.output_delay, "output-delay", 0, 60000) != 0)
				{ ret = 1; goto done; }
			break;
		case 'O':
			if (tio_parse_int(optarg, &g_tio.opt.output_line_delay, "output-line-delay", 0, 60000) != 0)
				{ ret = 1; goto done; }
			break;
		case OPT_LINE_PULSE:
			if (tio_parse_pulse_duration(optarg) != 0) { ret = 1; goto done; }
			break;
		case 'a':
			if (tio_parse_autoconnect(optarg, &g_tio.opt.auto_connect) != 0) { ret = 1; goto done; }
			break;
		case OPT_EXCLUDE_DEV:
			g_tio.opt.exclude_devices = optarg;
			break;
		case OPT_EXCLUDE_DRV:
			g_tio.opt.exclude_drivers = optarg;
			break;
		case OPT_EXCLUDE_TID:
			g_tio.opt.exclude_tids = optarg;
			break;
		case 'n':
			g_tio.opt.no_reconnect = true;
			break;
		case 'e':
			g_tio.opt.local_echo = true;
			break;
		case OPT_INPUT_MODE:
			if (tio_parse_input_mode(optarg, &g_tio.opt.input_mode) != 0) { ret = 1; goto done; }
			break;
		case OPT_OUTPUT_MODE:
			if (tio_parse_output_mode(optarg, &g_tio.opt.output_mode, &g_tio.opt.hex_n_value) != 0)
				{ ret = 1; goto done; }
			break;
		case 't':
			if (g_tio.opt.timestamp == TIMESTAMP_NONE)
				g_tio.opt.timestamp = TIMESTAMP_24HOUR;
			break;
		case OPT_TS_FORMAT:
			if (tio_parse_timestamp(optarg, &g_tio.opt.timestamp) != 0) { ret = 1; goto done; }
			break;
		case OPT_TS_TIMEOUT:
			if (tio_parse_int(optarg, &g_tio.opt.timestamp_timeout, "timestamp-timeout", 0, 60000) != 0)
				{ ret = 1; goto done; }
			break;
		case 'l':
			g_tio.opt.list_devices = true;
			break;
		case 'L':
			g_tio.opt.log = true;
			break;
		case OPT_LOG_FILE:
			g_tio.opt.log_filename = optarg;
			g_tio.opt.log = true;
			break;
		case OPT_LOG_DIR:
			g_tio.opt.log_directory = optarg;
			break;
		case OPT_LOG_APPEND:
			g_tio.opt.log_append = true;
			break;
		case OPT_LOG_STRIP:
			g_tio.opt.log_strip = true;
			break;
		case 'm':
			if (tio_parse_mappings(optarg) != 0) { ret = 1; goto done; }
			break;
		case 'c':
			if (tio_parse_color(optarg, &g_tio.opt.color, &exited) != 0) { ret = 1; goto done; }
			if (exited) goto done;
			break;
		case 'S':
			g_tio.opt.socket_spec = optarg;
			break;
		case OPT_RS485:
			g_tio.opt.rs485 = true;
			break;
		case OPT_RS485_CFG:
			if (tio_parse_rs485_config(optarg) != 0) { ret = 1; goto done; }
			break;
		case OPT_ALERT:
			if (tio_parse_alert(optarg, &g_tio.opt.alert) != 0) { ret = 1; goto done; }
			break;
		case OPT_MUTE:
			g_tio.opt.mute = true;
			break;
		case OPT_EXEC:
			g_tio.opt.exec_cmd = optarg;
			break;
		case OPT_COMPLETE_PROFILES:
			g_tio.opt.complete_profiles = true;
			break;
		case 'v':
			printf("tio %s\n", TIO_VERSION);
			goto done;
		case 'h':
		default:
			bb_show_usage();
		}
	}

	argc -= optind;
	argv += optind;

	if (g_tio.opt.complete_profiles) {
		char profiles[TIO_MAX_PROFILES][64];
		size_t np = tio_list_profiles(profiles, TIO_MAX_PROFILES);
		size_t i;
		for (i = 0; i < np; i++)
			printf("%s\n", profiles[i]);
		goto done;
	}

	if (g_tio.opt.list_devices) {
		tio_print_device_list();
		goto done;
	}

	if (argc >= 1) {
		/* Check if positional argument matches a config profile section first. */
		struct stat st;
		if (stat(argv[0], &st) != 0 && tio_load_profile(argv[0])) {
			/* Profile loaded; target may come from profile. */
		} else {
			snprintf(g_tio.opt.target_buf, sizeof(g_tio.opt.target_buf), "%s", argv[0]);
			g_tio.opt.target = g_tio.opt.target_buf;
		}
	}

	if ((!g_tio.opt.target || !g_tio.opt.target[0]) &&
	    g_tio.opt.auto_connect == AUTO_CONNECT_DIRECT) {
		tio_err("No tty device specified (use -l to list devices)");
		ret = 1;
		goto done;
	}

	tio_init_ansi();
	signal(SIGINT, tio_sig_handler);
	signal(SIGTERM, tio_sig_handler);
	signal(SIGPIPE, SIG_IGN);

	if (g_tio.opt.log && tio_log_open() != 0) {
		ret = 1;
		goto done;
	}

	if (g_tio.opt.socket_spec) {
		g_tio.sock_listen_fd = tio_socket_open(g_tio.opt.socket_spec);
		if (g_tio.sock_listen_fd < 0) {
			ret = 1;
			goto done;
		}
	}

	tio_msg("tio %s", TIO_VERSION);
	tio_msg("Press ctrl-%c q to quit", g_tio.opt.prefix_key);
	tio_set_raw_stdin();

	while (!g_tio.stop) {
		char devpath[256];
		int rc;

		if (!tio_resolve_target(devpath, sizeof(devpath))) {
			if (g_tio.opt.no_reconnect) {
				tio_err("No matching tty device found");
				ret = 1;
				break;
			}
			if (first_wait_msg) {
				tio_msg("Waiting for tty device...");
				first_wait_msg = false;
			}
			sleep(1);
			continue;
		}

		g_tio.tty_fd = open(devpath, O_RDWR | O_NOCTTY | O_NONBLOCK);
		if (g_tio.tty_fd < 0) {
			if (g_tio.opt.no_reconnect) {
				tio_err("Could not open tty device %s: %s", devpath, strerror(errno));
				ret = 1;
				break;
			}
			if (first_wait_msg) {
				tio_msg("Waiting for tty device %s...", devpath);
				first_wait_msg = false;
			}
			sleep(1);
			continue;
		}

		/* Clear O_NONBLOCK after open for clean blocking writes / poll reads. */
		{
			int fl = fcntl(g_tio.tty_fd, F_GETFL, 0);
			if (fl >= 0) fcntl(g_tio.tty_fd, F_SETFL, fl & ~O_NONBLOCK);
		}

		if (tio_configure_tty(g_tio.tty_fd) < 0) {
			tio_warn("Failed to configure %s as tty (%s)", devpath, strerror(errno));
		}

		first_wait_msg = true;
		tio_alert_connect();
		tio_msg("Connected to %s", devpath);

		rc = tio_session_loop(g_tio.tty_fd);

		if (g_tio.rs485_written)
			tio_rs485_restore(g_tio.tty_fd);
		if (g_tio.tty_term_saved) {
			tcsetattr(g_tio.tty_fd, TCSANOW, &g_tio.tty_term_orig);
			g_tio.tty_term_saved = false;
		}
		close(g_tio.tty_fd);
		g_tio.tty_fd = -1;

		if (rc == 1 && !g_tio.stop) {
			tio_alert_disconnect();
			tio_msg("Disconnected");
			if (g_tio.opt.no_reconnect)
				break;
			sleep(1);
			continue;
		}
		break;
	}

	tio_restore_stdin();
	tio_msg("Disconnected");

done:
	tio_restore_stdin();
	if (g_tio.sock_client_fd >= 0) close(g_tio.sock_client_fd);
	if (g_tio.sock_listen_fd >= 0) close(g_tio.sock_listen_fd);
	if (g_tio.tty_fd >= 0) close(g_tio.tty_fd);
	tio_log_close();
	tio_free_owned();
	return ret;
}

