/* vi: set sw=4 ts=4: */
/*
 * pv - monitor the progress of data through a pipe.
 *
 * Single-file native BusyBox applet modeled on upstream pv (Pipe Viewer)
 * 1.12.7 display, formatting, sizing, and transfer semantics.
 *
 * Licensed under GPLv3+, see LICENSE / upstream pv docs/COPYING.
 */

//config:config PV
//config:	bool "pv (pipe viewer)"
//config:	default y
//config:	help
//config:	Monitor the progress of data through a pipe. Shows a progress bar,
//config:	elapsed time, ETA, transfer rate, average rate, and byte/line count.
//config:	Supports rate limiting (-L), custom formats (-F), numeric mode (-n),
//config:	line mode (-l/-0), sparse output (-O), stop-at-size (-S), and
//config:	stats (-v).

//applet:IF_PV(APPLET(pv, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_PV) += pv.o

//usage:#define pv_trivial_usage
//usage:       "[OPTIONS] [FILE]..."
//usage:#define pv_full_usage "\n\n"
//usage:       "Monitor the progress of data through a pipe\n"
//usage:     "\n	-p	Show progress bar"
//usage:     "\n	-t	Show elapsed time"
//usage:     "\n	-e	Show estimated time of arrival (ETA)"
//usage:     "\n	-I	Show absolute ETA (clock time)"
//usage:     "\n	-r	Show data transfer rate"
//usage:     "\n	-a	Show average transfer rate"
//usage:     "\n	-b	Show bytes (or lines) transferred"
//usage:     "\n	-T	Show percentage of transfer buffer in use"
//usage:     "\n	-F FMT	Set output format string"
//usage:     "\n	-n	Output numeric percentages (one per line)"
//usage:     "\n	-q	Quiet (no progress output)"
//usage:     "\n	-8	Show transfer in bits instead of bytes"
//usage:     "\n	-k	Use SI suffixes (1000) instead of IEC (1024)"
//usage:     "\n	-W	Display nothing until first byte transferred"
//usage:     "\n	-D SEC	Delay display until SEC seconds have elapsed"
//usage:     "\n	-s SIZE	Estimated total size (suffixes K/M/G/T)"
//usage:     "\n	-g	If size unknown, show rate vs max rate gauge"
//usage:     "\n	-l	Count lines instead of bytes"
//usage:     "\n	-0	Lines are NUL-terminated (implies -l)"
//usage:     "\n	-i SEC	Update interval in seconds (default 1.0)"
//usage:     "\n	-m SEC	Average rate window in seconds (default 30)"
//usage:     "\n	-w NUM	Assume terminal width NUM"
//usage:     "\n	-H NUM	Assume terminal height NUM"
//usage:     "\n	-N NAME	Prefix display with NAME"
//usage:     "\n	-u STY	Bar style: plain, block, granular, shaded"
//usage:     "\n	-v	Output transfer statistics on exit"
//usage:     "\n	-f	Force output even if stderr is not a tty"
//usage:     "\n	-o FILE	Write output to FILE instead of stdout"
//usage:     "\n	-L RATE	Limit transfer to RATE bytes/sec"
//usage:     "\n	-B SIZE	Transfer buffer size (default 256K)"
//usage:     "\n	-E	Skip read errors in input"
//usage:     "\n	-S	Stop after --size bytes transferred"
//usage:     "\n	-Y	Flush output to disk after each write"
//usage:     "\n	-O	Sparse output (seek over all-zero blocks)"
//usage:     "\n	-X	Discard input instead of writing to output"
//usage:     "\n	-P FILE	Write PID to FILE while running"

#include "libbb.h"
#include <time.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#ifdef __linux__
#include <linux/fs.h>
#endif

#define PV_DEFAULT_BUFSIZE  (256 * 1024)
#define PV_MAX_BUFSIZE      (4 * 1024 * 1024)
#define PV_MIN_BUFSIZE      512
#define PV_DEFAULT_INTERVAL 1.0
#define PV_MIN_INTERVAL     0.1
#define PV_MAX_INTERVAL     600.0
#define PV_DEFAULT_AVG_WIN  30.0
#define PV_RATE_RING_SIZE   64

/* Option bit positions (must match optstring order below). */
enum {
	OPT_PROGRESS  = (1u << 0),  /* -p */
	OPT_TIMER     = (1u << 1),  /* -t */
	OPT_ETA       = (1u << 2),  /* -e */
	OPT_FINETA    = (1u << 3),  /* -I */
	OPT_RATE      = (1u << 4),  /* -r */
	OPT_AVGRATE   = (1u << 5),  /* -a */
	OPT_BYTES     = (1u << 6),  /* -b */
	OPT_BUFPCT    = (1u << 7),  /* -T */
	OPT_FORMAT    = (1u << 8),  /* -F: */
	OPT_NUMERIC   = (1u << 9),  /* -n */
	OPT_QUIET     = (1u << 10), /* -q */
	OPT_BITS      = (1u << 11), /* -8 */
	OPT_SI        = (1u << 12), /* -k */
	OPT_WAIT      = (1u << 13), /* -W */
	OPT_DELAY     = (1u << 14), /* -D: */
	OPT_SIZE      = (1u << 15), /* -s: */
	OPT_GAUGE     = (1u << 16), /* -g */
	OPT_LINEMODE  = (1u << 17), /* -l */
	OPT_NULLTERM  = (1u << 18), /* -0 */
	OPT_INTERVAL  = (1u << 19), /* -i: */
	OPT_AVGWIN    = (1u << 20), /* -m: */
	OPT_WIDTH     = (1u << 21), /* -w: */
	OPT_HEIGHT    = (1u << 22), /* -H: */
	OPT_NAME      = (1u << 23), /* -N: */
	OPT_BARSTYLE  = (1u << 24), /* -u: */
	OPT_STATS     = (1u << 25), /* -v */
	OPT_FORCE     = (1u << 26), /* -f */
	OPT_OUTPUT    = (1u << 27), /* -o: */
	OPT_RATELIMIT = (1u << 28), /* -L: */
	OPT_BUFSIZE   = (1u << 29), /* -B: */
	OPT_SKIPERR   = (1u << 30), /* -E */
	OPT_STOPSIZE  = (1u << 31), /* -S */
};

/* Option flags beyond the 32-bit mask (-Y, -O, -X, -P) are stored as fields
 * in struct pv_state below. */
struct pv_barstyle {
	const char *name;
	const char *indicator;
	int indicator_w;
	const char *tip;
	int tip_w;
	const char *filler[9];
	int filler_count;
};

struct pv_rate_sample {
	double time;
	double total;
};

struct pv_state {
	unsigned flags;
	bool opt_sync;
	bool opt_sparse;
	bool opt_discard;
	const char *pidfile;
	const char *output_path;
	const char *format;
	const char *name;
	const struct pv_barstyle *style;

	double interval;
	double delay_start;
	double avg_window;
	double rate_limit;
	unsigned width;
	unsigned height;
	size_t bufsize;
	unsigned long long total_size;

	/* Runtime counters */
	int out_fd;
	bool out_is_reg;
	bool sparse_dirty;
	bool size_known;
	bool final_update;
	bool first_byte_seen;
	bool display_started;
	bool no_display;
	bool wrote_output;
	unsigned long long transferred;
	unsigned long long last_transferred;
	unsigned long long buf_used;
	unsigned long long buf_cap;
	double start_time;
	double last_display_time;
	double current_rate;
	double avg_rate;
	double max_rate;
	size_t prev_line_width;

	struct pv_rate_sample samples[PV_RATE_RING_SIZE];
	int sample_head;
	int sample_count;
};

static volatile sig_atomic_t g_pv_stop;
static volatile sig_atomic_t g_pv_resized;

static void pv_sig_handler(int sig)
{
	if (sig == SIGWINCH)
		g_pv_resized = 1;
	else
		g_pv_stop = 1;
}

static double pv_now_sec(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
	return 0.0;
}

static void pv_sleep_sec(double sec)
{
	struct timespec req, rem;
	if (sec <= 0.0)
		return;
	req.tv_sec = (time_t)sec;
	req.tv_nsec = (long)((sec - (double)req.tv_sec) * 1e9);
	if (req.tv_nsec < 0)
		req.tv_nsec = 0;
	if (req.tv_nsec >= 1000000000L) {
		req.tv_sec += 1;
		req.tv_nsec -= 1000000000L;
	}
	while (nanosleep(&req, &rem) < 0 && errno == EINTR && !g_pv_stop)
		req = rem;
}

/* Parse size/rate strings with optional fractional part and K/M/G/T/P suffix
 * (matches upstream pv_getnum_size behavior). */
static unsigned long long pv_parse_size(const char *str, bool decimal_units, double *out_dbl)
{
	double val = 0.0;
	double frac_div = 1.0;
	double mult = 1.0;
	const char *p = str;

	if (!p) {
		if (out_dbl) *out_dbl = 0.0;
		return 0;
	}
	while (*p && (*p < '0' || *p > '9'))
		p++;
	while (*p >= '0' && *p <= '9') {
		val = val * 10.0 + (double)(*p - '0');
		p++;
	}
	if (*p == '.' || *p == ',') {
		p++;
		while (*p >= '0' && *p <= '9') {
			if (frac_div < 1e9) {
				frac_div *= 10.0;
				val += (double)(*p - '0') / frac_div;
			}
			p++;
		}
	}
	while (*p == ' ' || *p == '\t')
		p++;
	switch (*p) {
	case 'k': case 'K': mult = decimal_units ? 1e3 : 1024.0; break;
	case 'm': case 'M': mult = decimal_units ? 1e6 : (1024.0 * 1024.0); break;
	case 'g': case 'G': mult = decimal_units ? 1e9 : (1024.0 * 1024.0 * 1024.0); break;
	case 't': case 'T': mult = decimal_units ? 1e12 : (1024.0 * 1024.0 * 1024.0 * 1024.0); break;
	case 'p': case 'P': mult = decimal_units ? 1e15 : (1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0); break;
	default: break;
	}
	val *= mult;
	if (out_dbl)
		*out_dbl = val;
	if (val <= 0.0)
		return 0;
	if (val > 1.8e19)
		return ULLONG_MAX;
	return (unsigned long long)(val + 0.5);
}

static const struct pv_barstyle g_barstyles[] = {
	{
		"plain", "<=>", 3, ">", 1,
		{ " ", "=" }, 2
	},
	{
		"block", "\xe2\x97\x80\xe2\x96\xb6", 2, "", 0,
		{ " ", "\xe2\x96\x88" }, 2
	},
	{
		"granular", "\xe2\x97\x80\xe2\x96\xb6", 2, "", 0,
		{
			" ",
			"\xe2\x96\x8f", "\xe2\x96\x8e", "\xe2\x96\x8d", "\xe2\x96\x8c",
			"\xe2\x96\x8b", "\xe2\x96\x8a", "\xe2\x96\x89", "\xe2\x96\x88"
		}, 9
	},
	{
		"shaded", "\xe2\x96\x92\xe2\x96\x93\xe2\x96\x92", 3, "", 0,
		{ "\xe2\x96\x91", "\xe2\x96\x92", "\xe2\x96\x93", "\xe2\x96\x88" }, 4
	},
};

static const struct pv_barstyle *pv_find_barstyle(const char *name)
{
	size_t i;
	if (!name)
		return &g_barstyles[0];
	for (i = 0; i < sizeof(g_barstyles) / sizeof(g_barstyles[0]); i++) {
		if (strcmp(name, g_barstyles[i].name) == 0)
			return &g_barstyles[i];
	}
	return &g_barstyles[0];
}

/* Format byte/bit/line amount with upstream pv SI/IEC prefixes. */
static void pv_fmt_amount(char *out, size_t outsz, double val,
			  const char *unit_plain, const char *unit_bytes,
			  bool is_lines, bool decimal_units,
			  const char *wrap_fmt)
{
	static const char pfx_si[] = " kMGTPEZY";
	static const char pfx_iec[] = " KMGTPEZY";
	const double ratio = (is_lines || decimal_units) ? 1000.0 : 1024.0;
	const char *pfx_tab = (is_lines || decimal_units) ? pfx_si : pfx_iec;
	char pfx[4];
	char tmp[64];
	int idx = 0;
	int max_idx = (int)sizeof(pfx_si) - 2;
	double scaled = val;
	const char *unit = is_lines ? unit_plain : unit_bytes;

	if (scaled < 0.0)
		scaled = 0.0;
	while (scaled >= ratio && idx < max_idx) {
		scaled /= ratio;
		idx++;
	}
	pfx[0] = pfx_tab[idx];
	if (!is_lines && !decimal_units && idx > 0) {
		pfx[1] = 'i';
		pfx[2] = '\0';
	} else {
		pfx[1] = '\0';
	}

	if (idx == 0) {
		snprintf(tmp, sizeof(tmp), "%4.0f%s%s", scaled, pfx, unit);
	} else if (scaled < 10.0) {
		snprintf(tmp, sizeof(tmp), "%.2f%s%s", scaled, pfx, unit);
	} else if (scaled < 100.0) {
		snprintf(tmp, sizeof(tmp), "%.1f%s%s", scaled, pfx, unit);
	} else {
		snprintf(tmp, sizeof(tmp), "%3.0f%s%s", scaled, pfx, unit);
	}

	snprintf(out, outsz, wrap_fmt, tmp);
}

static void pv_fmt_duration(char *out, size_t outsz, double sec)
{
	long s = (sec < 0.0) ? 0 : (long)sec;
	if (s >= 86400L)
		snprintf(out, outsz, "%ld:%02ld:%02ld:%02ld",
			 s / 86400L, (s / 3600L) % 24L, (s / 60L) % 60L, s % 60L);
	else
		snprintf(out, outsz, "%ld:%02ld:%02ld",
			 s / 3600L, (s / 60L) % 60L, s % 60L);
}

static void pv_fmt_eta(char *out, size_t outsz, const struct pv_state *st, bool absolute)
{
	double rem, rate;
	long eta;

	if (!st->size_known || st->total_size == 0) {
		out[0] = '\0';
		return;
	}
	rate = (st->avg_rate > 0.001) ? st->avg_rate : st->current_rate;
	if (rate <= 0.001 || st->transferred >= st->total_size)
		rem = 0.0;
	else
		rem = (double)(st->total_size - st->transferred) / rate;

	if (rem > 999999.0 * 86400.0)
		rem = 999999.0 * 86400.0;
	eta = (long)(rem + 0.5);

	if (absolute) {
		time_t then = time(NULL) + (time_t)eta;
		struct tm *tm = localtime(&then);
		if (!tm) {
			out[0] = '\0';
			return;
		}
		if (eta > 6 * 3600L)
			strftime(out, outsz, "FIN %Y-%m-%d %H:%M:%S", tm);
		else
			strftime(out, outsz, "FIN %H:%M:%S", tm);
	} else {
		char dur[48];
		pv_fmt_duration(dur, sizeof(dur), (double)eta);
		snprintf(out, outsz, "ETA %s", dur);
	}

	if (st->final_update) {
		size_t i;
		for (i = 0; out[i] != '\0'; i++)
			out[i] = ' ';
	}
}

static void pv_update_rates(struct pv_state *st, double now)
{
	double elapsed = now - st->start_time;
	double dt = now - st->last_display_time;
	double win_start;
	int i;

	if (st->final_update && elapsed > 0.0) {
		st->current_rate = (double)st->transferred / elapsed;
		if (st->current_rate > st->max_rate)
			st->max_rate = st->current_rate;
	} else if (dt > 0.0) {
		double delta = (double)(st->transferred - st->last_transferred);
		st->current_rate = delta / dt;
		if (st->current_rate > st->max_rate)
			st->max_rate = st->current_rate;
	} else if (elapsed > 0.0) {
		st->current_rate = (double)st->transferred / elapsed;
		if (st->current_rate > st->max_rate)
			st->max_rate = st->current_rate;
	}

	/* Push sample into sliding window ring buffer. */
	st->samples[st->sample_head].time = now;
	st->samples[st->sample_head].total = (double)st->transferred;
	st->sample_head = (st->sample_head + 1) % PV_RATE_RING_SIZE;
	if (st->sample_count < PV_RATE_RING_SIZE)
		st->sample_count++;

	win_start = now - st->avg_window;
	{
		double oldest_t = st->start_time;
		double oldest_v = 0.0;
		for (i = 0; i < st->sample_count; i++) {
			int idx = (st->sample_head - st->sample_count + i + PV_RATE_RING_SIZE) % PV_RATE_RING_SIZE;
			if (st->samples[idx].time >= win_start) {
				oldest_t = st->samples[idx].time;
				oldest_v = st->samples[idx].total;
				break;
			}
		}
		if (now > oldest_t + 0.001)
			st->avg_rate = ((double)st->transferred - oldest_v) / (now - oldest_t);
		else if (elapsed > 0.001)
			st->avg_rate = (double)st->transferred / elapsed;
		else
			st->avg_rate = st->current_rate;
	}

	st->last_transferred = st->transferred;
	st->last_display_time = now;
}

static size_t pv_utf8_colwidth(const char *s)
{
	size_t w = 0;
	const unsigned char *p = (const unsigned char *)s;
	while (*p) {
		if ((*p & 0xC0) != 0x80)
			w++;
		p++;
	}
	return w;
}

static void pv_append_str(char *dst, size_t dstsz, size_t *pos, const char *s)
{
	size_t len = strlen(s);
	if (*pos >= dstsz - 1)
		return;
	if (len > dstsz - 1 - *pos)
		len = dstsz - 1 - *pos;
	memcpy(dst + *pos, s, len);
	*pos += len;
	dst[*pos] = '\0';
}

static void pv_render_bar(char *out, size_t outsz, const struct pv_state *st,
			  int bar_area_width, bool include_bar, bool include_pct)
{
	char after[48];
	double pct = 0.0;
	int inner, filled, pos_ind, i;
	size_t pos = 0;
	const struct pv_barstyle *style = st->style;
	bool is_lines = (st->flags & (OPT_LINEMODE | OPT_NULLTERM)) != 0;
	bool is_bits = (st->flags & OPT_BITS) != 0 && !is_lines;
	bool is_si = (st->flags & OPT_SI) != 0;
	bool has_known = st->size_known && st->total_size > 0;
	bool is_gauge = !has_known && (st->flags & OPT_GAUGE) != 0 && st->max_rate > 0.0;

	out[0] = '\0';
	after[0] = '\0';

	if (has_known) {
		pct = (100.0 * (double)st->transferred) / (double)st->total_size;
		if (pct > 100.0) pct = 100.0;
		if (pct < 0.0) pct = 0.0;
		if (include_pct)
			snprintf(after, sizeof(after), " %3d%%", (int)pct);
	} else if (is_gauge) {
		pct = (100.0 * st->current_rate) / st->max_rate;
		if (pct > 100.0) pct = 100.0;
		if (include_pct)
			pv_fmt_amount(after, sizeof(after),
				      is_bits ? st->max_rate * 8.0 : st->max_rate,
				      "/s", is_bits ? "b/s" : "B/s",
				      is_lines, is_si, "/%s");
	}

	if (!include_bar) {
		if (after[0] == ' ')
			snprintf(out, outsz, "%s", after + 1);
		else
			snprintf(out, outsz, "%s", after);
		return;
	}

	inner = bar_area_width - 2 - (int)pv_utf8_colwidth(after);
	if (inner < 3) {
		if (after[0] == ' ')
			snprintf(out, outsz, "%s", after + 1);
		else
			snprintf(out, outsz, "%s", after);
		return;
	}

	pv_append_str(out, outsz, &pos, "[");
	if (has_known || is_gauge) {
		double frac = (pct / 100.0) * (double)inner;
		int full_idx = style->filler_count - 1;
		int partial = 0;

		filled = (int)frac;
		if (style->filler_count > 2) {
			double rem = frac - (double)filled;
			partial = (int)(rem * (double)(style->filler_count - 1));
			if (partial < 0) partial = 0;
			if (partial >= style->filler_count - 1) partial = style->filler_count - 2;
		}
		if (filled > inner) filled = inner;

		for (i = 0; i < inner; i++) {
			if (i < filled) {
				if (style->tip_w > 0 && i == filled - 1 && filled < inner)
					pv_append_str(out, outsz, &pos, style->tip);
				else
					pv_append_str(out, outsz, &pos, style->filler[full_idx]);
			} else if (i == filled && partial > 0) {
				pv_append_str(out, outsz, &pos, style->filler[partial]);
			} else {
				pv_append_str(out, outsz, &pos, style->filler[0]);
			}
		}
	} else {
		/* Indeterminate bouncing indicator. */
		int travel = inner - style->indicator_w;
		if (travel < 0) travel = 0;
		pos_ind = (int)((long long)(st->last_display_time * 8.0) % (long long)(travel > 0 ? travel * 2 : 1));
		if (pos_ind > travel) pos_ind = travel * 2 - pos_ind;
		for (i = 0; i < pos_ind; i++)
			pv_append_str(out, outsz, &pos, " ");
		pv_append_str(out, outsz, &pos, style->indicator);
		for (i = pos_ind + style->indicator_w; i < inner; i++)
			pv_append_str(out, outsz, &pos, " ");
	}
	pv_append_str(out, outsz, &pos, "]");
	if (after[0])
		pv_append_str(out, outsz, &pos, after);
}

static void pv_refresh_winsize(struct pv_state *st)
{
	struct winsize ws;
	if ((st->flags & OPT_WIDTH) && (st->flags & OPT_HEIGHT))
		return;
	if (isatty(STDERR_FILENO) && ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0) {
		if (!(st->flags & OPT_WIDTH) && ws.ws_col > 0)
			st->width = ws.ws_col;
		if (!(st->flags & OPT_HEIGHT) && ws.ws_row > 0)
			st->height = ws.ws_row;
	}
}

static void pv_write_stderr_all(const char *buf, size_t len)
{
	while (len > 0) {
		ssize_t n = write(STDERR_FILENO, buf, len);
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			return;
		}
		buf += n;
		len -= (size_t)n;
	}
}

static void pv_render_display(struct pv_state *st, double now)
{
	char line[2048];
	char seg[512];
	char left[512];
	char right[512];
	char bar[1024];
	char fmt_buf[256];
	size_t lpos = 0, rpos = 0, pos = 0;
	bool is_lines = (st->flags & (OPT_LINEMODE | OPT_NULLTERM)) != 0;
	bool is_bits = (st->flags & OPT_BITS) != 0 && !is_lines;
	bool is_si = (st->flags & OPT_SI) != 0;
	bool numeric = (st->flags & OPT_NUMERIC) != 0;
	double elapsed = now - st->start_time;
	const char *fmt;

	if (st->no_display)
		return;

	pv_update_rates(st, now);

	if (g_pv_resized) {
		g_pv_resized = 0;
		pv_refresh_winsize(st);
	}

	/* Numeric mode outputs raw percentages (or formatted tokens) one line per update. */
	if (numeric) {
		unsigned long long pct = 0;
		if (st->size_known && st->total_size > 0) {
			pct = (st->transferred * 100ULL) / st->total_size;
			if (pct > 100) pct = 100;
		}
		if (st->flags & OPT_FORMAT) {
			fmt = st->format;
		} else {
			snprintf(line, sizeof(line), "%llu\n", pct);
			pv_write_stderr_all(line, strlen(line));
			return;
		}
	} else {
		fmt = st->format;
	}

	if (fmt && fmt[0]) {
		const char *p = fmt;
		int bar_slot_width = 0;
		size_t used_cols = 0;
		bool has_bar = false;

		/* Pass 1: estimate non-bar width when %p / %{progress} is present. */
		for (p = fmt; *p; p++) {
			if (*p == '%') {
				p++;
				if (*p == 'p')
					has_bar = true;
				else if (*p == '{') {
					if (strncmp(p + 1, "progress}", 9) == 0 ||
					    strncmp(p + 1, "progress-bar-only}", 18) == 0)
						has_bar = true;
					while (*p && *p != '}') p++;
				}
			}
		}

		/* Build token output. */
		p = fmt;
		line[0] = '\0';
		while (*p && pos < sizeof(line) - 2) {
			if (*p != '%') {
				line[pos++] = *p++;
				line[pos] = '\0';
				continue;
			}
			p++;
			seg[0] = '\0';
			if (*p == '%') {
				seg[0] = '%';
				seg[1] = '\0';
				p++;
			} else if (*p == 'b') {
				if (numeric)
					snprintf(seg, sizeof(seg), "%llu", is_bits ? st->transferred * 8ULL : st->transferred);
				else
					pv_fmt_amount(seg, sizeof(seg),
						      is_bits ? (double)st->transferred * 8.0 : (double)st->transferred,
						      "", is_bits ? "b" : "B", is_lines, is_si, "%s");
				p++;
			} else if (*p == 't') {
				if (numeric)
					snprintf(seg, sizeof(seg), "%.4f", elapsed);
				else
					pv_fmt_duration(seg, sizeof(seg), elapsed);
				p++;
			} else if (*p == 'r') {
				if (numeric)
					snprintf(seg, sizeof(seg), "%.4f", is_bits ? st->current_rate * 8.0 : st->current_rate);
				else
					pv_fmt_amount(seg, sizeof(seg),
						      is_bits ? st->current_rate * 8.0 : st->current_rate,
						      "/s", is_bits ? "b/s" : "B/s", is_lines, is_si, "[%s]");
				p++;
			} else if (*p == 'a') {
				if (numeric)
					snprintf(seg, sizeof(seg), "%.4f", is_bits ? st->avg_rate * 8.0 : st->avg_rate);
				else
					pv_fmt_amount(seg, sizeof(seg),
						      is_bits ? st->avg_rate * 8.0 : st->avg_rate,
						      "/s", is_bits ? "b/s" : "B/s", is_lines, is_si, "[%s]");
				p++;
			} else if (*p == 'e') {
				pv_fmt_eta(seg, sizeof(seg), st, false);
				p++;
			} else if (*p == 'I') {
				pv_fmt_eta(seg, sizeof(seg), st, true);
				p++;
			} else if (*p == 'T') {
				int bp = (st->buf_cap > 0) ? (int)((st->buf_used * 100ULL) / st->buf_cap) : 0;
				snprintf(seg, sizeof(seg), "{%3d%%}", bp);
				p++;
			} else if (*p == 'N') {
				if (st->name)
					snprintf(seg, sizeof(seg), "%s:", st->name);
				p++;
			} else if (*p == 'p') {
				if (numeric) {
					unsigned long long pct = (st->size_known && st->total_size > 0)
						? (st->transferred * 100ULL) / st->total_size : 0;
					if (pct > 100) pct = 100;
					snprintf(seg, sizeof(seg), "%llu", pct);
				} else {
					used_cols = pv_utf8_colwidth(line) + 12;
					bar_slot_width = has_bar ? (int)st->width - (int)used_cols : 20;
					if (bar_slot_width < 10) bar_slot_width = 10;
					pv_render_bar(seg, sizeof(seg), st, bar_slot_width, true, true);
				}
				p++;
			} else if (*p == '{') {
				const char *end = strchr(p + 1, '}');
				if (end) {
					size_t klen = (size_t)(end - (p + 1));
					if (klen >= sizeof(fmt_buf)) klen = sizeof(fmt_buf) - 1;
					memcpy(fmt_buf, p + 1, klen);
					fmt_buf[klen] = '\0';
					if (strcmp(fmt_buf, "bytes") == 0)
						pv_fmt_amount(seg, sizeof(seg),
							      is_bits ? (double)st->transferred * 8.0 : (double)st->transferred,
							      "", is_bits ? "b" : "B", is_lines, is_si, "%s");
					else if (strcmp(fmt_buf, "timer") == 0)
						pv_fmt_duration(seg, sizeof(seg), elapsed);
					else if (strcmp(fmt_buf, "eta") == 0)
						pv_fmt_eta(seg, sizeof(seg), st, false);
					else if (strcmp(fmt_buf, "fineta") == 0)
						pv_fmt_eta(seg, sizeof(seg), st, true);
					else if (strcmp(fmt_buf, "rate") == 0)
						pv_fmt_amount(seg, sizeof(seg),
							      is_bits ? st->current_rate * 8.0 : st->current_rate,
							      "/s", is_bits ? "b/s" : "B/s", is_lines, is_si, "[%s]");
					else if (strcmp(fmt_buf, "average-rate") == 0)
						pv_fmt_amount(seg, sizeof(seg),
							      is_bits ? st->avg_rate * 8.0 : st->avg_rate,
							      "/s", is_bits ? "b/s" : "B/s", is_lines, is_si, "[%s]");
					else if (strcmp(fmt_buf, "buffer-percent") == 0)
						snprintf(seg, sizeof(seg), "{%3d%%}",
							 st->buf_cap ? (int)((st->buf_used * 100ULL) / st->buf_cap) : 0);
					else if (strcmp(fmt_buf, "name") == 0 && st->name)
						snprintf(seg, sizeof(seg), "%s:", st->name);
					else if (strcmp(fmt_buf, "progress-amount-only") == 0)
						pv_render_bar(seg, sizeof(seg), st, 20, false, true);
					else if (strcmp(fmt_buf, "progress-bar-only") == 0)
						pv_render_bar(seg, sizeof(seg), st, 30, true, false);
					else if (strcmp(fmt_buf, "progress") == 0)
						pv_render_bar(seg, sizeof(seg), st, 30, true, true);
					p = end + 1;
				} else {
					p++;
				}
			} else if (*p) {
				line[pos++] = '%';
				line[pos++] = *p++;
				line[pos] = '\0';
				continue;
			}
			pv_append_str(line, sizeof(line), &pos, seg);
		}
		if (numeric) {
			pv_append_str(line, sizeof(line), &pos, "\n");
			pv_write_stderr_all(line, pos);
			return;
		}
	} else {
		/* Standard upstream default layout: name bytes timer [rate] [avg] {buf} [bar] pct ETA */
		left[0] = '\0';
		right[0] = '\0';
		if (st->name && st->name[0]) {
			snprintf(seg, sizeof(seg), "%s: ", st->name);
			pv_append_str(left, sizeof(left), &lpos, seg);
		}
		if (st->flags & OPT_BYTES) {
			pv_fmt_amount(seg, sizeof(seg),
				      is_bits ? (double)st->transferred * 8.0 : (double)st->transferred,
				      "", is_bits ? "b" : "B", is_lines, is_si, "%s ");
			pv_append_str(left, sizeof(left), &lpos, seg);
		}
		if (st->flags & OPT_TIMER) {
			pv_fmt_duration(seg, sizeof(seg), elapsed);
			pv_append_str(left, sizeof(left), &lpos, seg);
			pv_append_str(left, sizeof(left), &lpos, " ");
		}
		if (st->flags & OPT_RATE) {
			pv_fmt_amount(seg, sizeof(seg),
				      is_bits ? st->current_rate * 8.0 : st->current_rate,
				      "/s", is_bits ? "b/s" : "B/s", is_lines, is_si, "[%s] ");
			pv_append_str(left, sizeof(left), &lpos, seg);
		}
		if (st->flags & OPT_AVGRATE) {
			pv_fmt_amount(seg, sizeof(seg),
				      is_bits ? st->avg_rate * 8.0 : st->avg_rate,
				      "/s", is_bits ? "b/s" : "B/s", is_lines, is_si, "[%s] ");
			pv_append_str(left, sizeof(left), &lpos, seg);
		}
		if (st->flags & OPT_BUFPCT) {
			int bp = (st->buf_cap > 0) ? (int)((st->buf_used * 100ULL) / st->buf_cap) : 0;
			snprintf(seg, sizeof(seg), "{%3d%%} ", bp);
			pv_append_str(left, sizeof(left), &lpos, seg);
		}

		if (st->flags & OPT_ETA) {
			pv_fmt_eta(seg, sizeof(seg), st, false);
			if (seg[0]) {
				pv_append_str(right, sizeof(right), &rpos, " ");
				pv_append_str(right, sizeof(right), &rpos, seg);
			}
		}
		if (st->flags & OPT_FINETA) {
			pv_fmt_eta(seg, sizeof(seg), st, true);
			if (seg[0]) {
				pv_append_str(right, sizeof(right), &rpos, " ");
				pv_append_str(right, sizeof(right), &rpos, seg);
			}
		}

		line[0] = '\0';
		pv_append_str(line, sizeof(line), &pos, left);
		if (st->flags & OPT_PROGRESS) {
			int used = (int)pv_utf8_colwidth(left) + (int)pv_utf8_colwidth(right);
			int avail = (int)st->width - used;
			if (avail >= 8) {
				pv_render_bar(bar, sizeof(bar), st, avail, true, true);
				pv_append_str(line, sizeof(line), &pos, bar);
			}
		}
		pv_append_str(line, sizeof(line), &pos, right);
	}

	{
		size_t cur_w = pv_utf8_colwidth(line);
		char outbuf[2200];
		size_t opos = 0;

		outbuf[opos++] = '\r';
		if (pos > sizeof(outbuf) - 64)
			pos = sizeof(outbuf) - 64;
		memcpy(outbuf + opos, line, pos);
		opos += pos;
		/* Pad trailing spaces to erase remnants of longer previous line. */
		while (cur_w < st->prev_line_width && opos < sizeof(outbuf) - 2) {
			outbuf[opos++] = ' ';
			cur_w++;
		}
		st->prev_line_width = pv_utf8_colwidth(line);
		pv_write_stderr_all(outbuf, opos);
		st->wrote_output = true;
	}
}

static unsigned long long pv_calc_file_size(int fd)
{
	struct stat sb;
	if (fstat(fd, &sb) != 0)
		return 0;
	if (S_ISREG(sb.st_mode))
		return (unsigned long long)sb.st_size;
	if (S_ISBLK(sb.st_mode)) {
#ifdef BLKGETSIZE64
		uint64_t bsz = 0;
		if (ioctl(fd, BLKGETSIZE64, &bsz) == 0 && bsz > 0)
			return (unsigned long long)bsz;
#endif
		{
			off_t end = lseek(fd, 0, SEEK_END);
			lseek(fd, 0, SEEK_SET);
			if (end > 0)
				return (unsigned long long)end;
		}
	}
	return 0;
}

static unsigned long long pv_calc_total_size(int argc, char **argv, bool linemode)
{
	unsigned long long total = 0;
	int i;

	if (linemode)
		return 0;
	if (argc == 0) {
		return pv_calc_file_size(STDIN_FILENO);
	}
	for (i = 0; i < argc; i++) {
		int fd;
		unsigned long long sz;
		if (strcmp(argv[i], "-") == 0) {
			sz = pv_calc_file_size(STDIN_FILENO);
			if (sz == 0)
				return 0;
			total += sz;
			continue;
		}
		fd = open(argv[i], O_RDONLY);
		if (fd < 0)
			return 0;
		sz = pv_calc_file_size(fd);
		close(fd);
		if (sz == 0)
			return 0;
		total += sz;
	}
	return total;
}

static bool pv_is_all_zero(const unsigned char *buf, size_t n)
{
	const unsigned long *w;
	size_t i = 0;

	while (i < n && (((uintptr_t)(buf + i)) & (sizeof(unsigned long) - 1)) != 0) {
		if (buf[i++] != 0)
			return false;
	}
	w = (const unsigned long *)(buf + i);
	while (i + sizeof(unsigned long) <= n) {
		if (*w++ != 0)
			return false;
		i += sizeof(unsigned long);
	}
	while (i < n) {
		if (buf[i++] != 0)
			return false;
	}
	return true;
}

static unsigned long long pv_count_delim(const unsigned char *buf, size_t n, unsigned char delim)
{
	unsigned long long cnt = 0;
	const unsigned char *p = buf;
	const unsigned char *end = buf + n;
	while (p < end) {
		const unsigned char *hit = (const unsigned char *)memchr(p, delim, (size_t)(end - p));
		if (!hit)
			break;
		cnt++;
		p = hit + 1;
	}
	return cnt;
}

static int pv_write_pidfile(const char *path)
{
	FILE *fp = fopen(path, "w");
	if (!fp) {
		bb_perror_msg("%s", path);
		return 1;
	}
	fprintf(fp, "%d\n", (int)getpid());
	fclose(fp);
	return 0;
}

static int pv_transfer_fd(struct pv_state *st, int in_fd, const char *label, unsigned char *buf)
{
	bool is_lines = (st->flags & (OPT_LINEMODE | OPT_NULLTERM)) != 0;
	unsigned char delim = (st->flags & OPT_NULLTERM) ? '\0' : '\n';
	unsigned long long bytes_written = 0;
	double rate_budget_start = pv_now_sec();
	double bytes_since_budget = 0.0;
	bool stop_at_size = (st->flags & OPT_STOPSIZE) != 0 && st->size_known;

	while (!g_pv_stop) {
		size_t to_read = st->bufsize;
		ssize_t nread;
		double now;

		if (stop_at_size && !is_lines) {
			if (st->transferred >= st->total_size)
				break;
			if (st->total_size - st->transferred < (unsigned long long)to_read)
				to_read = (size_t)(st->total_size - st->transferred);
		}
		if (st->rate_limit > 0.0) {
			size_t lim = (size_t)(st->rate_limit * 0.1);
			if (lim < 512) lim = 512;
			if (lim < to_read) to_read = lim;
		}

		nread = read(in_fd, buf, to_read);
		if (nread < 0) {
			if (errno == EINTR)
				continue;
			if (st->flags & OPT_SKIPERR) {
				bb_perror_msg("%s", label);
				continue;
			}
			bb_perror_msg("%s", label);
			return 1;
		}
		if (nread == 0)
			break;

		st->buf_used = (unsigned long long)nread;

		if (!st->opt_discard) {
			size_t n = (size_t)nread;
			if (st->opt_sparse && st->out_is_reg && pv_is_all_zero(buf, n)) {
				if (lseek(st->out_fd, (off_t)n, SEEK_CUR) < 0) {
					if (full_write(st->out_fd, buf, n) != (ssize_t)n) {
						if (errno != EPIPE)
							bb_perror_msg("write");
						return 1;
					}
					st->sparse_dirty = false;
				} else {
					st->sparse_dirty = true;
				}
			} else {
				if (full_write(st->out_fd, buf, n) != (ssize_t)n) {
					if (errno != EPIPE)
						bb_perror_msg("write");
					return 1;
				}
				st->sparse_dirty = false;
			}
			if (st->opt_sync) {
#if defined(_POSIX_SYNCHRONIZED_IO) && _POSIX_SYNCHRONIZED_IO > 0
				fdatasync(st->out_fd);
#else
				fsync(st->out_fd);
#endif
			}
		}

		bytes_written += (unsigned long long)nread;
		bytes_since_budget += (double)nread;
		if (is_lines)
			st->transferred += pv_count_delim(buf, (size_t)nread, delim);
		else
			st->transferred += (unsigned long long)nread;
		st->buf_used = 0;

		if (!st->first_byte_seen) {
			st->first_byte_seen = true;
		}

		now = pv_now_sec();
		/* Rate limiting sleep. */
		if (st->rate_limit > 0.0) {
			double expected = bytes_since_budget / st->rate_limit;
			double elapsed = now - rate_budget_start;
			if (expected > elapsed) {
				pv_sleep_sec(expected - elapsed);
				now = pv_now_sec();
				elapsed = now - rate_budget_start;
			}
			if (elapsed > 2.0) {
				rate_budget_start = now;
				bytes_since_budget = 0.0;
			}
		}

		if (!st->no_display) {
			bool ready = true;
			if ((st->flags & OPT_WAIT) && !st->first_byte_seen)
				ready = false;
			if ((st->flags & OPT_DELAY) && (now - st->start_time) < st->delay_start)
				ready = false;
			if (ready && (!st->display_started || (now - st->last_display_time) >= st->interval)) {
				st->display_started = true;
				pv_render_display(st, now);
			}
		}

		if (stop_at_size && st->transferred >= st->total_size)
			break;
	}

	(void)bytes_written;
	return 0;
}

static void pv_print_stats(const struct pv_state *st, double elapsed)
{
	char tot_s[64], rate_s[64], dur_s[48];
	bool is_lines = (st->flags & (OPT_LINEMODE | OPT_NULLTERM)) != 0;
	bool is_bits = (st->flags & OPT_BITS) != 0 && !is_lines;
	bool is_si = (st->flags & OPT_SI) != 0;
	double avg = (elapsed > 0.0001) ? ((double)st->transferred / elapsed) : 0.0;

	pv_fmt_amount(tot_s, sizeof(tot_s),
		      is_bits ? (double)st->transferred * 8.0 : (double)st->transferred,
		      "", is_bits ? "b" : "B", is_lines, is_si, "%s");
	pv_fmt_amount(rate_s, sizeof(rate_s),
		      is_bits ? avg * 8.0 : avg,
		      "/s", is_bits ? "b/s" : "B/s", is_lines, is_si, "%s");
	pv_fmt_duration(dur_s, sizeof(dur_s), elapsed);

	fprintf(stderr, "%s %s [%s]\n", tot_s, dur_s, rate_s);
}

int pv_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int pv_main(int argc, char **argv)
{
	static const char pv_optstring[] = "pteIrabTF:nq8kWD:s:gl0i:m:w:H:N:u:vfo:L:B:ESYOXP:";
	struct pv_state st;
	unsigned char *buf = NULL;
	const char *delay_s = NULL, *size_s = NULL, *interval_s = NULL;
	const char *avgwin_s = NULL, *width_s = NULL, *height_s = NULL;
	const char *style_s = NULL, *ratelimit_s = NULL, *bufsize_s = NULL;
	int ret = 0;
	int opt;
	int i;
	struct stat out_sb;
	double end_time;

	memset(&st, 0, sizeof(st));
	st.interval = PV_DEFAULT_INTERVAL;
	st.avg_window = PV_DEFAULT_AVG_WIN;
	st.width = 80;
	st.height = 25;
	st.bufsize = PV_DEFAULT_BUFSIZE;
	st.out_fd = STDOUT_FILENO;
	st.style = &g_barstyles[0];

	g_pv_stop = 0;
	g_pv_resized = 0;

	optind = 1;
	while ((opt = getopt(argc, argv, pv_optstring)) != -1) {
		switch (opt) {
		case 'p': st.flags |= OPT_PROGRESS; break;
		case 't': st.flags |= OPT_TIMER; break;
		case 'e': st.flags |= OPT_ETA; break;
		case 'I': st.flags |= OPT_FINETA; break;
		case 'r': st.flags |= OPT_RATE; break;
		case 'a': st.flags |= OPT_AVGRATE; break;
		case 'b': st.flags |= OPT_BYTES; break;
		case 'T': st.flags |= OPT_BUFPCT; break;
		case 'F': st.flags |= OPT_FORMAT; st.format = optarg; break;
		case 'n': st.flags |= OPT_NUMERIC; break;
		case 'q': st.flags |= OPT_QUIET; break;
		case '8': st.flags |= OPT_BITS; break;
		case 'k': st.flags |= OPT_SI; break;
		case 'W': st.flags |= OPT_WAIT; break;
		case 'D': st.flags |= OPT_DELAY; delay_s = optarg; break;
		case 's': st.flags |= OPT_SIZE; size_s = optarg; break;
		case 'g': st.flags |= OPT_GAUGE; break;
		case 'l': st.flags |= OPT_LINEMODE; break;
		case '0': st.flags |= (OPT_NULLTERM | OPT_LINEMODE); break;
		case 'i': st.flags |= OPT_INTERVAL; interval_s = optarg; break;
		case 'm': st.flags |= OPT_AVGWIN; avgwin_s = optarg; break;
		case 'w': st.flags |= OPT_WIDTH; width_s = optarg; break;
		case 'H': st.flags |= OPT_HEIGHT; height_s = optarg; break;
		case 'N': st.flags |= OPT_NAME; st.name = optarg; break;
		case 'u': st.flags |= OPT_BARSTYLE; style_s = optarg; break;
		case 'v': st.flags |= OPT_STATS; break;
		case 'f': st.flags |= OPT_FORCE; break;
		case 'o': st.flags |= OPT_OUTPUT; st.output_path = optarg; break;
		case 'L': st.flags |= OPT_RATELIMIT; ratelimit_s = optarg; break;
		case 'B': st.flags |= OPT_BUFSIZE; bufsize_s = optarg; break;
		case 'E': st.flags |= OPT_SKIPERR; break;
		case 'S': st.flags |= OPT_STOPSIZE; break;
		case 'Y': st.opt_sync = true; break;
		case 'O': st.opt_sparse = true; break;
		case 'X': st.opt_discard = true; break;
		case 'P': st.pidfile = optarg; break;
		default:
			bb_show_usage();
		}
	}

	argc -= optind;
	argv += optind;

	/* Default upstream display flags when none specified. */
	if (!(st.flags & (OPT_PROGRESS | OPT_TIMER | OPT_ETA | OPT_FINETA |
			  OPT_RATE | OPT_AVGRATE | OPT_BYTES | OPT_BUFPCT |
			  OPT_FORMAT | OPT_NUMERIC | OPT_QUIET))) {
		st.flags |= (OPT_PROGRESS | OPT_TIMER | OPT_ETA | OPT_RATE | OPT_BYTES);
	}

	if (delay_s) {
		st.delay_start = strtod(delay_s, NULL);
		if (st.delay_start < 0.0) st.delay_start = 0.0;
	}
	if (interval_s) {
		st.interval = strtod(interval_s, NULL);
		if (st.interval < PV_MIN_INTERVAL) st.interval = PV_MIN_INTERVAL;
		if (st.interval > PV_MAX_INTERVAL) st.interval = PV_MAX_INTERVAL;
	}
	if (avgwin_s) {
		st.avg_window = strtod(avgwin_s, NULL);
		if (st.avg_window < 1.0) st.avg_window = 1.0;
	}
	if (width_s) {
		int w = atoi(width_s);
		if (w > 0) st.width = (unsigned)w;
	}
	if (height_s) {
		int h = atoi(height_s);
		if (h > 0) st.height = (unsigned)h;
	}
	if (style_s)
		st.style = pv_find_barstyle(style_s);
	if (ratelimit_s)
		pv_parse_size(ratelimit_s, (st.flags & OPT_SI) != 0, &st.rate_limit);
	if (bufsize_s) {
		unsigned long long bsz = pv_parse_size(bufsize_s, (st.flags & OPT_SI) != 0, NULL);
		if (bsz < PV_MIN_BUFSIZE) bsz = PV_MIN_BUFSIZE;
		if (bsz > PV_MAX_BUFSIZE) bsz = PV_MAX_BUFSIZE;
		st.bufsize = (size_t)bsz;
	}
	st.buf_cap = st.bufsize;

	if (size_s) {
		st.total_size = pv_parse_size(size_s, (st.flags & OPT_SI) != 0, NULL);
		st.size_known = (st.total_size > 0);
	} else {
		st.total_size = pv_calc_total_size(argc, argv, (st.flags & (OPT_LINEMODE | OPT_NULLTERM)) != 0);
		st.size_known = (st.total_size > 0);
	}

	if (st.flags & OPT_QUIET) {
		st.no_display = true;
	} else if (!isatty(STDERR_FILENO) && !(st.flags & (OPT_FORCE | OPT_NUMERIC))) {
		st.no_display = true;
	}

	pv_refresh_winsize(&st);

	if (st.output_path && strcmp(st.output_path, "-") != 0) {
		st.out_fd = xopen(st.output_path, O_WRONLY | O_CREAT | O_TRUNC);
	}
	if (fstat(st.out_fd, &out_sb) == 0 && S_ISREG(out_sb.st_mode))
		st.out_is_reg = true;

	if (st.pidfile && pv_write_pidfile(st.pidfile) != 0) {
		if (st.out_fd != STDOUT_FILENO) close(st.out_fd);
		return 1;
	}

	signal(SIGINT, pv_sig_handler);
	signal(SIGTERM, pv_sig_handler);
	signal(SIGHUP, pv_sig_handler);
	signal(SIGWINCH, pv_sig_handler);
	signal(SIGPIPE, pv_sig_handler);

	buf = xmalloc(st.bufsize);
	st.start_time = pv_now_sec();
	st.last_display_time = st.start_time;

	if (argc == 0) {
		ret |= pv_transfer_fd(&st, STDIN_FILENO, "(stdin)", buf);
	} else {
		for (i = 0; i < argc && !g_pv_stop; i++) {
			if (strcmp(argv[i], "-") == 0) {
				ret |= pv_transfer_fd(&st, STDIN_FILENO, "(stdin)", buf);
			} else {
				int fd = open(argv[i], O_RDONLY);
				if (fd < 0) {
					bb_perror_msg("%s", argv[i]);
					ret = 1;
					continue;
				}
				ret |= pv_transfer_fd(&st, fd, argv[i], buf);
				close(fd);
			}
		}
	}

	end_time = pv_now_sec();
	st.final_update = true;
	if (!st.no_display) {
		bool show_final = true;
		if ((st.flags & OPT_WAIT) && !st.first_byte_seen)
			show_final = false;
		if ((st.flags & OPT_DELAY) && (end_time - st.start_time) < st.delay_start)
			show_final = false;
		if (show_final)
			pv_render_display(&st, end_time);
	}
	if (st.wrote_output && !(st.flags & OPT_NUMERIC))
		pv_write_stderr_all("\n", 1);

	if (st.flags & OPT_STATS)
		pv_print_stats(&st, end_time - st.start_time);

	if (st.sparse_dirty && st.out_is_reg) {
		off_t cur = lseek(st.out_fd, 0, SEEK_CUR);
		if (cur > 0) {
			if (ftruncate(st.out_fd, cur) != 0)
				bb_perror_msg("ftruncate");
		}
	}

	free(buf);
	if (st.out_fd != STDOUT_FILENO)
		close(st.out_fd);
	if (st.pidfile)
		unlink(st.pidfile);

	return ret;
}

