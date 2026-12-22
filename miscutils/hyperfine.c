/* vi: set sw=4 ts=4: */
/*
 * hyperfine - command-line benchmarking tool.
 *
 * Single-file native BusyBox applet ported from upstream sharkdp/hyperfine
 * (v2.0.0, https://github.com/sharkdp/hyperfine, which is written in Rust).
 * Preserves upstream statistical methodology: wait4() resource usage,
 * monotonic wall-clock timing, shell overhead calibration, warmup runs,
 * modified Z-score outlier detection (1.4826 * 10.0), relative speed with
 * propagated uncertainty, parameter substitution, and JSON/Markdown/CSV export.
 *
 * Licensed under MIT OR Apache-2.0 (matching upstream sharkdp/hyperfine).
 */

//config:config HYPERFINE
//config:	bool "hyperfine (command-line benchmarking tool)"
//config:	default y
//config:	help
//config:	Statistical command-line benchmarking tool ported from
//config:	sharkdp/hyperfine.
//config:	Measures wall-clock, user, system CPU time, and max RSS via wait4().
//config:	Supports warmup, calibration, outlier detection, relative speed
//config:	comparison, setup/prepare/conclude/cleanup hooks, parameter scans,
//config:	and JSON/Markdown/CSV export.

//applet:IF_HYPERFINE(APPLET(hyperfine, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_HYPERFINE) += hyperfine.o

//usage:#define hyperfine_trivial_usage
//usage:       "[OPTIONS] CMD..."
//usage:#define hyperfine_full_usage "\n\n"
//usage:       "Benchmark commands statistically (ported from sharkdp/hyperfine 2.0.0)\n"
//usage:     "\n	-w, --warmup NUM		Warmup runs before timing (default 0)"
//usage:     "\n	-m, --min-runs NUM		Minimum number of runs (default 10)"
//usage:     "\n	-M, --max-runs NUM		Maximum number of runs"
//usage:     "\n	-r, --runs NUM			Exact number of runs"
//usage:     "\n	-s, --setup CMD			Run once before each command series"
//usage:     "\n	-p, --prepare CMD		Run before each timing run"
//usage:     "\n	-C, --conclude CMD		Run after each timing run"
//usage:     "\n	-c, --cleanup CMD		Run once after each command series"
//usage:     "\n	-n, --command-name NAME		Custom display name (repeatable)"
//usage:     "\n	-L, --parameter-list VAR VALS	Comma-separated values for {VAR}"
//usage:     "\n	-P, --parameter-scan VAR LO HI	Integer/float range for {VAR}"
//usage:     "\n	-D, --parameter-step-size STEP	Step size for --parameter-scan (default 1)"
//usage:     "\n	-S, --shell SHELL		Shell to execute commands ('none' for direct)"
//usage:     "\n	-i, --ignore-failure		Ignore non-zero exit codes"
//usage:     "\n	    --show-output		Do not silence child stdout/stderr"
//usage:     "\n	    --min-benchmarking-time SEC	Target minimum time per command (default 3.0)"
//usage:     "\n	    --reference CMD		Reference command for comparison"
//usage:     "\n	    --style auto|basic|none	Output style"
//usage:     "\n	    --export-json FILE		Export results as JSON"
//usage:     "\n	    --export-markdown FILE	Export results as Markdown table"
//usage:     "\n	    --export-csv FILE		Export results as CSV"

#include "libbb.h"
#include <getopt.h>
#include <time.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <float.h>

/* Constants directly from upstream sharkdp/hyperfine 2.0.0. */
#define HF_OUTLIER_THRESHOLD       (1.4826 * 10.0)
#define HF_MIN_EXECUTION_TIME      0.005
#define HF_DEFAULT_MIN_RUNS        10
#define HF_DEFAULT_MIN_BENCH_TIME  3.0
#define HF_SHELL_CALIBRATION_RUNS  5
#define HF_MAX_NAMES               64
#define HF_MAX_PARAMS              128

enum {
	STYLE_AUTO  = 0,
	STYLE_BASIC = 1,
	STYLE_NONE  = 2,
};

struct hf_stats {
	size_t count;
	double mean;
	double stddev;
	double median;
	double min;
	double max;
};

struct hf_run {
	double wall;
	double user;
	double sys;
	double max_rss; /* bytes (Linux ru_maxrss * 1024) */
	int exit_code;
};

struct hf_result {
	char *command;
	char *name;
	char *display_name;
	struct hf_run *runs;
	size_t nruns;
	struct hf_stats wall;
	struct hf_stats user;
	struct hf_stats sys;
	struct hf_stats rss;
	bool any_failed;
};

struct hf_opts {
	long warmup;
	long min_runs;
	long max_runs;
	double min_bench_time;
	const char *setup_cmd;
	const char *prepare_cmd;
	const char *conclude_cmd;
	const char *cleanup_cmd;
	const char *shell;
	const char *reference_cmd;
	const char *export_json;
	const char *export_md;
	const char *export_csv;
	const char *param_var;
	const char *param_list;
	const char *param_lo;
	const char *param_hi;
	const char *param_step;
	const char *names[HF_MAX_NAMES];
	size_t nnames;
	bool ignore_failure;
	bool show_output;
	int style;
	bool use_color;
};

static volatile sig_atomic_t g_hf_stop;
static volatile pid_t g_hf_child;

static void hf_sig_handler(int sig)
{
	g_hf_stop = 1;
	if (g_hf_child > 0)
		kill(g_hf_child, sig);
}

/* Pure-C sqrt (no -lm dependency required for BusyBox linking). */
static double hf_sqrt(double x)
{
	double g;
	int i;
	if (x <= 0.0)
		return 0.0;
	g = (x >= 1.0) ? x : 1.0;
	for (i = 0; i < 64; i++) {
		double next = 0.5 * (g + x / g);
		if (next == g)
			break;
		g = next;
	}
	return g;
}

static double hf_fabs(double x)
{
	return (x < 0.0) ? -x : x;
}

static double hf_now_sec(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
	return 0.0;
}

static int hf_cmp_double(const void *a, const void *b)
{
	double da = *(const double *)a;
	double db = *(const double *)b;
	return (da > db) - (da < db);
}

static struct hf_stats hf_compute_stats(const double *vals, size_t n)
{
	struct hf_stats s;
	double *sorted;
	double sum = 0.0, sq = 0.0;
	size_t i;

	memset(&s, 0, sizeof(s));
	s.count = n;
	if (n == 0)
		return s;

	s.min = vals[0];
	s.max = vals[0];
	for (i = 0; i < n; i++) {
		sum += vals[i];
		if (vals[i] < s.min) s.min = vals[i];
		if (vals[i] > s.max) s.max = vals[i];
	}
	s.mean = sum / (double)n;

	if (n > 1) {
		for (i = 0; i < n; i++) {
			double d = vals[i] - s.mean;
			sq += d * d;
		}
		s.stddev = hf_sqrt(sq / (double)(n - 1));
	} else {
		s.stddev = 0.0;
	}

	sorted = xmalloc(n * sizeof(double));
	memcpy(sorted, vals, n * sizeof(double));
	qsort(sorted, n, sizeof(double), hf_cmp_double);
	if (n % 2 == 0)
		s.median = 0.5 * (sorted[n / 2 - 1] + sorted[n / 2]);
	else
		s.median = sorted[n / 2];
	free(sorted);
	return s;
}

/* Modified Z-scores matching upstream sharkdp/hyperfine quantity/statistics.rs. */
static void hf_modified_zscores(const double *xs, size_t n, double *out_scores)
{
	double *tmp;
	double med, mad;
	size_t i;

	if (n == 0)
		return;
	tmp = xmalloc(n * sizeof(double));
	memcpy(tmp, xs, n * sizeof(double));
	qsort(tmp, n, sizeof(double), hf_cmp_double);
	med = (n % 2 == 0) ? 0.5 * (tmp[n / 2 - 1] + tmp[n / 2]) : tmp[n / 2];

	for (i = 0; i < n; i++)
		tmp[i] = hf_fabs(xs[i] - med);
	qsort(tmp, n, sizeof(double), hf_cmp_double);
	mad = (n % 2 == 0) ? 0.5 * (tmp[n / 2 - 1] + tmp[n / 2]) : tmp[n / 2];
	free(tmp);

	if (mad <= 0.0)
		mad = DBL_EPSILON;
	for (i = 0; i < n; i++)
		out_scores[i] = (xs[i] - med) / mad;
}

static size_t hf_count_outliers(const double *xs, size_t n, bool *first_is_slow)
{
	double *scores;
	size_t i, count = 0;

	if (first_is_slow)
		*first_is_slow = false;
	if (n < 3)
		return 0;
	scores = xmalloc(n * sizeof(double));
	hf_modified_zscores(xs, n, scores);
	if (first_is_slow && scores[0] > HF_OUTLIER_THRESHOLD)
		*first_is_slow = true;
	for (i = 0; i < n; i++) {
		if (hf_fabs(scores[i]) > HF_OUTLIER_THRESHOLD)
			count++;
	}
	free(scores);
	return count;
}

static char *hf_strdup(const char *s)
{
	size_t len = strlen(s);
	char *p = xmalloc(len + 1);
	memcpy(p, s, len + 1);
	return p;
}

static char *hf_replace_param(const char *tmpl, const char *var, const char *val)
{
	char needle[128];
	size_t nlen, vlen, count = 0, outlen;
	const char *p, *hit;
	char *out, *w;

	if (!var || !val)
		return hf_strdup(tmpl);
	snprintf(needle, sizeof(needle), "{%s}", var);
	nlen = strlen(needle);
	vlen = strlen(val);

	for (p = tmpl; (hit = strstr(p, needle)) != NULL; p = hit + nlen)
		count++;
	if (count == 0)
		return hf_strdup(tmpl);

	outlen = strlen(tmpl) + count * vlen;
	out = xmalloc(outlen + 1);
	w = out;
	for (p = tmpl; (hit = strstr(p, needle)) != NULL; p = hit + nlen) {
		size_t chunk = (size_t)(hit - p);
		memcpy(w, p, chunk);
		w += chunk;
		memcpy(w, val, vlen);
		w += vlen;
	}
	{
		size_t tail = strlen(p);
		memcpy(w, p, tail + 1);
	}
	return out;
}

/* Split command into argv[] when --shell none is used. */
static char **hf_split_cmd(const char *cmd, char **buf_out)
{
	char *copy = hf_strdup(cmd);
	size_t cap = 16, argc = 0;
	char **argv = xmalloc(cap * sizeof(char *));
	char *p = copy;

	while (*p) {
		char quote = 0;
		while (*p == ' ' || *p == '\t')
			p++;
		if (!*p)
			break;
		if (argc + 2 > cap) {
			cap *= 2;
			argv = realloc(argv, cap * sizeof(char *));
			if (!argv) abort();
		}
		if (*p == '\'' || *p == '"') {
			quote = *p++;
			argv[argc++] = p;
			while (*p && *p != quote)
				p++;
			if (*p)
				*p++ = '\0';
		} else {
			argv[argc++] = p;
			while (*p && *p != ' ' && *p != '\t')
				p++;
			if (*p)
				*p++ = '\0';
		}
	}
	argv[argc] = NULL;
	*buf_out = copy;
	return argv;
}

static int hf_exec_once(const char *cmd, const struct hf_opts *opts,
			struct hf_run *out, bool force_silence)
{
	double t0, t1;
	pid_t pid;
	int status = 0;
	struct rusage ru;
	bool use_shell = !(opts->shell && strcmp(opts->shell, "none") == 0);
	bool silence = force_silence || !opts->show_output;

	memset(out, 0, sizeof(*out));
	memset(&ru, 0, sizeof(ru));

	t0 = hf_now_sec();
	pid = fork();
	if (pid < 0) {
		bb_perror_msg("fork");
		return -1;
	}
	if (pid == 0) {
		int null_fd = open("/dev/null", O_RDWR);
		if (null_fd >= 0) {
			dup2(null_fd, STDIN_FILENO);
			if (silence) {
				dup2(null_fd, STDOUT_FILENO);
				dup2(null_fd, STDERR_FILENO);
			}
			if (null_fd > STDERR_FILENO)
				close(null_fd);
		}
		if (use_shell) {
			const char *sh = opts->shell ? opts->shell : "sh";
			execlp(sh, sh, "-c", cmd, (char *)NULL);
		} else {
			char *buf = NULL;
			char **av = hf_split_cmd(cmd, &buf);
			if (av[0])
				execvp(av[0], av);
			free(av);
			free(buf);
		}
		_exit(127);
	}

	g_hf_child = pid;
	while (wait4(pid, &status, 0, &ru) < 0) {
		if (errno != EINTR) {
			g_hf_child = 0;
			bb_perror_msg("wait4");
			return -1;
		}
	}
	g_hf_child = 0;
	t1 = hf_now_sec();

	out->wall = (t1 > t0) ? (t1 - t0) : 0.0;
	out->user = (double)ru.ru_utime.tv_sec + (double)ru.ru_utime.tv_usec * 1e-6;
	out->sys  = (double)ru.ru_stime.tv_sec + (double)ru.ru_stime.tv_usec * 1e-6;
	out->max_rss = (double)ru.ru_maxrss * 1024.0;
	if (WIFEXITED(status))
		out->exit_code = WEXITSTATUS(status);
	else if (WIFSIGNALED(status))
		out->exit_code = 128 + WTERMSIG(status);
	else
		out->exit_code = -1;
	return 0;
}

static double hf_calibrate_shell_overhead(const struct hf_opts *opts)
{
	double sum = 0.0;
	int i, ok = 0;
	struct hf_run r;

	if (opts->shell && strcmp(opts->shell, "none") == 0)
		return 0.0;
	for (i = 0; i < HF_SHELL_CALIBRATION_RUNS && !g_hf_stop; i++) {
		if (hf_exec_once(":", opts, &r, true) == 0 && r.exit_code == 0) {
			sum += r.wall;
			ok++;
		}
	}
	return (ok > 0) ? (sum / (double)ok) : 0.0;
}

static void hf_fmt_time_auto(double sec, double ref_sec, char *val_buf, size_t vsz,
			     const char **unit_out)
{
	double s = (ref_sec > 0.0) ? ref_sec : sec;
	if (s < 1e-3) {
		snprintf(val_buf, vsz, "%.1f", sec * 1e6);
		*unit_out = "µs";
	} else if (s < 1.0) {
		snprintf(val_buf, vsz, "%.1f", sec * 1e3);
		*unit_out = "ms";
	} else {
		snprintf(val_buf, vsz, "%.3f", sec);
		*unit_out = "s";
	}
}

static void hf_fmt_bytes(double bytes, char *val_buf, size_t vsz, const char **unit_out)
{
	if (bytes < 1024.0) {
		snprintf(val_buf, vsz, "%.0f", bytes);
		*unit_out = "B";
	} else if (bytes < 1024.0 * 1024.0) {
		snprintf(val_buf, vsz, "%.1f", bytes / 1024.0);
		*unit_out = "KiB";
	} else if (bytes < 1024.0 * 1024.0 * 1024.0) {
		snprintf(val_buf, vsz, "%.1f", bytes / (1024.0 * 1024.0));
		*unit_out = "MiB";
	} else {
		snprintf(val_buf, vsz, "%.2f", bytes / (1024.0 * 1024.0 * 1024.0));
		*unit_out = "GiB";
	}
}

static void hf_print_progress(const struct hf_opts *opts, const char *label,
			      size_t done, size_t total, double est_sec)
{
	char vb[32];
	const char *u = "s";
	if (opts->style != STYLE_AUTO || !isatty(STDERR_FILENO))
		return;
	hf_fmt_time_auto(est_sec, est_sec, vb, sizeof(vb), &u);
	fprintf(stderr, "\r %s: %zu/%zu (est. %s %s)   ", label, done, total, vb, u);
	fflush(stderr);
}

static void hf_clear_progress(const struct hf_opts *opts)
{
	if (opts->style == STYLE_AUTO && isatty(STDERR_FILENO))
		fprintf(stderr, "\r\033[2K");
}

static int hf_run_intermediate(const char *cmd, const char *kind, const struct hf_opts *opts,
			       double *wall_out)
{
	struct hf_run r;
	if (!cmd) {
		if (wall_out) *wall_out = 0.0;
		return 0;
	}
	if (hf_exec_once(cmd, opts, &r, false) != 0)
		return -1;
	if (r.exit_code != 0) {
		bb_error_msg("the %s command failed (exit code %d): %s", kind, r.exit_code, cmd);
		return -1;
	}
	if (wall_out)
		*wall_out = r.wall;
	return 0;
}

static int hf_benchmark_one(size_t idx, const char *cmd, const char *display_name,
			    const char *custom_name, const struct hf_opts *opts,
			    double overhead, struct hf_result *res,
			    const struct hf_result *ref)
{
	double prep_overhead = 0.0, conc_overhead = 0.0;
	double *walls = NULL, *users = NULL, *syss = NULL, *rsss = NULL;
	struct hf_run r;
	size_t target, cap, i;
	long wi;
	double running_sum = 0.0;
	bool first_slow = false;
	size_t outliers;
	char vb[32], sb[32], minb[32], maxb[32], ub[32], sysb[32], rssb[32];
	const char *tu = "ms", *ru = "MiB";

	memset(res, 0, sizeof(*res));
	res->command = hf_strdup(cmd);
	res->name = custom_name ? hf_strdup(custom_name) : NULL;
	res->display_name = hf_strdup(display_name);

	if (opts->setup_cmd && hf_run_intermediate(opts->setup_cmd, "setup", opts, NULL) != 0)
		return -1;

	/* Warmup runs. */
	for (wi = 0; wi < opts->warmup && !g_hf_stop; wi++) {
		if (hf_run_intermediate(opts->prepare_cmd, "prepare", opts, NULL) != 0)
			return -1;
		if (hf_exec_once(cmd, opts, &r, true) != 0)
			return -1;
		if (r.exit_code != 0 && !opts->ignore_failure) {
			bb_error_msg("command terminated with non-zero exit code %d: %s", r.exit_code, cmd);
			return -1;
		}
		if (hf_run_intermediate(opts->conclude_cmd, "conclude", opts, NULL) != 0)
			return -1;
	}

	/* Initial timing run to estimate total count. */
	if (hf_run_intermediate(opts->prepare_cmd, "prepare", opts, &prep_overhead) != 0)
		return -1;
	if (hf_exec_once(cmd, opts, &r, false) != 0)
		return -1;
	if (r.exit_code != 0) {
		res->any_failed = true;
		if (!opts->ignore_failure) {
			bb_error_msg("command terminated with non-zero exit code %d: %s", r.exit_code, cmd);
			return -1;
		}
	}
	if (hf_run_intermediate(opts->conclude_cmd, "conclude", opts, &conc_overhead) != 0)
		return -1;

	{
		double est_iter = r.wall + overhead + prep_overhead + conc_overhead;
		long auto_runs = (est_iter > 1e-6)
			? (long)(opts->min_bench_time / est_iter)
			: opts->min_runs;
		if (auto_runs < opts->min_runs)
			auto_runs = opts->min_runs;
		if (opts->max_runs > 0 && auto_runs > opts->max_runs)
			auto_runs = opts->max_runs;
		target = (size_t)auto_runs;
	}

	cap = target;
	res->runs = xmalloc(cap * sizeof(struct hf_run));
	res->runs[0] = r;
	res->nruns = 1;
	running_sum = r.wall;

	hf_print_progress(opts, display_name, 1, target, r.wall);

	for (i = 1; i < target && !g_hf_stop; i++) {
		if (hf_run_intermediate(opts->prepare_cmd, "prepare", opts, NULL) != 0)
			return -1;
		if (hf_exec_once(cmd, opts, &r, false) != 0)
			return -1;
		if (r.exit_code != 0) {
			res->any_failed = true;
			if (!opts->ignore_failure) {
				bb_error_msg("command terminated with non-zero exit code %d: %s", r.exit_code, cmd);
				return -1;
			}
		}
		if (hf_run_intermediate(opts->conclude_cmd, "conclude", opts, NULL) != 0)
			return -1;
		res->runs[res->nruns++] = r;
		running_sum += r.wall;
		hf_print_progress(opts, display_name, res->nruns, target, running_sum / (double)res->nruns);
	}
	hf_clear_progress(opts);

	if (opts->cleanup_cmd && hf_run_intermediate(opts->cleanup_cmd, "cleanup", opts, NULL) != 0)
		return -1;

	if (res->nruns == 0)
		return -1;

	walls = xmalloc(res->nruns * sizeof(double));
	users = xmalloc(res->nruns * sizeof(double));
	syss  = xmalloc(res->nruns * sizeof(double));
	rsss  = xmalloc(res->nruns * sizeof(double));
	for (i = 0; i < res->nruns; i++) {
		walls[i] = res->runs[i].wall;
		users[i] = res->runs[i].user;
		syss[i]  = res->runs[i].sys;
		rsss[i]  = res->runs[i].max_rss;
	}
	res->wall = hf_compute_stats(walls, res->nruns);
	res->user = hf_compute_stats(users, res->nruns);
	res->sys  = hf_compute_stats(syss, res->nruns);
	res->rss  = hf_compute_stats(rsss, res->nruns);

	/* Report block matching upstream hyperfine formatting. */
	{
		double ref_w = (ref && ref->wall.mean > 0.0) ? ref->wall.mean : res->wall.mean;
		hf_fmt_time_auto(res->wall.mean, ref_w, vb, sizeof(vb), &tu);
		hf_fmt_time_auto(res->wall.stddev, ref_w, sb, sizeof(sb), &tu);
		hf_fmt_time_auto(res->wall.min, ref_w, minb, sizeof(minb), &tu);
		hf_fmt_time_auto(res->wall.max, ref_w, maxb, sizeof(maxb), &tu);
		hf_fmt_time_auto(res->user.mean, ref_w, ub, sizeof(ub), &tu);
		hf_fmt_time_auto(res->sys.mean, ref_w, sysb, sizeof(sysb), &tu);
		hf_fmt_bytes(res->rss.mean, rssb, sizeof(rssb), &ru);

		if (opts->use_color)
			printf("\033[1mBenchmark %zu:\033[0m %s \033[2m(%zu %s)\033[0m\n",
			       idx + 1, display_name, res->nruns, res->nruns == 1 ? "run" : "runs");
		else
			printf("Benchmark %zu: %s (%zu %s)\n",
			       idx + 1, display_name, res->nruns, res->nruns == 1 ? "run" : "runs");

		if (res->nruns > 1)
			printf("  Time (mean ± σ):     %s %s ± %s %s    [User: %s %s, System: %s %s]\n",
			       vb, tu, sb, tu, ub, tu, sysb, tu);
		else
			printf("  Time (abs):          %s %s               [User: %s %s, System: %s %s]\n",
			       vb, tu, ub, tu, sysb, tu);
		printf("  Range (min … max):   %s %s … %s %s    [Max RSS: %s %s]\n",
		       minb, tu, maxb, tu, rssb, ru);

		if (ref && ref->wall.mean > 0.0 && res->wall.mean > 0.0) {
			double pct = ((res->wall.mean - ref->wall.mean) / ref->wall.mean) * 100.0;
			double ratio = res->wall.mean / ref->wall.mean;
			if (pct > -0.05 && pct < 0.05) pct = 0.0;
			if (ratio >= 1.3 || ratio <= 0.7) {
				double f = (ratio < 1.0) ? (1.0 / ratio) : ratio;
				printf("  vs reference:        %+.1f%%  (%.2f× %s)\n",
				       pct, f, ratio < 1.0 ? "faster" : "slower");
			} else {
				printf("  vs reference:        %+.1f%%\n", pct);
			}
		}

		/* Upstream warnings: fast execution, non-zero exit codes, outliers. */
		if (res->wall.min < HF_MIN_EXECUTION_TIME && !(opts->shell && strcmp(opts->shell, "none") == 0))
			fprintf(stderr, "  Warning: Command took less than 5 ms to complete. Note that the results might be inaccurate because hyperfine can not calibrate the shell startup time much more precise than this limit.\n");
		if (res->any_failed)
			fprintf(stderr, "  Warning: Ignoring non-zero exit code.\n");
		outliers = hf_count_outliers(walls, res->nruns, &first_slow);
		if (first_slow)
			fprintf(stderr, "  Warning: The first benchmarking run for this command was significantly slower than the rest. Consider using --warmup.\n");
		if (outliers > 0)
			fprintf(stderr, "  Warning: Statistical outliers were detected (%zu of %zu runs).\n",
				outliers, res->nruns);
		printf("\n");
	}

	free(walls);
	free(users);
	free(syss);
	free(rsss);
	return 0;
}

static size_t g_sort_n;
static const struct hf_result *g_sort_res;

static int hf_cmp_result_idx(const void *a, const void *b)
{
	size_t ia = *(const size_t *)a;
	size_t ib = *(const size_t *)b;
	double ma = g_sort_res[ia].wall.mean;
	double mb = g_sort_res[ib].wall.mean;
	(void)g_sort_n;
	return (ma > mb) - (ma < mb);
}

static void hf_print_summary(const struct hf_result *results, size_t n, const struct hf_opts *opts)
{
	size_t *order;
	size_t i;
	const struct hf_result *best;

	if (n < 2)
		return;

	order = xmalloc(n * sizeof(size_t));
	for (i = 0; i < n; i++)
		order[i] = i;
	g_sort_res = results;
	g_sort_n = n;
	qsort(order, n, sizeof(size_t), hf_cmp_result_idx);

	best = &results[order[0]];
	if (opts->use_color)
		printf("\033[1mSummary\033[0m\n");
	else
		printf("Summary\n");
	printf("  %s ran\n", best->display_name);

	for (i = 1; i < n; i++) {
		const struct hf_result *cur = &results[order[i]];
		double ratio = 1.0, err = 0.0;
		if (best->wall.mean > 0.0) {
			double rb = best->wall.stddev / best->wall.mean;
			double rc = (cur->wall.mean > 0.0) ? (cur->wall.stddev / cur->wall.mean) : 0.0;
			ratio = cur->wall.mean / best->wall.mean;
			err = ratio * hf_sqrt(rb * rb + rc * rc);
		}
		if (cur->nruns > 1 && best->nruns > 1)
			printf("    %.2f ± %.2f times faster than %s\n", ratio, err, cur->display_name);
		else
			printf("    %.2f times faster than %s\n", ratio, cur->display_name);
	}
}

static void hf_free_result(struct hf_result *r)
{
	free(r->command);
	free(r->name);
	free(r->display_name);
	free(r->runs);
	memset(r, 0, sizeof(*r));
}

static void hf_json_escape(FILE *fp, const char *s)
{
	fputc('"', fp);
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;
		switch (c) {
		case '"':  fputs("\\\"", fp); break;
		case '\\': fputs("\\\\", fp); break;
		case '\n': fputs("\\n", fp); break;
		case '\r': fputs("\\r", fp); break;
		case '\t': fputs("\\t", fp); break;
		default:
			if (c < 0x20)
				fprintf(fp, "\\u%04x", c);
			else
				fputc(c, fp);
		}
	}
	fputc('"', fp);
}

static int hf_export_json(const char *path, const struct hf_result *res, size_t n)
{
	FILE *fp = fopen(path, "w");
	size_t i, j;
	if (!fp) {
		bb_perror_msg("%s", path);
		return -1;
	}
	fputs("{\n  \"schema_version\": 2,\n  \"primary_metric\": \"time_wall_clock\",\n  \"results\": [\n", fp);
	for (i = 0; i < n; i++) {
		const struct hf_result *r = &res[i];
		fputs("    {\n      \"command\": ", fp);
		hf_json_escape(fp, r->command);
		if (r->name) {
			fputs(",\n      \"name\": ", fp);
			hf_json_escape(fp, r->name);
		}
		fprintf(fp, ",\n      \"mean\": %.9f", r->wall.mean);
		fprintf(fp, ",\n      \"stddev\": %.9f", r->wall.stddev);
		fprintf(fp, ",\n      \"median\": %.9f", r->wall.median);
		fprintf(fp, ",\n      \"user\": %.9f", r->user.mean);
		fprintf(fp, ",\n      \"system\": %.9f", r->sys.mean);
		fprintf(fp, ",\n      \"min\": %.9f", r->wall.min);
		fprintf(fp, ",\n      \"max\": %.9f", r->wall.max);
		fprintf(fp, ",\n      \"max_rss_bytes\": %.0f", r->rss.mean);
		fputs(",\n      \"times\": [", fp);
		for (j = 0; j < r->nruns; j++)
			fprintf(fp, "%s%.9f", j ? ", " : "", r->runs[j].wall);
		fputs("],\n      \"exit_codes\": [", fp);
		for (j = 0; j < r->nruns; j++)
			fprintf(fp, "%s%d", j ? ", " : "", r->runs[j].exit_code);
		fputs("],\n      \"summary\": {\n", fp);
		fprintf(fp, "        \"time_wall_clock\": {\"unit\": \"second\", \"count\": %zu, \"mean\": %.9f, \"stddev\": %.9f, \"median\": %.9f, \"min\": %.9f, \"max\": %.9f},\n",
			r->wall.count, r->wall.mean, r->wall.stddev, r->wall.median, r->wall.min, r->wall.max);
		fprintf(fp, "        \"time_user\": {\"unit\": \"second\", \"count\": %zu, \"mean\": %.9f, \"stddev\": %.9f, \"median\": %.9f, \"min\": %.9f, \"max\": %.9f},\n",
			r->user.count, r->user.mean, r->user.stddev, r->user.median, r->user.min, r->user.max);
		fprintf(fp, "        \"time_system\": {\"unit\": \"second\", \"count\": %zu, \"mean\": %.9f, \"stddev\": %.9f, \"median\": %.9f, \"min\": %.9f, \"max\": %.9f},\n",
			r->sys.count, r->sys.mean, r->sys.stddev, r->sys.median, r->sys.min, r->sys.max);
		fprintf(fp, "        \"memory_max_rss\": {\"unit\": \"byte\", \"count\": %zu, \"mean\": %.0f, \"stddev\": %.0f, \"median\": %.0f, \"min\": %.0f, \"max\": %.0f}\n",
			r->rss.count, r->rss.mean, r->rss.stddev, r->rss.median, r->rss.min, r->rss.max);
		fprintf(fp, "      }\n    }%s\n", (i + 1 < n) ? "," : "");
	}
	fputs("  ]\n}\n", fp);
	fclose(fp);
	return 0;
}

static int hf_export_markdown(const char *path, const struct hf_result *res, size_t n)
{
	FILE *fp = fopen(path, "w");
	size_t i, best_i = 0;
	double best_mean;
	char mb[32], sb[32], minb[32], maxb[32];
	const char *tu = "ms";

	if (!fp) {
		bb_perror_msg("%s", path);
		return -1;
	}
	best_mean = res[0].wall.mean;
	for (i = 1; i < n; i++) {
		if (res[i].wall.mean < best_mean) {
			best_mean = res[i].wall.mean;
			best_i = i;
		}
	}
	fputs("| Command | Mean [ms] | Min [ms] | Max [ms] | Relative |\n", fp);
	fputs("|:---|---:|---:|---:|---:|\n", fp);
	for (i = 0; i < n; i++) {
		const struct hf_result *r = &res[i];
		double rel = (best_mean > 0.0) ? (r->wall.mean / best_mean) : 1.0;
		double err = 0.0;
		if (i != best_i && best_mean > 0.0 && r->wall.mean > 0.0) {
			double rb = res[best_i].wall.stddev / best_mean;
			double rc = r->wall.stddev / r->wall.mean;
			err = rel * hf_sqrt(rb * rb + rc * rc);
		}
		snprintf(mb, sizeof(mb), "%.1f", r->wall.mean * 1e3);
		snprintf(sb, sizeof(sb), "%.1f", r->wall.stddev * 1e3);
		snprintf(minb, sizeof(minb), "%.1f", r->wall.min * 1e3);
		snprintf(maxb, sizeof(maxb), "%.1f", r->wall.max * 1e3);
		(void)tu;
		if (i == best_i)
			fprintf(fp, "| `%s` | %s ± %s | %s | %s | 1.00 |\n",
				r->display_name, mb, sb, minb, maxb);
		else
			fprintf(fp, "| `%s` | %s ± %s | %s | %s | %.2f ± %.2f |\n",
				r->display_name, mb, sb, minb, maxb, rel, err);
	}
	fclose(fp);
	return 0;
}

static void hf_csv_escape(FILE *fp, const char *s)
{
	if (strpbrk(s, ",\"\n\r")) {
		fputc('"', fp);
		for (; *s; s++) {
			if (*s == '"')
				fputc('"', fp);
			fputc(*s, fp);
		}
		fputc('"', fp);
	} else {
		fputs(s, fp);
	}
}

static int hf_export_csv(const char *path, const struct hf_result *res, size_t n)
{
	FILE *fp = fopen(path, "w");
	size_t i;
	if (!fp) {
		bb_perror_msg("%s", path);
		return -1;
	}
	fputs("command,mean,stddev,median,user,system,min,max,max_rss_bytes\n", fp);
	for (i = 0; i < n; i++) {
		const struct hf_result *r = &res[i];
		hf_csv_escape(fp, r->display_name);
		fprintf(fp, ",%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.0f\n",
			r->wall.mean, r->wall.stddev, r->wall.median,
			r->user.mean, r->sys.mean, r->wall.min, r->wall.max, r->rss.mean);
	}
	fclose(fp);
	return 0;
}

static size_t hf_expand_params(const struct hf_opts *opts, char **vals, size_t max_vals)
{
	if (opts->param_list) {
		char *copy = hf_strdup(opts->param_list);
		char *p = copy;
		size_t count = 0;
		while (count < max_vals) {
			char *comma = strchr(p, ',');
			if (comma) *comma = '\0';
			vals[count++] = hf_strdup(p);
			if (!comma) break;
			p = comma + 1;
		}
		free(copy);
		return count;
	}
	if (opts->param_lo && opts->param_hi) {
		double lo = strtod(opts->param_lo, NULL);
		double hi = strtod(opts->param_hi, NULL);
		double step = opts->param_step ? strtod(opts->param_step, NULL) : 1.0;
		bool is_int = (!strchr(opts->param_lo, '.') && !strchr(opts->param_hi, '.') &&
			       (!opts->param_step || !strchr(opts->param_step, '.')));
		double v;
		size_t count = 0;
		if (step <= 0.0) {
			bb_error_msg("parameter step size must be > 0");
			return 0;
		}
		for (v = lo; v <= hi + step * 1e-9 && count < max_vals; v += step) {
			char buf[64];
			if (is_int)
				snprintf(buf, sizeof(buf), "%.0f", v);
			else
				snprintf(buf, sizeof(buf), "%g", v);
			vals[count++] = hf_strdup(buf);
		}
		return count;
	}
	return 0;
}

int hyperfine_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int hyperfine_main(int argc, char **argv)
{
	enum {
		OPT_SHOW_OUTPUT = 256,
		OPT_MIN_BENCH_TIME,
		OPT_REFERENCE,
		OPT_STYLE,
		OPT_EXPORT_JSON,
		OPT_EXPORT_MD,
		OPT_EXPORT_CSV,
	};
	static const struct option longopts[] = {
		{ "warmup",                required_argument, NULL, 'w' },
		{ "min-runs",              required_argument, NULL, 'm' },
		{ "max-runs",              required_argument, NULL, 'M' },
		{ "runs",                  required_argument, NULL, 'r' },
		{ "setup",                 required_argument, NULL, 's' },
		{ "prepare",               required_argument, NULL, 'p' },
		{ "conclude",              required_argument, NULL, 'C' },
		{ "cleanup",               required_argument, NULL, 'c' },
		{ "command-name",          required_argument, NULL, 'n' },
		{ "parameter-list",        required_argument, NULL, 'L' },
		{ "parameter-scan",        required_argument, NULL, 'P' },
		{ "parameter-step-size",   required_argument, NULL, 'D' },
		{ "shell",                 required_argument, NULL, 'S' },
		{ "ignore-failure",        no_argument,       NULL, 'i' },
		{ "show-output",           no_argument,       NULL, OPT_SHOW_OUTPUT },
		{ "min-benchmarking-time", required_argument, NULL, OPT_MIN_BENCH_TIME },
		{ "reference",             required_argument, NULL, OPT_REFERENCE },
		{ "style",                 required_argument, NULL, OPT_STYLE },
		{ "export-json",           required_argument, NULL, OPT_EXPORT_JSON },
		{ "export-markdown",       required_argument, NULL, OPT_EXPORT_MD },
		{ "export-csv",            required_argument, NULL, OPT_EXPORT_CSV },
		{ "help",                  no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct hf_opts opts;
	char *param_vals[HF_MAX_PARAMS];
	size_t nparams = 0;
	struct hf_result *results = NULL;
	size_t nresults = 0, cap_results = 0;
	double overhead;
	int opt, ret = 0, i;
	size_t j;
	const struct hf_result *ref_res = NULL;

	memset(&opts, 0, sizeof(opts));
	opts.min_runs = HF_DEFAULT_MIN_RUNS;
	opts.min_bench_time = HF_DEFAULT_MIN_BENCH_TIME;
	opts.style = STYLE_AUTO;

	g_hf_stop = 0;
	g_hf_child = 0;

	optind = 1;
	while ((opt = getopt_long(argc, argv, "w:m:M:r:s:p:C:c:n:L:P:D:S:ih", longopts, NULL)) != -1) {
		switch (opt) {
		case 'w': opts.warmup = atol(optarg); break;
		case 'm': opts.min_runs = atol(optarg); break;
		case 'M': opts.max_runs = atol(optarg); break;
		case 'r':
			opts.min_runs = atol(optarg);
			opts.max_runs = opts.min_runs;
			break;
		case 's': opts.setup_cmd = optarg; break;
		case 'p': opts.prepare_cmd = optarg; break;
		case 'C': opts.conclude_cmd = optarg; break;
		case 'c': opts.cleanup_cmd = optarg; break;
		case 'n':
			if (opts.nnames < HF_MAX_NAMES)
				opts.names[opts.nnames++] = optarg;
			break;
		case 'L':
			opts.param_var = optarg;
			if (optind < argc)
				opts.param_list = argv[optind++];
			else
				bb_show_usage();
			break;
		case 'P':
			opts.param_var = optarg;
			if (optind + 1 < argc) {
				opts.param_lo = argv[optind++];
				opts.param_hi = argv[optind++];
			} else {
				bb_show_usage();
			}
			break;
		case 'D': opts.param_step = optarg; break;
		case 'S': opts.shell = optarg; break;
		case 'i': opts.ignore_failure = true; break;
		case OPT_SHOW_OUTPUT: opts.show_output = true; break;
		case OPT_MIN_BENCH_TIME:
			opts.min_bench_time = strtod(optarg, NULL);
			if (opts.min_bench_time < 0.0) opts.min_bench_time = 0.0;
			break;
		case OPT_REFERENCE: opts.reference_cmd = optarg; break;
		case OPT_STYLE:
			if (strcmp(optarg, "none") == 0) opts.style = STYLE_NONE;
			else if (strcmp(optarg, "basic") == 0) opts.style = STYLE_BASIC;
			else opts.style = STYLE_AUTO;
			break;
		case OPT_EXPORT_JSON: opts.export_json = optarg; break;
		case OPT_EXPORT_MD:   opts.export_md = optarg; break;
		case OPT_EXPORT_CSV:  opts.export_csv = optarg; break;
		case 'h':
		default:
			bb_show_usage();
		}
	}

	argc -= optind;
	argv += optind;
	if (argc < 1 && !opts.reference_cmd)
		bb_show_usage();

	if (opts.warmup < 0) opts.warmup = 0;
	if (opts.min_runs < 1) opts.min_runs = 1;
	if (opts.max_runs > 0 && opts.max_runs < opts.min_runs)
		opts.max_runs = opts.min_runs;
	opts.use_color = (opts.style == STYLE_AUTO && isatty(STDOUT_FILENO));

	if (opts.param_var) {
		nparams = hf_expand_params(&opts, param_vals, HF_MAX_PARAMS);
		if (nparams == 0)
			return 1;
	}

	cap_results = (size_t)(argc + (opts.reference_cmd ? 1 : 0)) * (nparams ? nparams : 1);
	if (cap_results < 1) cap_results = 1;
	results = xmalloc(cap_results * sizeof(struct hf_result));
	memset(results, 0, cap_results * sizeof(struct hf_result));

	signal(SIGINT, hf_sig_handler);
	signal(SIGTERM, hf_sig_handler);

	overhead = hf_calibrate_shell_overhead(&opts);

	/* Run explicit --reference command first if given. */
	if (opts.reference_cmd && !g_hf_stop) {
		if (hf_benchmark_one(nresults, opts.reference_cmd, opts.reference_cmd,
				     NULL, &opts, overhead, &results[nresults], NULL) != 0) {
			hf_free_result(&results[nresults]);
			ret = 1;
			goto cleanup;
		}
		ref_res = &results[nresults];
		nresults++;
	}

	for (i = 0; i < argc && !g_hf_stop; i++) {
		const char *base_cmd = argv[i];
		const char *base_name = ((size_t)i < opts.nnames) ? opts.names[i] : NULL;
		if (nparams > 0) {
			for (j = 0; j < nparams && !g_hf_stop; j++) {
				char *exp_cmd = hf_replace_param(base_cmd, opts.param_var, param_vals[j]);
				char *exp_name = base_name
					? hf_replace_param(base_name, opts.param_var, param_vals[j])
					: NULL;
				const char *disp = exp_name ? exp_name : exp_cmd;
				if (hf_benchmark_one(nresults, exp_cmd, disp, exp_name,
						     &opts, overhead, &results[nresults], ref_res) != 0) {
					free(exp_cmd);
					free(exp_name);
					hf_free_result(&results[nresults]);
					ret = 1;
					goto cleanup;
				}
				free(exp_cmd);
				free(exp_name);
				if (!ref_res)
					ref_res = &results[nresults];
				nresults++;
			}
		} else {
			const char *disp = base_name ? base_name : base_cmd;
			if (hf_benchmark_one(nresults, base_cmd, disp, base_name,
					     &opts, overhead, &results[nresults], ref_res) != 0) {
				hf_free_result(&results[nresults]);
				ret = 1;
				goto cleanup;
			}
			if (!ref_res)
				ref_res = &results[nresults];
			nresults++;
		}
	}

	if (ret == 0 && !g_hf_stop) {
		hf_print_summary(results, nresults, &opts);
		if (opts.export_json)
			ret |= (hf_export_json(opts.export_json, results, nresults) != 0);
		if (opts.export_md)
			ret |= (hf_export_markdown(opts.export_md, results, nresults) != 0);
		if (opts.export_csv)
			ret |= (hf_export_csv(opts.export_csv, results, nresults) != 0);
	}

cleanup:
	for (j = 0; j < nresults; j++) {
		free(results[j].command);
		free(results[j].name);
		free(results[j].display_name);
		free(results[j].runs);
	}
	free(results);
	for (j = 0; j < nparams; j++)
		free(param_vals[j]);
	return ret;
}

