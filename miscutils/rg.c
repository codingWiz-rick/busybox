/* vi: set sw=4 ts=4: */
/*
 * rg (ripgrep) - fast line-oriented recursive regex search.
 *
 * Single-file native BusyBox applet ported from upstream BurntSushi/ripgrep
 * (v16.0.0, https://github.com/BurntSushi/ripgrep, which is written in Rust).
 * Preserves upstream defaults and behavior: .gitignore/.ignore/.rgignore
 * filtering, hidden-file and binary (NUL-byte) skipping, Unix color palette
 * (magenta path, green line, bold red match), smart-case (-S), unrestricted
 * levels (-u/-uu/-uuu), built-in file types (-t/-T), context lines (-A/-B/-C),
 * multiple patterns (-e/-f), replacement (-r), --files, --stats, and exit codes.
 *
 * Licensed under Unlicense OR MIT (matching upstream BurntSushi/ripgrep).
 */

//config:config RG
//config:	bool "rg (ripgrep - recursive regex search)"
//config:	default y
//config:	help
//config:	Line-oriented recursive regex search ported from BurntSushi/ripgrep.
//config:	Respects .gitignore/.ignore/.rgignore, skips hidden and binary files
//config:	by default, and supports -S smart-case, -F literal, -w/-x, -A/-B/-C
//config:	context, -g glob, -t/-T file types, -r replace, -u/-uu/-uuu, and
//config:	--stats.

//applet:IF_RG(APPLET(rg, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_RG) += rg.o

//usage:#define rg_trivial_usage
//usage:       "[OPTIONS] PATTERN [PATH...]"
//usage:#define rg_full_usage "\n\n"
//usage:       "Recursively search for a regex pattern (ported from BurntSushi/ripgrep 16.0.0)\n"
//usage:     "\n	-e, --regexp PAT	Pattern (repeatable)"
//usage:     "\n	-f, --file FILE		Read patterns from FILE"
//usage:     "\n	-F, --fixed-strings	Treat pattern as literal string"
//usage:     "\n	-i, --ignore-case	Case-insensitive search"
//usage:     "\n	-s, --case-sensitive	Case-sensitive search"
//usage:     "\n	-S, --smart-case	Smart-case (insensitive if all lowercase)"
//usage:     "\n	-w, --word-regexp	Match whole words only"
//usage:     "\n	-x, --line-regexp	Match whole lines only"
//usage:     "\n	-v, --invert-match	Select non-matching lines"
//usage:     "\n	-n, --line-number	Show line numbers"
//usage:     "\n	-N, --no-line-number	Suppress line numbers"
//usage:     "\n	-H, --with-filename	Print file name for each match"
//usage:     "\n	-I, --no-filename	Never print file name"
//usage:     "\n	-l, --files-with-matches Print only matching file names"
//usage:     "\n	    --files-without-match Print files without matches"
//usage:     "\n	-c, --count		Print count of matching lines per file"
//usage:     "\n	-o, --only-matching	Print only matching parts"
//usage:     "\n	-m, --max-count NUM	Stop after NUM matching lines per file"
//usage:     "\n	-A, --after-context NUM	Print NUM lines after each match"
//usage:     "\n	-B, --before-context NUM Print NUM lines before each match"
//usage:     "\n	-C, --context NUM	Print NUM lines before and after"
//usage:     "\n	-r, --replace TEXT	Replace matches ($0/$& full, $1..$9 groups)"
//usage:     "\n	-g, --glob GLOB		Include/exclude files (!negate, repeatable)"
//usage:     "\n	-t, --type TYPE		Only search files of TYPE (repeatable)"
//usage:     "\n	-T, --type-not TYPE	Exclude files of TYPE (repeatable)"
//usage:     "\n	-d, --max-depth NUM	Limit directory recursion depth"
//usage:     "\n	-., --hidden		Search hidden files and directories"
//usage:     "\n	-a, --text		Search binary files as text"
//usage:     "\n	-L, --follow		Follow symbolic links"
//usage:     "\n	-u, --unrestricted	-u: no-ignore, -uu: +hidden, -uuu: +text"
//usage:     "\n	    --no-ignore		Do not respect .gitignore/.ignore/.rgignore"
//usage:     "\n	-0, --null		Separate file names with NUL"
//usage:     "\n	-q, --quiet		Exit 0 immediately on first match"
//usage:     "\n	    --column		Show 1-based column number of first match"
//usage:     "\n	    --heading		Group matches under file heading"
//usage:     "\n	    --no-heading	Print file name on every matching line"
//usage:     "\n	    --color WHEN	auto, always, or never"
//usage:     "\n	    --files		Print files that would be searched"
//usage:     "\n	    --type-list		Print built-in file types"
//usage:     "\n	    --stats		Print search statistics on exit"

#include "libbb.h"
#include <dirent.h>
#include <fnmatch.h>
#include <getopt.h>
#include <regex.h>
#include <sys/stat.h>
#include <time.h>

#define RG_MAX_PATTERNS   128
#define RG_MAX_GLOBS      128
#define RG_MAX_TYPES       32
#define RG_MAX_IGN_RULES  512
#define RG_BIN_CHECK_LEN 8192

/* Upstream BurntSushi/ripgrep Unix default color specs:
 * path:fg:magenta, line:fg:green, match:fg:red+bold */
#define RG_COL_PATH  "\033[35m"
#define RG_COL_LINE  "\033[32m"
#define RG_COL_MATCH "\033[1;31m"
#define RG_COL_RESET "\033[0m"

enum {
	COLOR_AUTO   = 0,
	COLOR_ALWAYS = 1,
	COLOR_NEVER  = 2,
};

enum {
	CASE_SENSITIVE   = 0,
	CASE_INSENSITIVE = 1,
	CASE_SMART       = 2,
};

struct rg_type_def {
	const char *name;
	const char *const *globs;
};

/* Selected built-in file types matching upstream crates/ignore/src/default_types.rs */
static const char *const g_t_aidl[]  = { "*.aidl", NULL };
static const char *const g_t_amake[] = { "*.mk", "*.bp", "Android.bp", "Android.mk", NULL };
static const char *const g_t_asm[]   = { "*.asm", "*.s", "*.S", NULL };
static const char *const g_t_c[]     = { "*.c", "*.h", "*.cats", NULL };
static const char *const g_t_cmake[] = { "*.cmake", "CMakeLists.txt", NULL };
static const char *const g_t_conf[]  = { "*.cfg", "*.conf", "*.config", "*.ini", NULL };
static const char *const g_t_cpp[]   = { "*.C", "*.H", "*.cc", "*.cpp", "*.cxx", "*.hh", "*.hpp", "*.hxx", "*.inl", NULL };
static const char *const g_t_css[]   = { "*.css", "*.scss", NULL };
static const char *const g_t_csv[]   = { "*.csv", NULL };
static const char *const g_t_diff[]  = { "*.patch", "*.diff", NULL };
static const char *const g_t_dts[]   = { "*.dts", "*.dtsi", "*.dtso", NULL };
static const char *const g_t_go[]    = { "*.go", NULL };
static const char *const g_t_html[]  = { "*.htm", "*.html", NULL };
static const char *const g_t_java[]  = { "*.java", NULL };
static const char *const g_t_js[]    = { "*.js", "*.mjs", "*.cjs", "*.jsx", NULL };
static const char *const g_t_json[]  = { "*.json", NULL };
static const char *const g_t_kt[]    = { "*.kt", "*.kts", NULL };
static const char *const g_t_log[]   = { "*.log", NULL };
static const char *const g_t_lua[]   = { "*.lua", NULL };
static const char *const g_t_make[]  = { "Makefile", "makefile", "GNUmakefile", "*.mk", "Kbuild", "Kbuild.src", NULL };
static const char *const g_t_md[]    = { "*.md", "*.markdown", NULL };
static const char *const g_t_py[]    = { "*.py", "*.pyi", NULL };
static const char *const g_t_rust[]  = { "*.rs", NULL };
static const char *const g_t_sh[]    = { "*.sh", "*.bash", "*.zsh", "*.ash", "*.ksh", NULL };
static const char *const g_t_sql[]   = { "*.sql", NULL };
static const char *const g_t_toml[]  = { "*.toml", NULL };
static const char *const g_t_ts[]    = { "*.ts", "*.mts", "*.cts", "*.tsx", NULL };
static const char *const g_t_txt[]   = { "*.txt", NULL };
static const char *const g_t_xml[]   = { "*.xml", "*.xsd", "*.xsl", "*.svg", NULL };
static const char *const g_t_yaml[]  = { "*.yml", "*.yaml", NULL };

static const struct rg_type_def g_types[] = {
	{ "aidl", g_t_aidl }, { "amake", g_t_amake }, { "asm", g_t_asm },
	{ "c", g_t_c }, { "cmake", g_t_cmake }, { "config", g_t_conf },
	{ "cpp", g_t_cpp }, { "css", g_t_css }, { "csv", g_t_csv },
	{ "devicetree", g_t_dts }, { "diff", g_t_diff }, { "dts", g_t_dts },
	{ "go", g_t_go }, { "html", g_t_html }, { "java", g_t_java },
	{ "js", g_t_js }, { "json", g_t_json }, { "kotlin", g_t_kt },
	{ "log", g_t_log }, { "lua", g_t_lua }, { "make", g_t_make },
	{ "md", g_t_md }, { "py", g_t_py }, { "rust", g_t_rust },
	{ "sh", g_t_sh }, { "sql", g_t_sql }, { "toml", g_t_toml },
	{ "ts", g_t_ts }, { "txt", g_t_txt }, { "xml", g_t_xml },
	{ "yaml", g_t_yaml },
};
#define RG_NUM_TYPES (sizeof(g_types) / sizeof(g_types[0]))

struct rg_pattern {
	char *raw;
	regex_t re;
	bool is_regex;
	bool icase;
	size_t raw_len;
};

struct rg_glob {
	const char *pat;
	bool negated;
};

struct rg_ign_rule {
	char *base_dir;
	char *pat;
	bool negated;
	bool dir_only;
	bool anchored;
};

struct rg_opts {
	struct rg_pattern pats[RG_MAX_PATTERNS];
	size_t npats;
	struct rg_glob globs[RG_MAX_GLOBS];
	size_t nglobs;
	bool has_pos_glob;
	const struct rg_type_def *inc_types[RG_MAX_TYPES];
	size_t ninc_types;
	const struct rg_type_def *exc_types[RG_MAX_TYPES];
	size_t nexc_types;
	struct rg_ign_rule ign[RG_MAX_IGN_RULES];
	size_t nign;

	int case_mode;
	bool fixed;
	bool word;
	bool line_match;
	bool invert;
	int show_lineno;   /* -1 auto, 0 no, 1 yes */
	int show_filename; /* -1 auto, 0 no, 1 yes */
	int heading;       /* -1 auto, 0 no, 1 yes */
	int color_mode;
	bool use_color;
	bool files_with_matches;
	bool files_without_match;
	bool count_only;
	bool only_matching;
	bool null_sep;
	bool quiet;
	bool show_column;
	bool hidden;
	bool text;
	bool follow;
	bool no_ignore;
	bool list_files;
	bool stats;
	long max_count;
	long after_ctx;
	long before_ctx;
	long max_depth;
	const char *replace;

	/* Runtime stats */
	bool matched_any;
	bool had_error;
	bool printed_any_group;
	size_t stat_files_searched;
	size_t stat_files_matched;
	size_t stat_lines_matched;
	size_t stat_matches;
	unsigned long long stat_bytes;
	double stat_start;
};

static double rg_now_sec(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
	return 0.0;
}

static char *rg_strdup(const char *s)
{
	size_t n = strlen(s);
	char *p = xmalloc(n + 1);
	memcpy(p, s, n + 1);
	return p;
}

static bool rg_has_upper(const char *s)
{
	for (; *s; s++) {
		if (*s >= 'A' && *s <= 'Z')
			return true;
	}
	return false;
}

static bool rg_is_word_byte(unsigned char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '_';
}

static const struct rg_type_def *rg_find_type(const char *name)
{
	size_t i;
	for (i = 0; i < RG_NUM_TYPES; i++) {
		if (strcmp(name, g_types[i].name) == 0)
			return &g_types[i];
	}
	return NULL;
}

static void rg_add_pattern(struct rg_opts *o, const char *raw)
{
	struct rg_pattern *p;
	bool icase;

	if (o->npats >= RG_MAX_PATTERNS) {
		bb_error_msg("too many patterns (max %d)", RG_MAX_PATTERNS);
		o->had_error = true;
		return;
	}
	p = &o->pats[o->npats];
	memset(p, 0, sizeof(*p));
	p->raw = rg_strdup(raw);
	p->raw_len = strlen(raw);
	if (o->case_mode == CASE_INSENSITIVE)
		icase = true;
	else if (o->case_mode == CASE_SMART)
		icase = !rg_has_upper(raw);
	else
		icase = false;
	p->icase = icase;
	p->is_regex = !o->fixed;

	if (p->is_regex) {
		int cflags = REG_EXTENDED | (icase ? REG_ICASE : 0);
		int rc = regcomp(&p->re, raw, cflags);
		if (rc != 0) {
			char ebuf[128];
			regerror(rc, &p->re, ebuf, sizeof(ebuf));
			bb_error_msg("regex error in '%s': %s", raw, ebuf);
			free(p->raw);
			o->had_error = true;
			return;
		}
	}
	o->npats++;
}

static int rg_load_pattern_file(struct rg_opts *o, const char *path)
{
	FILE *fp = (strcmp(path, "-") == 0) ? stdin : fopen(path, "r");
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;

	if (!fp) {
		bb_perror_msg("%s", path);
		return -1;
	}
	while ((n = getline(&line, &cap, fp)) >= 0) {
		while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
			line[--n] = '\0';
		rg_add_pattern(o, line);
	}
	free(line);
	if (fp != stdin)
		fclose(fp);
	return 0;
}

static bool rg_match_literal_ci(const char *hay, size_t hlen, const char *needle,
				size_t nlen, bool icase, size_t start,
				size_t *mstart, size_t *mend)
{
	size_t i, j;
	if (nlen == 0) {
		*mstart = start;
		*mend = start;
		return true;
	}
	if (start + nlen > hlen)
		return false;
	for (i = start; i + nlen <= hlen; i++) {
		for (j = 0; j < nlen; j++) {
			unsigned char a = (unsigned char)hay[i + j];
			unsigned char b = (unsigned char)needle[j];
			if (icase) {
				if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
				if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
			}
			if (a != b)
				break;
		}
		if (j == nlen) {
			*mstart = i;
			*mend = i + nlen;
			return true;
		}
	}
	return false;
}

static bool rg_find_match(const struct rg_opts *o, const char *line, size_t len,
			  size_t from, size_t *mstart, size_t *mend,
			  int *pat_idx_out, regmatch_t *pm_out)
{
	bool found = false;
	size_t best_s = len + 1, best_e = 0;
	int best_pi = -1;
	size_t pi;

	for (pi = 0; pi < o->npats; pi++) {
		const struct rg_pattern *p = &o->pats[pi];
		size_t cur = from;
		while (cur <= len) {
			size_t s = 0, e = 0;
			regmatch_t pm[10];
			memset(pm, 0, sizeof(pm));
			if (p->is_regex) {
				int eflags = (cur > 0) ? REG_NOTBOL : 0;
				if (regexec(&p->re, line + cur, 10, pm, eflags) != 0)
					break;
				s = cur + (size_t)pm[0].rm_so;
				e = cur + (size_t)pm[0].rm_eo;
				if (pm_out) {
					int k;
					for (k = 0; k < 10; k++) {
						if (pm[k].rm_so >= 0) {
							pm[k].rm_so += (regoff_t)cur;
							pm[k].rm_eo += (regoff_t)cur;
						}
					}
				}
			} else {
				if (!rg_match_literal_ci(line, len, p->raw, p->raw_len, p->icase, cur, &s, &e))
					break;
			}

			{
				bool ok = true;

				if (o->line_match && (s != 0 || e != len))
					ok = false;
				if (ok && o->word) {
					if (s > 0 && rg_is_word_byte((unsigned char)line[s - 1]))
						ok = false;
					if (e < len && rg_is_word_byte((unsigned char)line[e]))
						ok = false;
				}
				if (ok) {
					if (!found || s < best_s || (s == best_s && e > best_e)) {
						found = true;
						best_s = s;
						best_e = e;
						best_pi = (int)pi;
						if (pm_out)
							memcpy(pm_out, pm, sizeof(pm));
					}
					break;
				}
			}
			if (e <= cur)
				cur++;
			else
				cur = s + 1;
		}
	}
	if (found) {
		*mstart = best_s;
		*mend = best_e;
		if (pat_idx_out) *pat_idx_out = best_pi;
	}
	return found;
}

static bool rg_match_type(const struct rg_type_def *td, const char *base)
{
	int i;
	for (i = 0; td->globs[i]; i++) {
		if (fnmatch(td->globs[i], base, 0) == 0)
			return true;
	}
	return false;
}

static bool rg_file_allowed(const struct rg_opts *o, const char *path)
{
	const char *base = strrchr(path, '/');
	size_t i;
	base = base ? base + 1 : path;

	if (o->ninc_types > 0) {
		bool ok = false;
		for (i = 0; i < o->ninc_types; i++) {
			if (rg_match_type(o->inc_types[i], base)) { ok = true; break; }
		}
		if (!ok) return false;
	}
	for (i = 0; i < o->nexc_types; i++) {
		if (rg_match_type(o->exc_types[i], base))
			return false;
	}
	if (o->nglobs > 0) {
		bool matched = !o->has_pos_glob;
		for (i = 0; i < o->nglobs; i++) {
			const char *target = strchr(o->globs[i].pat, '/') ? path : base;
			if (fnmatch(o->globs[i].pat, target, 0) == 0)
				matched = !o->globs[i].negated;
		}
		if (!matched) return false;
	}
	return true;
}

static void rg_load_ignore_file(struct rg_opts *o, const char *dir, const char *fname)
{
	char pbuf[4096];
	FILE *fp;
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;

	if (o->no_ignore)
		return;
	if (strcmp(dir, ".") == 0)
		snprintf(pbuf, sizeof(pbuf), "%s", fname);
	else
		snprintf(pbuf, sizeof(pbuf), "%s/%s", dir, fname);

	fp = fopen(pbuf, "r");
	if (!fp)
		return;

	while ((n = getline(&line, &cap, fp)) >= 0 && o->nign < RG_MAX_IGN_RULES) {
		char *s = line;
		struct rg_ign_rule *r;
		bool neg = false, dir_only = false, anchored = false;

		while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
			s[--n] = '\0';
		if (n == 0 || s[0] == '#')
			continue;
		if (s[0] == '!') {
			neg = true;
			s++;
			n--;
		}
		if (s[0] == '/') {
			anchored = true;
			s++;
			n--;
		}
		if (n > 0 && s[n - 1] == '/') {
			dir_only = true;
			s[--n] = '\0';
		}
		if (n == 0)
			continue;
		if (strchr(s, '/'))
			anchored = true;

		r = &o->ign[o->nign++];
		r->base_dir = rg_strdup(dir);
		r->pat = rg_strdup(s);
		r->negated = neg;
		r->dir_only = dir_only;
		r->anchored = anchored;
	}
	free(line);
	fclose(fp);
}

static bool rg_is_ignored(const struct rg_opts *o, const char *path, bool is_dir)
{
	const char *base;
	bool ignored = false;
	size_t i;

	if (o->no_ignore)
		return false;
	base = strrchr(path, '/');
	base = base ? base + 1 : path;

	for (i = 0; i < o->nign; i++) {
		const struct rg_ign_rule *r = &o->ign[i];
		const char *rel = path;
		if (r->dir_only && !is_dir)
			continue;
		if (strcmp(r->base_dir, ".") != 0) {
			size_t blen = strlen(r->base_dir);
			if (strncmp(path, r->base_dir, blen) != 0 || path[blen] != '/')
				continue;
			rel = path + blen + 1;
		} else if (strncmp(path, "./", 2) == 0) {
			rel = path + 2;
		}
		if (r->anchored) {
			if (fnmatch(r->pat, rel, FNM_PATHNAME) == 0)
				ignored = !r->negated;
		} else {
			if (fnmatch(r->pat, base, 0) == 0)
				ignored = !r->negated;
		}
	}
	return ignored;
}

static void rg_print_replacement(const char *repl, const char *line, size_t len,
				 size_t ms, size_t me, const regmatch_t *pm, bool is_regex)
{
	const char *p = repl;
	while (*p) {
		if (*p == '$' && p[1]) {
			p++;
			if (*p == '$') {
				fputc('$', stdout);
				p++;
			} else if (*p == '&' || *p == '0') {
				fwrite(line + ms, 1, me - ms, stdout);
				p++;
			} else if (*p >= '1' && *p <= '9') {
				int idx = *p - '0';
				if (is_regex && pm && pm[idx].rm_so >= 0 && (size_t)pm[idx].rm_eo <= len)
					fwrite(line + pm[idx].rm_so, 1,
					       (size_t)(pm[idx].rm_eo - pm[idx].rm_so), stdout);
				p++;
			} else {
				fputc('$', stdout);
				fputc(*p++, stdout);
			}
		} else {
			fputc(*p++, stdout);
		}
	}
}

static void rg_print_prefix(const struct rg_opts *o, const char *path,
			    size_t lineno, size_t col, bool is_match,
			    bool show_name, bool show_num, bool use_heading)
{
	const char *sep = is_match ? ":" : "-";
	if (show_name && !use_heading) {
		if (o->use_color)
			printf("%s%s%s", RG_COL_PATH, path, RG_COL_RESET);
		else
			fputs(path, stdout);
		if (o->null_sep)
			fputc('\0', stdout);
		else
			fputs(sep, stdout);
	}
	if (show_num) {
		if (o->use_color)
			printf("%s%zu%s%s", RG_COL_LINE, lineno, RG_COL_RESET, sep);
		else
			printf("%zu%s", lineno, sep);
	}
	if (o->show_column && is_match)
		printf("%zu:", col);
}

static void rg_print_line_content(struct rg_opts *o, const char *line, size_t len,
				  bool is_match, size_t first_ms, size_t first_me,
				  int first_pi, const regmatch_t *first_pm)
{
	if (!is_match || (!o->use_color && !o->replace)) {
		fwrite(line, 1, len, stdout);
		fputc('\n', stdout);
		return;
	}
	if (o->invert) {
		fwrite(line, 1, len, stdout);
		fputc('\n', stdout);
		return;
	}

	{
		size_t cur = 0;
		size_t ms = first_ms, me = first_me;
		int pi = first_pi;
		regmatch_t pm[10];
		bool have = true;

		if (first_pm)
			memcpy(pm, first_pm, sizeof(pm));
		else
			memset(pm, 0, sizeof(pm));

		while (have) {
			if (ms > cur)
				fwrite(line + cur, 1, ms - cur, stdout);
			if (o->use_color)
				fputs(RG_COL_MATCH, stdout);
			if (o->replace)
				rg_print_replacement(o->replace, line, len, ms, me, pm,
						     (pi >= 0) ? o->pats[pi].is_regex : false);
			else
				fwrite(line + ms, 1, me - ms, stdout);
			if (o->use_color)
				fputs(RG_COL_RESET, stdout);

			o->stat_matches++;
			cur = (me > ms) ? me : (ms + 1);
			if (cur > len)
				break;
			have = rg_find_match(o, line, len, cur, &ms, &me, &pi, pm);
		}
		if (cur < len)
			fwrite(line + cur, 1, len - cur, stdout);
		fputc('\n', stdout);
	}
}

static void rg_print_heading(struct rg_opts *o, const char *path)
{
	if (o->printed_any_group)
		fputc('\n', stdout);
	o->printed_any_group = true;
	if (o->use_color)
		printf("%s%s%s\n", RG_COL_PATH, path, RG_COL_RESET);
	else
		printf("%s\n", path);
}

static void rg_search_stream(struct rg_opts *o, FILE *fp, const char *path, bool from_stdin)
{
	char *line = NULL;
	size_t cap = 0;
	ssize_t nread;
	size_t lineno = 0;
	size_t match_lines = 0;
	size_t last_printed = 0;
	long after_left = 0;
	bool heading_printed = false;
	bool show_name = (o->show_filename == 1) || (o->show_filename == -1 && !from_stdin);
	bool show_num = (o->show_lineno == 1) || (o->show_lineno == -1 && isatty(STDOUT_FILENO));
	bool use_heading = show_name && (o->heading == 1 || (o->heading == -1 && isatty(STDOUT_FILENO)));
	/* Before-context ring buffer. */
	char **bctx = NULL;
	size_t *bctx_len = NULL;
	size_t *bctx_no = NULL;
	size_t bcap = (o->before_ctx > 0) ? (size_t)o->before_ctx : 0;
	size_t bhead = 0, bcount = 0;

	if (o->list_files) {
		if (!from_stdin) {
			printf("%s%c", path, o->null_sep ? '\0' : '\n');
			o->matched_any = true;
		}
		return;
	}

	/* Binary detection on first chunk unless --text or stdin? Upstream checks stdin too. */
	if (!o->text) {
		unsigned char probe[RG_BIN_CHECK_LEN];
		size_t pn;
		int fd = fileno(fp);
		if (!from_stdin && fd >= 0) {
			pn = fread(probe, 1, sizeof(probe), fp);
			if (memchr(probe, '\0', pn) != NULL)
				return;
			if (fseek(fp, 0, SEEK_SET) != 0)
				return;
		}
	}

	o->stat_files_searched++;

	/* Before-context buffering only applies to the normal per-line
	 * output modes.  In -l/-c/-q/--files-without-match modes the ring
	 * buffer is not allocated, so disable it here to keep every later
	 * "bcap > 0" check consistent with a non-NULL bctx. */
	if (bcap > 0 && (o->files_with_matches || o->files_without_match ||
			 o->count_only || o->quiet))
		bcap = 0;
	if (bcap > 0) {
		bctx = xzalloc(bcap * sizeof(char *));
		bctx_len = xzalloc(bcap * sizeof(size_t));
		bctx_no = xzalloc(bcap * sizeof(size_t));
	}

	while ((nread = getline(&line, &cap, fp)) >= 0) {
		size_t len = (size_t)nread;
		size_t ms = 0, me = 0;
		int pi = -1;
		regmatch_t pm[10];
		bool matched;

		o->stat_bytes += (unsigned long long)nread;
		lineno++;
		while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
			line[--len] = '\0';

		if (!o->text && memchr(line, '\0', len) != NULL)
			break;
		if (o->text && len > 0) {
			size_t zi;
			for (zi = 0; zi < len; zi++) {
				if (line[zi] == '\0')
					line[zi] = ' ';
			}
		}

		memset(pm, 0, sizeof(pm));
		matched = rg_find_match(o, line, len, 0, &ms, &me, &pi, pm);
		if (o->invert)
			matched = !matched;

		if (matched) {
			match_lines++;
			o->stat_lines_matched++;
			o->matched_any = true;

			if (o->quiet)
				break;
			if (o->files_with_matches)
				break;
			if (o->files_without_match)
				break;
			if (o->count_only) {
				o->stat_matches++;
				if (o->max_count > 0 && (long)match_lines >= o->max_count)
					break;
				continue;
			}

			if (use_heading && !heading_printed) {
				rg_print_heading(o, path);
				heading_printed = true;
			} else if ((o->before_ctx > 0 || o->after_ctx > 0) && last_printed > 0) {
				size_t first_ctx = (bcount > 0) ? bctx_no[bhead] : lineno;
				if (first_ctx > last_printed + 1)
					fputs("--\n", stdout);
			}

			/* Flush before-context ring buffer. */
			if (bcount > 0) {
				size_t k;
				for (k = 0; k < bcount; k++) {
					size_t idx = (bhead + k) % bcap;
					if (bctx_no[idx] > last_printed) {
						rg_print_prefix(o, path, bctx_no[idx], 0, false, show_name, show_num, use_heading);
						fwrite(bctx[idx], 1, bctx_len[idx], stdout);
						fputc('\n', stdout);
						last_printed = bctx_no[idx];
					}
				}
				bcount = 0;
				bhead = 0;
			}

			if (o->only_matching && !o->invert) {
				size_t cur = 0;
				bool have = true;
				while (have) {
					rg_print_prefix(o, path, lineno, ms + 1, true, show_name, show_num, use_heading);
					if (o->use_color) fputs(RG_COL_MATCH, stdout);
					if (o->replace)
						rg_print_replacement(o->replace, line, len, ms, me, pm,
								     (pi >= 0) ? o->pats[pi].is_regex : false);
					else
						fwrite(line + ms, 1, me - ms, stdout);
					if (o->use_color) fputs(RG_COL_RESET, stdout);
					fputc('\n', stdout);
					o->stat_matches++;
					cur = (me > ms) ? me : (ms + 1);
					if (cur > len) break;
					have = rg_find_match(o, line, len, cur, &ms, &me, &pi, pm);
				}
			} else {
				rg_print_prefix(o, path, lineno, ms + 1, true, show_name, show_num, use_heading);
				if (!o->use_color && !o->replace)
					o->stat_matches++;
				rg_print_line_content(o, line, len, true, ms, me, pi, pm);
			}
			last_printed = lineno;
			after_left = o->after_ctx;

			if (o->max_count > 0 && (long)match_lines >= o->max_count)
				break;
		} else if (after_left > 0 && !o->files_with_matches && !o->files_without_match && !o->count_only && !o->quiet) {
			rg_print_prefix(o, path, lineno, 0, false, show_name, show_num, use_heading);
			fwrite(line, 1, len, stdout);
			fputc('\n', stdout);
			last_printed = lineno;
			after_left--;
		} else if (bcap > 0) {
			size_t slot = (bhead + bcount) % bcap;
			free(bctx[slot]);
			bctx[slot] = xmalloc(len + 1);
			memcpy(bctx[slot], line, len + 1);
			bctx_len[slot] = len;
			bctx_no[slot] = lineno;
			if (bcount < bcap)
				bcount++;
			else
				bhead = (bhead + 1) % bcap;
		}
	}

	if (match_lines > 0) {
		o->stat_files_matched++;
		if (o->files_with_matches && !o->quiet)
			printf("%s%c", path, o->null_sep ? '\0' : '\n');
		else if (o->count_only && !o->quiet) {
			if (show_name)
				printf("%s%c%zu\n", path, o->null_sep ? '\0' : ':', match_lines);
			else
				printf("%zu\n", match_lines);
		}
	} else if (o->files_without_match && !o->quiet) {
		printf("%s%c", path, o->null_sep ? '\0' : '\n');
	}

	if (bctx) {
		size_t k;
		for (k = 0; k < bcap; k++)
			free(bctx[k]);
		free(bctx);
		free(bctx_len);
		free(bctx_no);
	}
	free(line);
}

static void rg_search_file(struct rg_opts *o, const char *path)
{
	FILE *fp;
	if (!rg_file_allowed(o, path))
		return;
	if (o->list_files) {
		printf("%s%c", path, o->null_sep ? '\0' : '\n');
		o->matched_any = true;
		return;
	}
	fp = fopen(path, "r");
	if (!fp) {
		bb_perror_msg("%s", path);
		o->had_error = true;
		return;
	}
	rg_search_stream(o, fp, path, false);
	fclose(fp);
}

static void rg_walk(struct rg_opts *o, const char *path, int depth, bool explicit_root)
{
	struct stat sb;
	int st_rc;

	if (o->quiet && o->matched_any)
		return;
	st_rc = o->follow ? stat(path, &sb) : lstat(path, &sb);
	if (st_rc != 0) {
		bb_perror_msg("%s", path);
		o->had_error = true;
		return;
	}

	if (S_ISREG(sb.st_mode)) {
		if (explicit_root || !rg_is_ignored(o, path, false))
			rg_search_file(o, path);
		return;
	}
	if (!S_ISDIR(sb.st_mode))
		return;
	if (o->max_depth >= 0 && depth > (int)o->max_depth)
		return;

	{
		size_t saved_ign = o->nign;
		DIR *dir = opendir(path);
		struct dirent *ent;

		if (!dir) {
			bb_perror_msg("%s", path);
			o->had_error = true;
			return;
		}
		rg_load_ignore_file(o, path, ".gitignore");
		rg_load_ignore_file(o, path, ".ignore");
		rg_load_ignore_file(o, path, ".rgignore");

		while ((ent = readdir(dir)) != NULL) {
			const char *name = ent->d_name;
			char child[4096];
			struct stat csb;
			bool is_dir;

			if (o->quiet && o->matched_any)
				break;
			if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
				continue;
			if (strcmp(name, ".git") == 0 && !o->hidden)
				continue;
			if (!o->hidden && name[0] == '.')
				continue;

			if (strcmp(path, ".") == 0)
				snprintf(child, sizeof(child), "%s", name);
			else
				snprintf(child, sizeof(child), "%s/%s", path, name);

			if ((o->follow ? stat(child, &csb) : lstat(child, &csb)) != 0)
				continue;
			is_dir = S_ISDIR(csb.st_mode);
			if (rg_is_ignored(o, child, is_dir))
				continue;
			if (is_dir) {
				if (o->max_depth < 0 || depth < (int)o->max_depth)
					rg_walk(o, child, depth + 1, false);
			} else if (S_ISREG(csb.st_mode)) {
				rg_search_file(o, child);
			}
		}
		closedir(dir);

		while (o->nign > saved_ign) {
			o->nign--;
			free(o->ign[o->nign].base_dir);
			free(o->ign[o->nign].pat);
		}
	}
}

int rg_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int rg_main(int argc, char **argv)
{
	enum {
		OPT_FILES = 256,
		OPT_TYPE_LIST,
		OPT_FILES_WITHOUT,
		OPT_NO_IGNORE,
		OPT_COLUMN,
		OPT_HEADING,
		OPT_NO_HEADING,
		OPT_COLOR,
		OPT_STATS,
	};
	static const struct option longopts[] = {
		{ "regexp",              required_argument, NULL, 'e' },
		{ "file",                required_argument, NULL, 'f' },
		{ "fixed-strings",       no_argument,       NULL, 'F' },
		{ "ignore-case",         no_argument,       NULL, 'i' },
		{ "case-sensitive",      no_argument,       NULL, 's' },
		{ "smart-case",          no_argument,       NULL, 'S' },
		{ "word-regexp",         no_argument,       NULL, 'w' },
		{ "line-regexp",         no_argument,       NULL, 'x' },
		{ "invert-match",        no_argument,       NULL, 'v' },
		{ "line-number",         no_argument,       NULL, 'n' },
		{ "no-line-number",      no_argument,       NULL, 'N' },
		{ "with-filename",       no_argument,       NULL, 'H' },
		{ "no-filename",         no_argument,       NULL, 'I' },
		{ "files-with-matches",  no_argument,       NULL, 'l' },
		{ "files-without-match", no_argument,       NULL, OPT_FILES_WITHOUT },
		{ "count",               no_argument,       NULL, 'c' },
		{ "only-matching",       no_argument,       NULL, 'o' },
		{ "max-count",           required_argument, NULL, 'm' },
		{ "after-context",       required_argument, NULL, 'A' },
		{ "before-context",      required_argument, NULL, 'B' },
		{ "context",             required_argument, NULL, 'C' },
		{ "replace",             required_argument, NULL, 'r' },
		{ "glob",                required_argument, NULL, 'g' },
		{ "type",                required_argument, NULL, 't' },
		{ "type-not",            required_argument, NULL, 'T' },
		{ "max-depth",           required_argument, NULL, 'd' },
		{ "hidden",              no_argument,       NULL, '.' },
		{ "text",                no_argument,       NULL, 'a' },
		{ "follow",              no_argument,       NULL, 'L' },
		{ "unrestricted",        no_argument,       NULL, 'u' },
		{ "no-ignore",           no_argument,       NULL, OPT_NO_IGNORE },
		{ "null",                no_argument,       NULL, '0' },
		{ "quiet",               no_argument,       NULL, 'q' },
		{ "column",              no_argument,       NULL, OPT_COLUMN },
		{ "heading",             no_argument,       NULL, OPT_HEADING },
		{ "no-heading",          no_argument,       NULL, OPT_NO_HEADING },
		{ "color",               required_argument, NULL, OPT_COLOR },
		{ "files",               no_argument,       NULL, OPT_FILES },
		{ "type-list",           no_argument,       NULL, OPT_TYPE_LIST },
		{ "stats",               no_argument,       NULL, OPT_STATS },
		{ "help",                no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct rg_opts o;
	const char *raw_pats[RG_MAX_PATTERNS];
	size_t nraw_pats = 0;
	const char *pat_files[16];
	size_t npat_files = 0;
	int unrestricted = 0;
	int opt;
	size_t i;

	memset(&o, 0, sizeof(o));
	o.show_lineno = -1;
	o.show_filename = -1;
	o.heading = -1;
	o.color_mode = COLOR_AUTO;
	o.max_depth = -1;
	o.stat_start = rg_now_sec();

	optind = 1;
	while ((opt = getopt_long(argc, argv, "e:f:FisSwxvnNHIlcom:A:B:C:r:g:t:T:d:.aLu0qh", longopts, NULL)) != -1) {
		switch (opt) {
		case 'e':
			if (nraw_pats < RG_MAX_PATTERNS) raw_pats[nraw_pats++] = optarg;
			break;
		case 'f':
			if (npat_files < 16) pat_files[npat_files++] = optarg;
			break;
		case 'F': o.fixed = true; break;
		case 'i': o.case_mode = CASE_INSENSITIVE; break;
		case 's': o.case_mode = CASE_SENSITIVE; break;
		case 'S': o.case_mode = CASE_SMART; break;
		case 'w': o.word = true; break;
		case 'x': o.line_match = true; break;
		case 'v': o.invert = true; break;
		case 'n': o.show_lineno = 1; break;
		case 'N': o.show_lineno = 0; break;
		case 'H': o.show_filename = 1; break;
		case 'I': o.show_filename = 0; break;
		case 'l': o.files_with_matches = true; break;
		case OPT_FILES_WITHOUT: o.files_without_match = true; break;
		case 'c': o.count_only = true; break;
		case 'o': o.only_matching = true; break;
		case 'm': o.max_count = atol(optarg); break;
		case 'A': o.after_ctx = atol(optarg); break;
		case 'B': o.before_ctx = atol(optarg); break;
		case 'C': o.before_ctx = o.after_ctx = atol(optarg); break;
		case 'r': o.replace = optarg; break;
		case 'g':
			if (o.nglobs < RG_MAX_GLOBS) {
				bool neg = (optarg[0] == '!');
				o.globs[o.nglobs].pat = neg ? optarg + 1 : optarg;
				o.globs[o.nglobs].negated = neg;
				if (!neg) o.has_pos_glob = true;
				o.nglobs++;
			}
			break;
		case 't': {
			const struct rg_type_def *td = rg_find_type(optarg);
			if (!td) { bb_error_msg("unrecognized file type: %s", optarg); return 2; }
			if (o.ninc_types < RG_MAX_TYPES) o.inc_types[o.ninc_types++] = td;
			break;
		}
		case 'T': {
			const struct rg_type_def *td = rg_find_type(optarg);
			if (!td) { bb_error_msg("unrecognized file type: %s", optarg); return 2; }
			if (o.nexc_types < RG_MAX_TYPES) o.exc_types[o.nexc_types++] = td;
			break;
		}
		case 'd': o.max_depth = atol(optarg); break;
		case '.': o.hidden = true; break;
		case 'a': o.text = true; break;
		case 'L': o.follow = true; break;
		case 'u': unrestricted++; break;
		case OPT_NO_IGNORE: o.no_ignore = true; break;
		case '0': o.null_sep = true; break;
		case 'q': o.quiet = true; break;
		case OPT_COLUMN: o.show_column = true; break;
		case OPT_HEADING: o.heading = 1; break;
		case OPT_NO_HEADING: o.heading = 0; break;
		case OPT_COLOR:
			if (strcmp(optarg, "always") == 0) o.color_mode = COLOR_ALWAYS;
			else if (strcmp(optarg, "never") == 0) o.color_mode = COLOR_NEVER;
			else o.color_mode = COLOR_AUTO;
			break;
		case OPT_FILES: o.list_files = true; break;
		case OPT_TYPE_LIST:
			for (i = 0; i < RG_NUM_TYPES; i++) {
				int j;
				printf("%s: ", g_types[i].name);
				for (j = 0; g_types[i].globs[j]; j++)
					printf("%s%s", j ? ", " : "", g_types[i].globs[j]);
				fputc('\n', stdout);
			}
			return 0;
		case OPT_STATS: o.stats = true; break;
		case 'h':
		default:
			bb_show_usage();
		}
	}

	if (unrestricted >= 1) o.no_ignore = true;
	if (unrestricted >= 2) o.hidden = true;
	if (unrestricted >= 3) o.text = true;

	o.use_color = (o.color_mode == COLOR_ALWAYS) ||
		      (o.color_mode == COLOR_AUTO && isatty(STDOUT_FILENO));

	argc -= optind;
	argv += optind;

	if (!o.list_files) {
		if (nraw_pats == 0 && npat_files == 0) {
			if (argc < 1)
				bb_show_usage();
			raw_pats[nraw_pats++] = argv[0];
			argc--;
			argv++;
		}
		for (i = 0; i < nraw_pats; i++)
			rg_add_pattern(&o, raw_pats[i]);
		for (i = 0; i < npat_files; i++) {
			if (rg_load_pattern_file(&o, pat_files[i]) != 0)
				o.had_error = true;
		}
		if (o.had_error || o.npats == 0)
			goto done;
	}

	if (argc == 0) {
		if (!o.list_files && !isatty(STDIN_FILENO)) {
			rg_search_stream(&o, stdin, "(standard input)", true);
		} else {
			rg_walk(&o, ".", 0, false);
		}
	} else {
		int p;
		if (argc > 1 && o.show_filename == -1)
			o.show_filename = 1;
		for (p = 0; p < argc && !(o.quiet && o.matched_any); p++) {
			if (strcmp(argv[p], "-") == 0)
				rg_search_stream(&o, stdin, "(standard input)", true);
			else
				rg_walk(&o, argv[p], 0, true);
		}
	}

	if (o.stats && !o.quiet) {
		double elapsed = rg_now_sec() - o.stat_start;
		printf("\n%zu matches\n%zu matched lines\n%zu files contained matches\n"
		       "%zu files searched\n%llu bytes searched\n%.6f seconds\n",
		       o.stat_matches, o.stat_lines_matched, o.stat_files_matched,
		       o.stat_files_searched, o.stat_bytes, elapsed);
	}

done:
	for (i = 0; i < o.npats; i++) {
		if (o.pats[i].is_regex)
			regfree(&o.pats[i].re);
		free(o.pats[i].raw);
	}
	for (i = 0; i < o.nign; i++) {
		free(o.ign[i].base_dir);
		free(o.ign[i].pat);
	}

	/* Upstream ripgrep exit codes: 0 match found, 1 no match, 2 error. */
	if (o.had_error)
		return 2;
	return o.matched_any ? 0 : 1;
}

