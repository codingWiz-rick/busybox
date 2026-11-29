/* vi: set sw=4 ts=4: */
/*
 * c++filt - demangle C++ (Itanium V3 ABI) and low-level symbols
 *
 * Wraps upstream GNU/libiberty cp-demangle (GPLv2+) into BusyBox and exports
 * bb_demangle_symbol() for shared use by nm -C and addr2line -C.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config CXXFILT
//config:	bool "c++filt (demangle C++ symbols via Itanium V3 ABI)"
//config:	default y
//config:	help
//config:	  c++filt decodes mangled C++ symbol names back into readable
//config:	  signatures using the upstream GNU libiberty Itanium V3 demangler.

//applet:IF_CXXFILT(APPLET_ODDNAME(c++filt, cxxfilt, BB_DIR_USR_BIN, BB_SUID_DROP, cxxfilt))

//kbuild:lib-$(CONFIG_CXXFILT) += cxxfilt.o cp_demangle.o dyn_string.o

//usage:#define cxxfilt_trivial_usage
//usage:       "[-n|-_] [-p] [-t] [-i] [-r] [SYMBOL]..."
//usage:#define cxxfilt_full_usage "\n\n"
//usage:       "Demangle encoded C++ symbols from arguments or standard input\n"
//usage:     "\n	-n, --no-strip-underscore	Do not strip leading underscore"
//usage:     "\n	-_, --strip-underscore		Strip leading underscore (default on some ABIs)"
//usage:     "\n	-p, --no-params			Do not display function parameter types"
//usage:     "\n	-t, --types			Demangle standalone encoded types"
//usage:     "\n	-i, --no-verbose		Suppress compiler-specific detail markers"
//usage:     "\n	-r, -R				Toggle demangler recursion limit"

#include "libbb.h"
#include "binutils_demangle.h"

/* Implemented in upstream libiberty cp_demangle.c (GPLv2+) */
extern char *cplus_demangle_v3(const char *mangled, int options);

char *bb_demangle_symbol(const char *mangled, int dmgl_opts, int strip_underscore)
{
	const char *p = mangled;
	char *res;

	if (!p || !p[0])
		return NULL;

	if (strip_underscore && p[0] == '_')
		p++;

	/*
	 * cplus_demangle_v3 handles _Z... functions/variables, _GLOBAL__... initializers,
	 * and encoded types when DMGL_TYPES is enabled.
	 */
	res = cplus_demangle_v3(p, dmgl_opts);
	return res;
}

static void demangle_single(const char *sym, int dmgl_opts, int strip_underscore)
{
	char *out = bb_demangle_symbol(sym, dmgl_opts, strip_underscore);
	if (out) {
		puts(out);
		free(out);
	} else {
		puts(sym);
	}
}

static int is_mangle_char(unsigned char c)
{
	return (c >= 'a' && c <= 'z') ||
	       (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') ||
	       c == '_' || c == '$';
}

static void demangle_stream(FILE *fp, int dmgl_opts, int strip_underscore)
{
	char *line = NULL;
	size_t cap = 0;
	ssize_t nread;

	while ((nread = getline(&line, &cap, fp)) > 0) {
		size_t i = 0;
		size_t len = (size_t)nread;

		while (i < len) {
			if (is_mangle_char((unsigned char)line[i])) {
				size_t start = i;
				size_t tok_len;
				char *tok;
				char *out;

				while (i < len && (is_mangle_char((unsigned char)line[i]) || line[i] == '.'))
					i++;
				tok_len = i - start;
				tok = xstrndup(line + start, tok_len);
				out = bb_demangle_symbol(tok, dmgl_opts, strip_underscore);
				if (out) {
					fputs(out, stdout);
					free(out);
				} else {
					fputs(tok, stdout);
				}
				free(tok);
			} else {
				putchar((unsigned char)line[i]);
				i++;
			}
		}
	}

	free(line);
}

int cxxfilt_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int cxxfilt_main(int argc, char **argv)
{
	int dmgl_opts = BB_DMGL_DEFAULT;
	int strip_underscore = 0;
	int i;
	int first_arg = argc;

	for (i = 1; i < argc; i++) {
		const char *arg = argv[i];
		if (strcmp(arg, "--") == 0) {
			first_arg = i + 1;
			break;
		}
		if (arg[0] != '-' || arg[1] == '\0') {
			first_arg = i;
			break;
		}
		if (strcmp(arg, "-n") == 0 || strcmp(arg, "--no-strip-underscore") == 0) {
			strip_underscore = 0;
		} else if (strcmp(arg, "-_") == 0 || strcmp(arg, "--strip-underscore") == 0) {
			strip_underscore = 1;
		} else if (strcmp(arg, "-p") == 0 || strcmp(arg, "--no-params") == 0) {
			dmgl_opts &= ~BB_DMGL_PARAMS;
		} else if (strcmp(arg, "-t") == 0 || strcmp(arg, "--types") == 0) {
			dmgl_opts |= BB_DMGL_TYPES;
		} else if (strcmp(arg, "-i") == 0 || strcmp(arg, "--no-verbose") == 0) {
			dmgl_opts &= ~BB_DMGL_VERBOSE;
		} else if (strcmp(arg, "-r") == 0 || strcmp(arg, "--recurse-limit") == 0) {
			dmgl_opts &= ~BB_DMGL_NO_RECURSE_LIMIT;
		} else if (strcmp(arg, "-R") == 0 || strcmp(arg, "--no-recurse-limit") == 0) {
			dmgl_opts |= BB_DMGL_NO_RECURSE_LIMIT;
		} else if (strncmp(arg, "-s", 2) == 0 || strncmp(arg, "--format", 8) == 0) {
			if (strcmp(arg, "-s") == 0 && i + 1 < argc)
				i++;
		} else {
			bb_error_msg_and_die("unrecognized option '%s'", arg);
		}
	}

	if (first_arg < argc) {
		for (i = first_arg; i < argc; i++)
			demangle_single(argv[i], dmgl_opts, strip_underscore);
	} else {
		demangle_stream(stdin, dmgl_opts, strip_underscore);
	}

	return fflush_all();
}
