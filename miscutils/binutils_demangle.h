/* vi: set sw=4 ts=4: */
/*
 * Shared C++/Itanium ABI demangler interface for BusyBox binutils applets
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

#ifndef BB_BINUTILS_DEMANGLE_H
#define BB_BINUTILS_DEMANGLE_H 1

#define BB_DMGL_NO_OPTS          0
#define BB_DMGL_PARAMS           (1 << 0)
#define BB_DMGL_ANSI             (1 << 1)
#define BB_DMGL_VERBOSE          (1 << 3)
#define BB_DMGL_TYPES            (1 << 4)
#define BB_DMGL_NO_RECURSE_LIMIT (1 << 18)
#define BB_DMGL_DEFAULT          (BB_DMGL_PARAMS | BB_DMGL_ANSI | BB_DMGL_VERBOSE)

/*
 * Demangle a single symbol name. Returns heap-allocated demangled string
 * (caller frees) or NULL if not mangled / demangling failed.
 */
char *bb_demangle_symbol(const char *mangled, int dmgl_opts, int strip_underscore);

#endif
