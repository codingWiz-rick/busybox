/* vi: set sw=4 ts=4: */
/*
 * size - display section sizes and total size of ELF objects and ar archives
 *
 * Implemented in pure C for BusyBox (GPLv2+) matching GNU binutils size
 * Berkeley, SysV, and GNU formatting semantics.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config SIZE
//config:	bool "size (display section sizes of ELF binaries and archives)"
//config:	default y
//config:	help
//config:	  size lists the section sizes and total size for each ELF object
//config:	  file or archive member in Berkeley, System V, or GNU format.

//applet:IF_SIZE(APPLET(size, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_SIZE) += size.o

//usage:#define size_trivial_usage
//usage:       "[-A|-B|-G] [-d|-o|-x] [-t] [--common] [FILE]..."
//usage:#define size_full_usage "\n\n"
//usage:       "Display section sizes of ELF binaries and ar archives\n"
//usage:     "\n	-B, --format=berkeley	Berkeley output format (default)"
//usage:     "\n	-A, --format=sysv	System V per-section output format"
//usage:     "\n	-G, --format=gnu	GNU output format"
//usage:     "\n	-d			Display totals in decimal (default)"
//usage:     "\n	-o			Display totals in octal"
//usage:     "\n	-x			Display totals in hexadecimal"
//usage:     "\n	-t, --totals		Display combined totals (Berkeley/GNU)"
//usage:     "\n	--common		Include *COM* symbol sizes in bss/Total"

#include "libbb.h"
#include "bb_elf.h"
#include <sys/mman.h>

enum size_fmt {
	FMT_BERKELEY = 0,
	FMT_SYSV,
	FMT_GNU,
};

enum size_radix {
	RADIX_DEC = 10,
	RADIX_OCT = 8,
	RADIX_HEX = 16,
};

struct size_opts {
	enum size_fmt fmt;
	enum size_radix radix;
	int show_totals;
	int show_common;
	int header_printed;
	uint64_t total_text;
	uint64_t total_data;
	uint64_t total_bss;
};

static uint64_t compute_common_size(const struct bb_elf_ctx *ctx)
{
	uint64_t total_com = 0;
	uint16_t i;

	for (i = 0; i < ctx->e_shnum; i++) {
		const struct bb_elf_shdr *sh = &ctx->shdrs[i];
		size_t entsz, count, k;
		if (sh->sh_type != SHT_SYMTAB)
			continue;
		if (!bb_elf_bounds_ok(ctx->size, sh->sh_offset, sh->sh_size))
			continue;
		entsz = sh->sh_entsize ? (size_t)sh->sh_entsize : (ctx->is_64 ? 24U : 16U);
		if (entsz < (ctx->is_64 ? 24U : 16U))
			continue;
		count = (size_t)(sh->sh_size / entsz);
		for (k = 0; k < count; k++) {
			uint32_t st_name;
			uint8_t st_info, st_other;
			uint16_t st_shndx;
			uint64_t st_val, st_sz;
			bb_elf_read_sym(ctx, sh, k, &st_name, &st_info, &st_other,
					&st_shndx, &st_val, &st_sz);
			if (st_shndx == SHN_COMMON)
				total_com += st_sz;
		}
	}
	return total_com;
}

static void print_berkeley_line(const struct size_opts *opts, uint64_t t, uint64_t d,
                                uint64_t b, const char *label)
{
	uint64_t sum = t + d + b;
	int w = (opts->fmt == FMT_GNU) ? 10 : 7;
	char sep = (opts->fmt == FMT_GNU) ? ' ' : '\t';

	if (opts->radix == RADIX_OCT) {
		printf("%*" PRIo64 "%c%*" PRIo64 "%c%*" PRIo64 "%c%*" PRIo64 "%c%*" PRIx64 "%c%s\n",
			w, t, sep, w, d, sep, w, b, sep, w, sum, sep, w, sum, sep, label);
	} else if (opts->radix == RADIX_HEX) {
		printf("0x%*" PRIx64 "%c0x%*" PRIx64 "%c0x%*" PRIx64 "%c0x%*" PRIx64 "%c%*" PRIx64 "%c%s\n",
			w - 2 > 1 ? w - 2 : 1, t, sep,
			w - 2 > 1 ? w - 2 : 1, d, sep,
			w - 2 > 1 ? w - 2 : 1, b, sep,
			w - 2 > 1 ? w - 2 : 1, sum, sep,
			w, sum, sep, label);
	} else {
		printf("%*" PRIu64 "%c%*" PRIu64 "%c%*" PRIu64 "%c%*" PRIu64 "%c%*" PRIx64 "%c%s\n",
			w, t, sep, w, d, sep, w, b, sep, w, sum, sep, w, sum, sep, label);
	}
}

static void print_sysv_num(enum size_radix radix, uint64_t val, int width)
{
	if (radix == RADIX_OCT)
		printf("%*" PRIo64, width, val);
	else if (radix == RADIX_HEX)
		printf("%#*" PRIx64, width, val);
	else
		printf("%*" PRIu64, width, val);
}

static void report_elf(struct size_opts *opts, const struct bb_elf_ctx *ctx, const char *label)
{
	uint64_t common_sz = opts->show_common ? compute_common_size(ctx) : 0;

	if (opts->fmt == FMT_SYSV) {
		uint64_t total = common_sz;
		uint16_t i;

		printf("%s  :\n", label);
		printf("%-20s %8s %8s\n", "section", "size", "addr");
		for (i = 0; i < ctx->e_shnum; i++) {
			const struct bb_elf_shdr *sh = &ctx->shdrs[i];
			if (sh->sh_size == 0 && !(sh->sh_flags & SHF_ALLOC))
				continue;
			if (!sh->name[0])
				continue;
			printf("%-20s ", sh->name);
			print_sysv_num(opts->radix, sh->sh_size, 8);
			putchar(' ');
			print_sysv_num(opts->radix, sh->sh_addr, 8);
			putchar('\n');
			if (sh->sh_flags & SHF_ALLOC)
				total += sh->sh_size;
		}
		if (opts->show_common && common_sz > 0) {
			printf("%-20s ", "*COM*");
			print_sysv_num(opts->radix, common_sz, 8);
			putchar(' ');
			print_sysv_num(opts->radix, 0, 8);
			putchar('\n');
		}
		printf("%-20s ", "Total");
		print_sysv_num(opts->radix, total, 8);
		printf("\n\n\n");
		return;
	}

	/* Berkeley or GNU format */
	{
		uint64_t t = 0, d = 0, b = 0;
		uint16_t i;

		for (i = 0; i < ctx->e_shnum; i++) {
			const struct bb_elf_shdr *sh = &ctx->shdrs[i];
			if (!(sh->sh_flags & SHF_ALLOC))
				continue;
			if ((sh->sh_flags & SHF_EXECINSTR) ||
			    (opts->fmt == FMT_BERKELEY && !(sh->sh_flags & SHF_WRITE) && sh->sh_type != SHT_NOBITS)) {
				t += sh->sh_size;
			} else if (sh->sh_type != SHT_NOBITS) {
				d += sh->sh_size;
			} else {
				b += sh->sh_size;
			}
		}
		b += common_sz;

		if (!opts->header_printed) {
			opts->header_printed = 1;
			if (opts->fmt == FMT_BERKELEY) {
				puts(opts->radix == RADIX_OCT
					? "   text\t   data\t    bss\t    oct\t    hex\tfilename"
					: "   text\t   data\t    bss\t    dec\t    hex\tfilename");
			} else {
				puts(opts->radix == RADIX_OCT
					? "      text       data        bss        oct        hex filename"
					: "      text       data        bss        dec        hex filename");
			}
		}

		print_berkeley_line(opts, t, d, b, label);
		opts->total_text += t;
		opts->total_data += d;
		opts->total_bss += b;
	}
}

static int process_buffer(struct size_opts *opts, const uint8_t *buf, size_t len, const char *filename)
{
	if (len >= BB_AR_MAG_LEN && memcmp(buf, BB_AR_MAG, BB_AR_MAG_LEN) == 0) {
		size_t off = BB_AR_MAG_LEN;
		const char *longnames = NULL;
		size_t longnames_sz = 0;
		struct bb_ar_member m;
		int rc;

		while ((rc = bb_ar_next(buf, len, &off, longnames, longnames_sz, &m)) > 0) {
			if (m.is_strtab) {
				longnames = (const char *)m.data;
				longnames_sz = m.size;
				continue;
			}
			if (m.is_symtab)
				continue;

			{
				struct bb_elf_ctx ctx;
				char *label = xasprintf("%s (ex %s)", m.name, filename);
				if (bb_elf_parse(&ctx, m.data, m.size) == 0) {
					report_elf(opts, &ctx, label);
					bb_elf_free(&ctx);
				} else {
					bb_error_msg("%s: file format not recognized", label);
				}
				free(label);
			}
		}
		if (rc < 0) {
			bb_error_msg("%s: malformed archive", filename);
			return 1;
		}
		return 0;
	}

	{
		struct bb_elf_ctx ctx;
		if (bb_elf_parse(&ctx, buf, len) < 0) {
			bb_error_msg("%s: file format not recognized", filename);
			return 1;
		}
		report_elf(opts, &ctx, filename);
		bb_elf_free(&ctx);
	}
	return 0;
}

static int process_file(struct size_opts *opts, const char *filename)
{
	struct stat st;
	int fd;
	uint8_t *map;
	int ret;

	fd = open(filename, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		bb_perror_msg("'%s'", filename);
		return 1;
	}
	if (fstat(fd, &st) < 0) {
		bb_perror_msg("'%s'", filename);
		close(fd);
		return 1;
	}
	if (!S_ISREG(st.st_mode) || st.st_size < SELFMAG) {
		bb_error_msg("%s: file format not recognized", filename);
		close(fd);
		return 1;
	}

	map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (map == MAP_FAILED) {
		bb_perror_msg("mmap '%s'", filename);
		return 1;
	}

	ret = process_buffer(opts, map, (size_t)st.st_size, filename);
	munmap(map, (size_t)st.st_size);
	return ret;
}

int size_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int size_main(int argc, char **argv)
{
	struct size_opts opts;
	int i, first_file = argc;
	int errs = 0;
	int files = 0;

	memset(&opts, 0, sizeof(opts));
	opts.fmt = FMT_BERKELEY;
	opts.radix = RADIX_DEC;

	for (i = 1; i < argc; i++) {
		const char *arg = argv[i];
		if (strcmp(arg, "--") == 0) {
			first_file = i + 1;
			break;
		}
		if (arg[0] != '-' || arg[1] == '\0') {
			first_file = i;
			break;
		}
		if (strcmp(arg, "--format=berkeley") == 0) opts.fmt = FMT_BERKELEY;
		else if (strcmp(arg, "--format=sysv") == 0) opts.fmt = FMT_SYSV;
		else if (strcmp(arg, "--format=gnu") == 0) opts.fmt = FMT_GNU;
		else if (strcmp(arg, "--radix=8") == 0) opts.radix = RADIX_OCT;
		else if (strcmp(arg, "--radix=10") == 0) opts.radix = RADIX_DEC;
		else if (strcmp(arg, "--radix=16") == 0) opts.radix = RADIX_HEX;
		else if (strcmp(arg, "--totals") == 0) opts.show_totals = 1;
		else if (strcmp(arg, "--common") == 0) opts.show_common = 1;
		else {
			const char *p = arg + 1;
			while (*p) {
				if (*p == 'B') opts.fmt = FMT_BERKELEY;
				else if (*p == 'A') opts.fmt = FMT_SYSV;
				else if (*p == 'G') opts.fmt = FMT_GNU;
				else if (*p == 'd') opts.radix = RADIX_DEC;
				else if (*p == 'o') opts.radix = RADIX_OCT;
				else if (*p == 'x') opts.radix = RADIX_HEX;
				else if (*p == 't') opts.show_totals = 1;
				else if (*p == 'f') { /* accepted for POSIX compatibility */ }
				else bb_error_msg_and_die("invalid option -- '%c'", *p);
				p++;
			}
		}
	}

	if (first_file >= argc) {
		errs |= process_file(&opts, "a.out");
		files = 1;
	} else {
		for (i = first_file; i < argc; i++) {
			errs |= process_file(&opts, argv[i]);
			files++;
		}
	}

	if (opts.show_totals && opts.fmt != FMT_SYSV && files > 0 && opts.header_printed) {
		print_berkeley_line(&opts, opts.total_text, opts.total_data, opts.total_bss, "(TOTALS)");
	}

	return errs ? EXIT_FAILURE : EXIT_SUCCESS;
}
