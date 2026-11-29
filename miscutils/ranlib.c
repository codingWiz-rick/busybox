/* vi: set sw=4 ts=4: */
/*
 * ranlib - generate ELF symbol index for static ar archives
 *
 * Implemented in pure C for BusyBox (GPLv2+) following POSIX/SVR4/GNU
 * ar archive symbol table ('/') specifications.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config RANLIB
//config:	bool "ranlib (generate symbol index for static .a archives)"
//config:	default y
//config:	help
//config:	  ranlib creates or updates the GNU/SVR4 '/' symbol index table inside
//config:	  static ar archives so linkers can resolve symbols across ELF members.

//applet:IF_RANLIB(APPLET(ranlib, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_RANLIB) += ranlib.o

//usage:#define ranlib_trivial_usage
//usage:       "[-D|-U] [-t] [-v] ARCHIVE..."
//usage:#define ranlib_full_usage "\n\n"
//usage:       "Generate index to the contents of an ar archive\n"
//usage:     "\n	-D	Operate in deterministic mode (zero timestamps/UID/GID)"
//usage:     "\n	-U	Preserve real member timestamps and ownership"
//usage:     "\n	-t	Update timestamp / symbol table of ARCHIVE"
//usage:     "\n	-v	Verbose diagnostics"

#include "libbb.h"
#include "bb_elf.h"

struct ranlib_sym {
	char *name;
	size_t member_idx;
};

struct ranlib_member {
	char raw_hdr[BB_AR_HDR_LEN];
	const uint8_t *payload;
	size_t payload_sz;
	int is_strtab;
	size_t out_offset;
};

static void format_ar_hdr(char hdr[BB_AR_HDR_LEN], const char *name,
                          time_t mtime, unsigned uid, unsigned gid,
                          unsigned mode, size_t size)
{
	char tmp[64];
	int n = snprintf(tmp, sizeof(tmp), "%-16.16s%-12llu%-6u%-6u%-8o%-10llu%s",
			name, (unsigned long long)mtime, uid, gid, mode,
			(unsigned long long)size, BB_AR_FMAG);
	/* Guarantee exact 60-byte padded header */
	memset(hdr, ' ', BB_AR_HDR_LEN);
	if (n > 0) {
		size_t cp = (size_t)n > BB_AR_HDR_LEN ? BB_AR_HDR_LEN : (size_t)n;
		memcpy(hdr, tmp, cp);
	}
	hdr[58] = '`';
	hdr[59] = '\n';
}

static void collect_member_symbols(const struct ranlib_member *m, size_t member_idx,
                                   struct ranlib_sym **syms, size_t *nsyms, size_t *cap)
{
	struct bb_elf_ctx ctx;
	uint16_t i;

	if (bb_elf_parse(&ctx, m->payload, m->payload_sz) < 0)
		return;

	for (i = 0; i < ctx.e_shnum; i++) {
		const struct bb_elf_shdr *sh = &ctx.shdrs[i];
		const char *strtab;
		size_t strtab_sz, entsz, count, k;

		if (sh->sh_type != SHT_SYMTAB)
			continue;
		if (!bb_elf_bounds_ok(ctx.size, sh->sh_offset, sh->sh_size))
			continue;
		if (sh->sh_link >= ctx.e_shnum)
			continue;
		{
			const struct bb_elf_shdr *strsh = &ctx.shdrs[sh->sh_link];
			if (!bb_elf_bounds_ok(ctx.size, strsh->sh_offset, strsh->sh_size))
				continue;
			strtab = (const char *)(ctx.buf + strsh->sh_offset);
			strtab_sz = (size_t)strsh->sh_size;
		}

		entsz = sh->sh_entsize ? (size_t)sh->sh_entsize : (ctx.is_64 ? 24U : 16U);
		if (entsz < (ctx.is_64 ? 24U : 16U))
			continue;
		count = (size_t)(sh->sh_size / entsz);

		for (k = 1; k < count; k++) {
			uint32_t st_name;
			uint8_t st_info, st_other;
			uint16_t st_shndx;
			uint64_t st_val, st_sz;
			uint8_t bind;
			const char *sname;

			bb_elf_read_sym(&ctx, sh, k, &st_name, &st_info, &st_other,
					&st_shndx, &st_val, &st_sz);
			bind = ELF32_ST_BIND(st_info);
			if (bind != STB_GLOBAL && bind != STB_WEAK && bind != STB_GNU_UNIQUE)
				continue;
			if (st_shndx == SHN_UNDEF)
				continue;
			sname = bb_elf_str(strtab, strtab_sz, st_name);
			if (!sname[0])
				continue;

			if (*nsyms >= *cap) {
				*cap = (*cap == 0) ? 128 : (*cap * 2);
				*syms = xrealloc(*syms, *cap * sizeof(**syms));
			}
			(*syms)[*nsyms].name = xstrdup(sname);
			(*syms)[*nsyms].member_idx = member_idx;
			(*nsyms)++;
		}
	}

	bb_elf_free(&ctx);
}

static int ranlib_archive(const char *path, int deterministic, int verbose)
{
	struct stat st;
	int fd;
	uint8_t *buf;
	size_t sz, off;
	struct ranlib_member *members = NULL;
	size_t nmembers = 0, mcap = 0;
	struct ranlib_sym *syms = NULL;
	size_t nsyms = 0, scap = 0;
	const char *longnames = NULL;
	size_t longnames_sz = 0;
	size_t symtab_payload_sz = 0;
	size_t str_bytes = 0;
	size_t i, cur_off;
	int use_sym64 = 0;
	char *tmp_path;
	FILE *out;
	time_t now = deterministic ? 0 : time(NULL);

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		bb_perror_msg("'%s'", path);
		return 1;
	}
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
		bb_error_msg("'%s' is not a regular file", path);
		close(fd);
		return 1;
	}

	sz = (size_t)st.st_size;
	if (sz < BB_AR_MAG_LEN) {
		bb_error_msg("%s: file format not recognized", path);
		close(fd);
		return 1;
	}

	buf = xmalloc(sz);
	if (full_read(fd, buf, sz) != (ssize_t)sz) {
		free(buf);
		close(fd);
		bb_perror_msg("read '%s'", path);
		return 1;
	}
	close(fd);

	if (memcmp(buf, BB_AR_MAG, BB_AR_MAG_LEN) != 0) {
		free(buf);
		bb_error_msg("%s: not a valid ar archive", path);
		return 1;
	}

	off = BB_AR_MAG_LEN;
	while (1) {
		struct bb_ar_member am;
		int rc = bb_ar_next(buf, sz, &off, longnames, longnames_sz, &am);
		if (rc < 0) {
			free(buf);
			free(members);
			bb_error_msg("%s: malformed archive header", path);
			return 1;
		}
		if (rc == 0)
			break;

		/* Drop existing symbol index; preserve '//' longnames and real members */
		if (am.is_symtab)
			continue;
		if (am.is_strtab) {
			longnames = (const char *)am.data;
			longnames_sz = am.size;
		}

		if (nmembers >= mcap) {
			mcap = mcap ? mcap * 2 : 32;
			members = xrealloc(members, mcap * sizeof(*members));
		}
		{
			struct ranlib_member *rm = &members[nmembers];
			/* Use raw payload slice from original member data start (includes BSD #1/ if any) */
			const uint8_t *raw_payload = buf + am.hdr_offset + BB_AR_HDR_LEN;
			unsigned long long raw_sz = 0;
			bb_ar_parse_decimal(am.raw_hdr + 48, 10, &raw_sz);
			memcpy(rm->raw_hdr, am.raw_hdr, BB_AR_HDR_LEN);
			if (deterministic && !am.is_strtab) {
				/* Zero timestamp (16..27), uid (28..33), gid (34..39), normalize mode 0644 */
				char meta[33];
				snprintf(meta, sizeof(meta), "%-12d%-6d%-6d%-8o", 0, 0, 0, 0100644);
				memcpy(rm->raw_hdr + 16, meta, 32);
			}
			rm->payload = raw_payload;
			rm->payload_sz = (size_t)raw_sz;
			rm->is_strtab = am.is_strtab;
			rm->out_offset = 0;

			if (!am.is_strtab) {
				struct ranlib_member elf_view;
				elf_view.payload = am.data;
				elf_view.payload_sz = am.size;
				collect_member_symbols(&elf_view, nmembers, &syms, &nsyms, &scap);
			}
			nmembers++;
		}
	}

	/* Calculate symbol table payload size and final member offsets */
	for (i = 0; i < nsyms; i++)
		str_bytes += strlen(syms[i].name) + 1;

	if (nsyms > 0) {
		size_t data_bytes = 0;
		for (i = 0; i < nmembers; i++)
			data_bytes += BB_AR_HDR_LEN + members[i].payload_sz + (members[i].payload_sz & 1);
		symtab_payload_sz = 4 + 4 * nsyms + str_bytes;
		if ((uint64_t)BB_AR_MAG_LEN + BB_AR_HDR_LEN + symtab_payload_sz + data_bytes >= 0xffffffffULL) {
			use_sym64 = 1;
			symtab_payload_sz = 8 + 8 * nsyms + str_bytes;
		}
	}

	cur_off = BB_AR_MAG_LEN;
	if (nsyms > 0) {
		cur_off += BB_AR_HDR_LEN + symtab_payload_sz;
		if (cur_off & 1)
			cur_off++;
	}
	for (i = 0; i < nmembers; i++) {
		members[i].out_offset = cur_off;
		cur_off += BB_AR_HDR_LEN + members[i].payload_sz;
		if (cur_off & 1)
			cur_off++;
	}

	tmp_path = xasprintf("%s.ranlib.%d", path, (int)getpid());
	out = fopen(tmp_path, "wb");
	if (!out) {
		bb_perror_msg("cannot create temporary archive '%s'", tmp_path);
		free(tmp_path);
		goto cleanup_fail;
	}

	if (fwrite(BB_AR_MAG, 1, BB_AR_MAG_LEN, out) != BB_AR_MAG_LEN)
		goto write_fail;

	if (nsyms > 0) {
		char sym_hdr[BB_AR_HDR_LEN];
		uint8_t be_buf[8];
		format_ar_hdr(sym_hdr, use_sym64 ? "/SYM64/" : "/", now, 0, 0, 0, symtab_payload_sz);
		if (fwrite(sym_hdr, 1, BB_AR_HDR_LEN, out) != BB_AR_HDR_LEN)
			goto write_fail;

		if (use_sym64) {
			bb_elf_put64(1, be_buf, (uint64_t)nsyms);
			if (fwrite(be_buf, 1, 8, out) != 8)
				goto write_fail;
			for (i = 0; i < nsyms; i++) {
				bb_elf_put64(1, be_buf, (uint64_t)members[syms[i].member_idx].out_offset);
				if (fwrite(be_buf, 1, 8, out) != 8)
					goto write_fail;
			}
		} else {
			bb_elf_put32(1, be_buf, (uint32_t)nsyms);
			if (fwrite(be_buf, 1, 4, out) != 4)
				goto write_fail;
			for (i = 0; i < nsyms; i++) {
				bb_elf_put32(1, be_buf, (uint32_t)members[syms[i].member_idx].out_offset);
				if (fwrite(be_buf, 1, 4, out) != 4)
					goto write_fail;
			}
		}

		for (i = 0; i < nsyms; i++) {
			size_t slen = strlen(syms[i].name) + 1;
			if (fwrite(syms[i].name, 1, slen, out) != slen)
				goto write_fail;
		}
		if (symtab_payload_sz & 1) {
			if (fputc('\n', out) == EOF)
				goto write_fail;
		}
	}

	for (i = 0; i < nmembers; i++) {
		if (fwrite(members[i].raw_hdr, 1, BB_AR_HDR_LEN, out) != BB_AR_HDR_LEN)
			goto write_fail;
		if (members[i].payload_sz > 0 &&
		    fwrite(members[i].payload, 1, members[i].payload_sz, out) != members[i].payload_sz)
			goto write_fail;
		if (members[i].payload_sz & 1) {
			if (fputc('\n', out) == EOF)
				goto write_fail;
		}
	}

	if (fclose(out) != 0) {
		out = NULL;
		goto write_fail;
	}

	chmod(tmp_path, st.st_mode & 07777);
	if (rename(tmp_path, path) < 0) {
		bb_perror_msg("rename '%s' -> '%s'", tmp_path, path);
		unlink(tmp_path);
		free(tmp_path);
		goto cleanup_fail;
	}

	if (verbose)
		printf("ranlib: updated symbol table for '%s' (%zu symbols)\n", path, nsyms);

	free(tmp_path);
	for (i = 0; i < nsyms; i++)
		free(syms[i].name);
	free(syms);
	free(members);
	free(buf);
	return 0;

write_fail:
	if (out)
		fclose(out);
	unlink(tmp_path);
	free(tmp_path);
	bb_perror_msg("write '%s'", path);
cleanup_fail:
	for (i = 0; i < nsyms; i++)
		free(syms[i].name);
	free(syms);
	free(members);
	free(buf);
	return 1;
}

int ranlib_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int ranlib_main(int argc UNUSED_PARAM, char **argv)
{
	int deterministic = 1;
	int verbose = 0;
	unsigned opts;
	int errs = 0;

	/* GNU binutils 2.27+ defaults to deterministic mode unless -U is passed */
	opts = getopt32(argv, "^" "DUtvV" "\0" "-1");
	if (opts & (1 << 1)) /* -U */
		deterministic = 0;
	if (opts & (1 << 0)) /* -D */
		deterministic = 1;
	if (opts & (1 << 3)) /* -v */
		verbose = 1;
	if (opts & (1 << 4)) { /* -V */
		puts("ranlib (BusyBox ELF binutils)");
		return EXIT_SUCCESS;
	}

	argv += optind;
	while (*argv) {
		errs |= ranlib_archive(*argv++, deterministic, verbose);
	}

	return errs ? EXIT_FAILURE : EXIT_SUCCESS;
}
