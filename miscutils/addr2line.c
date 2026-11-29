/* vi: set sw=4 ts=4: */
/*
 * addr2line - convert ELF addresses into source file, line number, and function
 *
 * Implemented in pure C for BusyBox (GPLv2+) with full DWARF v2/v3/v4/v5
 * .debug_line state-machine decoding, .debug_info/.debug_abbrev function and
 * inlined call-site unwinding (-f, -i), C++ demangling (-C), and .symtab fallback.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config ADDR2LINE
//config:	bool "addr2line (convert addresses into file names and line numbers)"
//config:	default y
//config:	help
//config:	  addr2line translates program addresses into source file names,
//config:	  line numbers, and function names (including inlines) using DWARF
//config:	  debug information or ELF symbol tables.

//applet:IF_ADDR2LINE(APPLET(addr2line, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_ADDR2LINE) += addr2line.o

//usage:#define addr2line_trivial_usage
//usage:       "[-afCips] [-e EXE] [-j SECTION] [ADDR]..."
//usage:#define addr2line_full_usage "\n\n"
//usage:       "Convert program addresses into file names and line numbers\n"
//usage:     "\n	-e, --exe=FILE		Input ELF file (default: a.out)"
//usage:     "\n	-a, --addresses		Display addresses before source locations"
//usage:     "\n	-f, --functions		Display function names"
//usage:     "\n	-C, --demangle		Demangle C++ function names"
//usage:     "\n	-i, --inlines		Unwind inlined call sites"
//usage:     "\n	-p, --pretty-print	Format output on a single human-readable line"
//usage:     "\n	-s, --basenames		Strip directory prefixes from file paths"
//usage:     "\n	-j, --section=NAME	Interpret addresses relative to section NAME"

#include "libbb.h"
#include "bb_elf.h"
#include "binutils_demangle.h"
#include <sys/mman.h>

/* DWARF tags, attributes, forms, and line opcodes */
#define DW_TAG_compile_unit       0x11
#define DW_TAG_inlined_subroutine 0x1d
#define DW_TAG_subprogram         0x2e

#define DW_AT_name                0x03
#define DW_AT_stmt_list           0x10
#define DW_AT_low_pc              0x11
#define DW_AT_high_pc             0x12
#define DW_AT_comp_dir            0x1b
#define DW_AT_abstract_origin     0x31
#define DW_AT_specification       0x47
#define DW_AT_ranges              0x55
#define DW_AT_call_file           0x58
#define DW_AT_call_line           0x59
#define DW_AT_linkage_name        0x6e
#define DW_AT_MIPS_linkage_name   0x2007

#define DW_FORM_addr              0x01
#define DW_FORM_block2            0x03
#define DW_FORM_block4            0x04
#define DW_FORM_data2             0x05
#define DW_FORM_data4             0x06
#define DW_FORM_data8             0x07
#define DW_FORM_string            0x08
#define DW_FORM_block             0x09
#define DW_FORM_block1            0x0a
#define DW_FORM_data1             0x0b
#define DW_FORM_flag              0x0c
#define DW_FORM_sdata             0x0d
#define DW_FORM_strp              0x0e
#define DW_FORM_udata             0x0f
#define DW_FORM_ref_addr          0x10
#define DW_FORM_ref1              0x11
#define DW_FORM_ref2              0x12
#define DW_FORM_ref4              0x13
#define DW_FORM_ref8              0x14
#define DW_FORM_ref_udata         0x15
#define DW_FORM_indirect          0x16
#define DW_FORM_sec_offset        0x17
#define DW_FORM_exprloc           0x18
#define DW_FORM_flag_present      0x19
#define DW_FORM_strx              0x1a
#define DW_FORM_addrx             0x1b
#define DW_FORM_ref_sup4          0x1c
#define DW_FORM_strp_sup          0x1d
#define DW_FORM_data16            0x1e
#define DW_FORM_line_strp         0x1f
#define DW_FORM_ref_sig8          0x20
#define DW_FORM_implicit_const    0x21
#define DW_FORM_loclistx          0x22
#define DW_FORM_rnglistx          0x23
#define DW_FORM_strx1             0x25
#define DW_FORM_strx2             0x26
#define DW_FORM_strx3             0x27
#define DW_FORM_strx4             0x28
#define DW_FORM_addrx1            0x29
#define DW_FORM_addrx2            0x2a
#define DW_FORM_addrx3            0x2b
#define DW_FORM_addrx4            0x2c

#define DW_LNS_copy               1
#define DW_LNS_advance_pc         2
#define DW_LNS_advance_line       3
#define DW_LNS_set_file           4
#define DW_LNS_set_column         5
#define DW_LNS_negate_stmt        6
#define DW_LNS_set_basic_block    7
#define DW_LNS_const_add_pc       8
#define DW_LNS_fixed_advance_pc   9
#define DW_LNS_set_prologue_end   10
#define DW_LNS_set_epilogue_begin 11
#define DW_LNS_set_isa            12

#define DW_LNE_end_sequence       1
#define DW_LNE_set_address        2
#define DW_LNE_define_file        3
#define DW_LNE_set_discriminator  4

#define DW_LNCT_path              1
#define DW_LNCT_directory_index   2

#define DW_RLE_end_of_list        0x00
#define DW_RLE_base_addressx      0x01
#define DW_RLE_startx_endx        0x02
#define DW_RLE_startx_length      0x03
#define DW_RLE_offset_pair        0x04
#define DW_RLE_base_address       0x05
#define DW_RLE_start_end          0x06
#define DW_RLE_start_length       0x07

struct a2l_sec {
	const uint8_t *data;
	size_t size;
};

struct a2l_file {
	char *name;
	uint64_t dir_idx;
};

struct a2l_line_cu {
	uint64_t cu_offset;
	char **dirs;
	size_t ndirs;
	struct a2l_file *files;
	size_t nfiles;
};

struct a2l_frame {
	char *func;
	char *file;
	uint64_t line;
};

struct a2l_ctx {
	struct bb_elf_ctx elf;
	struct a2l_sec debug_line;
	struct a2l_sec debug_line_str;
	struct a2l_sec debug_info;
	struct a2l_sec debug_abbrev;
	struct a2l_sec debug_str;
	struct a2l_sec debug_ranges;
	struct a2l_sec debug_rnglists;
	int is_be;
	int addr_sz;
};

static uint64_t read_uleb(const uint8_t **p, const uint8_t *end)
{
	uint64_t res = 0;
	int shift = 0;
	while (*p < end) {
		uint8_t b = *(*p)++;
		if (shift < 64)
			res |= ((uint64_t)(b & 0x7f)) << shift;
		if (!(b & 0x80))
			break;
		shift += 7;
	}
	return res;
}

static int64_t read_sleb(const uint8_t **p, const uint8_t *end)
{
	uint64_t res = 0;
	int shift = 0;
	uint8_t b = 0;
	while (*p < end) {
		b = *(*p)++;
		if (shift < 64)
			res |= ((uint64_t)(b & 0x7f)) << shift;
		shift += 7;
		if (!(b & 0x80))
			break;
	}
	if ((shift < 64) && (b & 0x40))
		res |= (~0ULL << shift);
	return (int64_t)res;
}

static uint64_t read_uint_sz(const uint8_t **p, const uint8_t *end, int sz, int is_be)
{
	uint64_t v = 0;
	if ((size_t)(end - *p) < (size_t)sz) {
		*p = end;
		return 0;
	}
	if (sz == 1) v = **p;
	else if (sz == 2) v = bb_elf_get16(is_be, *p);
	else if (sz == 4) v = bb_elf_get32(is_be, *p);
	else if (sz == 8) v = bb_elf_get64(is_be, *p);
	*p += sz;
	return v;
}

static const char *read_cstr_safe(const uint8_t **p, const uint8_t *end)
{
	const uint8_t *nul;
	const char *s;
	if (*p >= end)
		return "";
	nul = memchr(*p, '\0', (size_t)(end - *p));
	s = (const char *)*p;
	if (nul) {
		*p = nul + 1;
		return s;
	}
	*p = end;
	return "";
}

static const char *get_str_at(const struct a2l_sec *sec, uint64_t off)
{
	if (!sec->data || off >= sec->size)
		return NULL;
	return memchr(sec->data + off, '\0', sec->size - (size_t)off)
		? (const char *)(sec->data + off)
		: NULL;
}

static void find_section(const struct bb_elf_ctx *elf, const char *name, struct a2l_sec *out)
{
	uint16_t i;
	memset(out, 0, sizeof(*out));
	for (i = 0; i < elf->e_shnum; i++) {
		if (strcmp(elf->shdrs[i].name, name) == 0 &&
		    elf->shdrs[i].sh_type != SHT_NOBITS &&
		    bb_elf_bounds_ok(elf->size, elf->shdrs[i].sh_offset, elf->shdrs[i].sh_size)) {
			out->data = elf->buf + elf->shdrs[i].sh_offset;
			out->size = (size_t)elf->shdrs[i].sh_size;
			return;
		}
	}
}

static char *join_dir_file(const char *comp_dir, const char *dir, const char *file)
{
	if (!file || !file[0])
		return xstrdup("??");
	if (file[0] == '/')
		return xstrdup(file);
	if (dir && dir[0]) {
		if (dir[0] == '/' || !comp_dir || !comp_dir[0])
			return xasprintf("%s/%s", dir, file);
		return xasprintf("%s/%s/%s", comp_dir, dir, file);
	}
	if (comp_dir && comp_dir[0])
		return xasprintf("%s/%s", comp_dir, file);
	return xstrdup(file);
}

static void free_line_cu(struct a2l_line_cu *lcu)
{
	size_t i;
	for (i = 0; i < lcu->ndirs; i++)
		free(lcu->dirs[i]);
	free(lcu->dirs);
	for (i = 0; i < lcu->nfiles; i++)
		free(lcu->files[i].name);
	free(lcu->files);
	memset(lcu, 0, sizeof(*lcu));
}

/* Skip any non-text DWARF form cleanly while parsing v5 directory/file format tables */
static void parse_v5_lnct_entry(const struct a2l_ctx *ctx, const uint8_t **p, const uint8_t *end,
                                uint64_t form, int is_64_dwarf,
                                char **out_str, uint64_t *out_num)
{
	int off_sz = is_64_dwarf ? 8 : 4;
	switch (form) {
	case DW_FORM_string: {
		const char *s = read_cstr_safe(p, end);
		if (out_str) { free(*out_str); *out_str = xstrdup(s); }
		break;
	}
	case DW_FORM_line_strp: {
		uint64_t off = read_uint_sz(p, end, off_sz, ctx->is_be);
		const char *s = get_str_at(&ctx->debug_line_str, off);
		if (out_str && s) { free(*out_str); *out_str = xstrdup(s); }
		break;
	}
	case DW_FORM_strp: {
		uint64_t off = read_uint_sz(p, end, off_sz, ctx->is_be);
		const char *s = get_str_at(&ctx->debug_str, off);
		if (out_str && s) { free(*out_str); *out_str = xstrdup(s); }
		break;
	}
	case DW_FORM_data1: case DW_FORM_flag:
		{ uint64_t v = read_uint_sz(p, end, 1, ctx->is_be); if (out_num) *out_num = v; break; }
	case DW_FORM_data2:
		{ uint64_t v = read_uint_sz(p, end, 2, ctx->is_be); if (out_num) *out_num = v; break; }
	case DW_FORM_data4:
		{ uint64_t v = read_uint_sz(p, end, 4, ctx->is_be); if (out_num) *out_num = v; break; }
	case DW_FORM_data8:
		{ uint64_t v = read_uint_sz(p, end, 8, ctx->is_be); if (out_num) *out_num = v; break; }
	case DW_FORM_data16:
		*p = (*p + 16 <= end) ? (*p + 16) : end;
		break;
	case DW_FORM_udata:
		{ uint64_t v = read_uleb(p, end); if (out_num) *out_num = v; break; }
	case DW_FORM_sdata:
		{ int64_t v = read_sleb(p, end); if (out_num) *out_num = (uint64_t)v; break; }
	case DW_FORM_block1: {
		uint64_t l = read_uint_sz(p, end, 1, ctx->is_be);
		*p = (l <= (uint64_t)(end - *p)) ? (*p + l) : end;
		break;
	}
	case DW_FORM_block: {
		uint64_t l = read_uleb(p, end);
		*p = (l <= (uint64_t)(end - *p)) ? (*p + l) : end;
		break;
	}
	case DW_FORM_strx1: case DW_FORM_addrx1:
		read_uint_sz(p, end, 1, ctx->is_be);
		break;
	case DW_FORM_strx2: case DW_FORM_addrx2:
		read_uint_sz(p, end, 2, ctx->is_be);
		break;
	case DW_FORM_strx4: case DW_FORM_addrx4:
		read_uint_sz(p, end, 4, ctx->is_be);
		break;
	case DW_FORM_strx: case DW_FORM_addrx:
		read_uleb(p, end);
		break;
	default:
		*p = end;
		break;
	}
}

/*
 * Execute a DWARF .debug_line program starting at cu_off.
 * If query_addr != UINT64_MAX and matches a line sequence, sets *out_file and *out_line.
 * If lcu_out != NULL, populates its directory/file table (for DW_AT_call_file lookup).
 */
static int eval_debug_line_cu(const struct a2l_ctx *ctx, uint64_t cu_off,
                              uint64_t query_addr,
                              const char *comp_dir,
                              char **out_file, uint64_t *out_line,
                              struct a2l_line_cu *lcu_out,
                              uint64_t *next_cu_off)
{
	const uint8_t *p, *sec_end, *unit_end, *prog_start;
	uint64_t unit_len, hdr_len;
	int is_64_dwarf = 0;
	uint16_t version;
	uint8_t min_insn_len = 1, max_ops_per_insn = 1, default_is_stmt = 1;
	int8_t line_base = -5;
	uint8_t line_range = 14, opcode_base = 13;
	const uint8_t *std_op_lens;
	struct a2l_line_cu lcu;
	int found = 0;

	if (!ctx->debug_line.data || cu_off >= ctx->debug_line.size)
		return 0;

	memset(&lcu, 0, sizeof(lcu));
	lcu.cu_offset = cu_off;
	p = ctx->debug_line.data + cu_off;
	sec_end = ctx->debug_line.data + ctx->debug_line.size;

	unit_len = read_uint_sz(&p, sec_end, 4, ctx->is_be);
	if (unit_len == 0xffffffffU) {
		is_64_dwarf = 1;
		unit_len = read_uint_sz(&p, sec_end, 8, ctx->is_be);
	}
	if (unit_len == 0 || unit_len > (uint64_t)(sec_end - p))
		return 0;

	unit_end = p + unit_len;
	if (next_cu_off)
		*next_cu_off = (uint64_t)(unit_end - ctx->debug_line.data);

	version = (uint16_t)read_uint_sz(&p, unit_end, 2, ctx->is_be);
	if (version < 2 || version > 5)
		return 0;

	if (version >= 5) {
		/* DWARF 5 adds address_size and segment_selector_size */
		(void)read_uint_sz(&p, unit_end, 1, ctx->is_be);
		(void)read_uint_sz(&p, unit_end, 1, ctx->is_be);
	}

	hdr_len = read_uint_sz(&p, unit_end, is_64_dwarf ? 8 : 4, ctx->is_be);
	if (hdr_len > (uint64_t)(unit_end - p))
		return 0;
	prog_start = p + hdr_len;

	min_insn_len = (uint8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);
	if (version >= 4)
		max_ops_per_insn = (uint8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);
	if (max_ops_per_insn == 0) max_ops_per_insn = 1;
	default_is_stmt = (uint8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);
	line_base = (int8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);
	line_range = (uint8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);
	if (line_range == 0) line_range = 1;
	opcode_base = (uint8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);

	std_op_lens = p;
	if (opcode_base > 1) {
		size_t skip = (size_t)(opcode_base - 1);
		if (skip > (size_t)(prog_start - p))
			goto out_cleanup;
		p += skip;
	}

	if (version <= 4) {
		/* Index 0 in DWARF 2-4 file tables is implicit empty directory */
		lcu.dirs = xmalloc(sizeof(char *));
		lcu.dirs[0] = xstrdup("");
		lcu.ndirs = 1;
		while (p < prog_start && *p != 0) {
			const char *d = read_cstr_safe(&p, prog_start);
			lcu.dirs = xrealloc(lcu.dirs, (lcu.ndirs + 1) * sizeof(char *));
			lcu.dirs[lcu.ndirs++] = xstrdup(d);
		}
		if (p < prog_start && *p == 0) p++;

		/* Index 0 placeholder for 1-based DWARF 2-4 file table */
		lcu.files = xmalloc(sizeof(struct a2l_file));
		lcu.files[0].name = xstrdup("??");
		lcu.files[0].dir_idx = 0;
		lcu.nfiles = 1;
		while (p < prog_start && *p != 0) {
			const char *fn = read_cstr_safe(&p, prog_start);
			uint64_t didx = read_uleb(&p, prog_start);
			(void)read_uleb(&p, prog_start); /* mtime */
			(void)read_uleb(&p, prog_start); /* size */
			lcu.files = xrealloc(lcu.files, (lcu.nfiles + 1) * sizeof(*lcu.files));
			lcu.files[lcu.nfiles].name = xstrdup(fn);
			lcu.files[lcu.nfiles].dir_idx = didx;
			lcu.nfiles++;
		}
		if (p < prog_start && *p == 0) p++;
	} else {
		/* DWARF 5 directory & file tables use explicit format descriptors */
		uint8_t fmt_cnt = (uint8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);
		uint64_t *fmt_type = xzalloc((fmt_cnt ? fmt_cnt : 1) * sizeof(uint64_t));
		uint64_t *fmt_form = xzalloc((fmt_cnt ? fmt_cnt : 1) * sizeof(uint64_t));
		uint64_t ent_cnt, ei, fi;

		for (ei = 0; ei < fmt_cnt; ei++) {
			fmt_type[ei] = read_uleb(&p, prog_start);
			fmt_form[ei] = read_uleb(&p, prog_start);
		}
		ent_cnt = read_uleb(&p, prog_start);
		for (ei = 0; ei < ent_cnt && ei < 65536; ei++) {
			char *dstr = NULL;
			for (fi = 0; fi < fmt_cnt; fi++) {
				parse_v5_lnct_entry(ctx, &p, prog_start, fmt_form[fi], is_64_dwarf,
						(fmt_type[fi] == DW_LNCT_path) ? &dstr : NULL, NULL);
			}
			lcu.dirs = xrealloc(lcu.dirs, (lcu.ndirs + 1) * sizeof(char *));
			lcu.dirs[lcu.ndirs++] = dstr ? dstr : xstrdup("");
		}
		free(fmt_type);
		free(fmt_form);

		fmt_cnt = (uint8_t)read_uint_sz(&p, prog_start, 1, ctx->is_be);
		fmt_type = xzalloc((fmt_cnt ? fmt_cnt : 1) * sizeof(uint64_t));
		fmt_form = xzalloc((fmt_cnt ? fmt_cnt : 1) * sizeof(uint64_t));
		for (ei = 0; ei < fmt_cnt; ei++) {
			fmt_type[ei] = read_uleb(&p, prog_start);
			fmt_form[ei] = read_uleb(&p, prog_start);
		}
		ent_cnt = read_uleb(&p, prog_start);
		for (ei = 0; ei < ent_cnt && ei < 65536; ei++) {
			char *fstr = NULL;
			uint64_t didx = 0;
			for (fi = 0; fi < fmt_cnt; fi++) {
				parse_v5_lnct_entry(ctx, &p, prog_start, fmt_form[fi], is_64_dwarf,
						(fmt_type[fi] == DW_LNCT_path) ? &fstr : NULL,
						(fmt_type[fi] == DW_LNCT_directory_index) ? &didx : NULL);
			}
			lcu.files = xrealloc(lcu.files, (lcu.nfiles + 1) * sizeof(*lcu.files));
			lcu.files[lcu.nfiles].name = fstr ? fstr : xstrdup("??");
			lcu.files[lcu.nfiles].dir_idx = didx;
			lcu.nfiles++;
		}
		free(fmt_type);
		free(fmt_form);
	}

	if (query_addr == UINT64_MAX) {
		if (lcu_out) {
			*lcu_out = lcu;
			return 1;
		}
		goto out_cleanup;
	}

	/* Run DWARF line-number program state machine */
	p = prog_start;
	{
		uint64_t addr = 0, op_index = 0;
		uint64_t file = 1, line = 1;
		uint8_t is_stmt = default_is_stmt;
		uint64_t prev_addr = 0, prev_file = 1, prev_line = 1;
		int have_prev = 0;

		while (p < unit_end) {
			uint8_t op = *p++;
			int emit_row = 0;
			int is_end_seq = 0;

			if (op == 0) {
				/* Extended opcode */
				uint64_t ext_len = read_uleb(&p, unit_end);
				const uint8_t *ext_end = (ext_len <= (uint64_t)(unit_end - p)) ? (p + ext_len) : unit_end;
				uint8_t subop;
				if (p >= ext_end) { p = ext_end; continue; }
				subop = *p++;
				switch (subop) {
				case DW_LNE_end_sequence:
					emit_row = 1;
					is_end_seq = 1;
					break;
				case DW_LNE_set_address:
					addr = read_uint_sz(&p, ext_end, ctx->addr_sz, ctx->is_be);
					op_index = 0;
					break;
				case DW_LNE_define_file: {
					const char *fn = read_cstr_safe(&p, ext_end);
					uint64_t didx = read_uleb(&p, ext_end);
					(void)read_uleb(&p, ext_end);
					(void)read_uleb(&p, ext_end);
					lcu.files = xrealloc(lcu.files, (lcu.nfiles + 1) * sizeof(*lcu.files));
					lcu.files[lcu.nfiles].name = xstrdup(fn);
					lcu.files[lcu.nfiles].dir_idx = didx;
					lcu.nfiles++;
					break;
				}
				case DW_LNE_set_discriminator:
					(void)read_uleb(&p, ext_end);
					break;
				default:
					break;
				}
				p = ext_end;
			} else if (op < opcode_base) {
				switch (op) {
				case DW_LNS_copy:
					emit_row = 1;
					break;
				case DW_LNS_advance_pc: {
					uint64_t adv = read_uleb(&p, unit_end);
					uint64_t tot = op_index + adv;
					addr += min_insn_len * (tot / max_ops_per_insn);
					op_index = tot % max_ops_per_insn;
					break;
				}
				case DW_LNS_advance_line:
					line = (uint64_t)((int64_t)line + read_sleb(&p, unit_end));
					break;
				case DW_LNS_set_file:
					file = read_uleb(&p, unit_end);
					break;
				case DW_LNS_set_column:
					(void)read_uleb(&p, unit_end);
					break;
				case DW_LNS_negate_stmt:
					is_stmt = !is_stmt;
					break;
				case DW_LNS_set_basic_block:
					break;
				case DW_LNS_const_add_pc: {
					uint8_t adj = (uint8_t)(255 - opcode_base);
					uint64_t adv = adj / line_range;
					uint64_t tot = op_index + adv;
					addr += min_insn_len * (tot / max_ops_per_insn);
					op_index = tot % max_ops_per_insn;
					break;
				}
				case DW_LNS_fixed_advance_pc:
					addr += read_uint_sz(&p, unit_end, 2, ctx->is_be);
					op_index = 0;
					break;
				case DW_LNS_set_prologue_end:
				case DW_LNS_set_epilogue_begin:
					break;
				case DW_LNS_set_isa:
					(void)read_uleb(&p, unit_end);
					break;
				default: {
					uint8_t nops = std_op_lens[op - 1];
					while (nops-- && p < unit_end)
						(void)read_uleb(&p, unit_end);
					break;
				}
				}
			} else {
				/* Special opcode */
				uint8_t adj = (uint8_t)(op - opcode_base);
				uint64_t op_adv = adj / line_range;
				uint64_t tot = op_index + op_adv;
				addr += min_insn_len * (tot / max_ops_per_insn);
				op_index = tot % max_ops_per_insn;
				line = (uint64_t)((int64_t)line + (int64_t)(line_base + (adj % line_range)));
				emit_row = 1;
			}

			if (emit_row) {
				if (have_prev && query_addr >= prev_addr && query_addr < addr) {
					const char *fname = (prev_file < lcu.nfiles) ? lcu.files[prev_file].name : "??";
					const char *dname = (prev_file < lcu.nfiles && lcu.files[prev_file].dir_idx < lcu.ndirs)
					                  ? lcu.dirs[lcu.files[prev_file].dir_idx] : "";
					*out_file = join_dir_file(comp_dir, dname, fname);
					*out_line = prev_line;
					found = 1;
					break;
				}
				if (is_end_seq) {
					addr = 0;
					op_index = 0;
					file = 1;
					line = 1;
					is_stmt = default_is_stmt;
					have_prev = 0;
				} else {
					prev_addr = addr;
					prev_file = file;
					prev_line = line;
					have_prev = 1;
				}
			}
		}
	}

out_cleanup:
	if (lcu_out && !found)
		*lcu_out = lcu;
	else
		free_line_cu(&lcu);
	return found;
}

/* Abbreviation table entry for minimal .debug_info DIE traversal */
struct a2l_attr {
	uint64_t name;
	uint64_t form;
	int64_t impl_const;
};

struct a2l_abbrev {
	uint64_t code;
	uint64_t tag;
	uint8_t has_children;
	struct a2l_attr *attrs;
	size_t nattrs;
};

static void free_abbrevs(struct a2l_abbrev *ab, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++)
		free(ab[i].attrs);
	free(ab);
}

static struct a2l_abbrev *parse_abbrev_table(const uint8_t *base, size_t sz, uint64_t off, size_t *out_n)
{
	const uint8_t *p, *end;
	struct a2l_abbrev *arr = NULL;
	size_t n = 0, cap = 0;

	*out_n = 0;
	if (!base || off >= sz)
		return NULL;
	p = base + off;
	end = base + sz;

	while (p < end) {
		uint64_t code = read_uleb(&p, end);
		struct a2l_abbrev *a;
		if (code == 0)
			break;
		if (n >= cap) {
			cap = cap ? cap * 2 : 32;
			arr = xrealloc(arr, cap * sizeof(*arr));
		}
		a = &arr[n++];
		memset(a, 0, sizeof(*a));
		a->code = code;
		a->tag = read_uleb(&p, end);
		a->has_children = (p < end) ? *p++ : 0;

		while (p < end) {
			uint64_t an = read_uleb(&p, end);
			uint64_t af = read_uleb(&p, end);
			int64_t ic = 0;
			if (an == 0 && af == 0)
				break;
			if (af == DW_FORM_implicit_const)
				ic = read_sleb(&p, end);
			a->attrs = xrealloc(a->attrs, (a->nattrs + 1) * sizeof(*a->attrs));
			a->attrs[a->nattrs].name = an;
			a->attrs[a->nattrs].form = af;
			a->attrs[a->nattrs].impl_const = ic;
			a->nattrs++;
		}
	}

	*out_n = n;
	return arr;
}

static const struct a2l_abbrev *find_abbrev(const struct a2l_abbrev *ab, size_t n, uint64_t code)
{
	size_t i;
	for (i = 0; i < n; i++) {
		if (ab[i].code == code)
			return &ab[i];
	}
	return NULL;
}

static void skip_or_read_attr(const struct a2l_ctx *ctx, const uint8_t **p, const uint8_t *end,
                                uint64_t form, int64_t impl_const, int cu_addr_sz,
                                int is_64_dwarf, uint64_t cu_off,
                                uint64_t *num_out, const char **str_out, uint64_t *ref_out)
{
	uint64_t num = 0;
	const char *str = NULL;
	uint64_t ref = 0;
	int off_sz = is_64_dwarf ? 8 : 4;

	if (form == DW_FORM_indirect)
		form = read_uleb(p, end);

	switch (form) {
	case DW_FORM_addr:
		num = read_uint_sz(p, end, cu_addr_sz, ctx->is_be);
		break;
	case DW_FORM_data1: case DW_FORM_flag:
		num = read_uint_sz(p, end, 1, ctx->is_be);
		break;
	case DW_FORM_data2:
		num = read_uint_sz(p, end, 2, ctx->is_be);
		break;
	case DW_FORM_data4:
		num = read_uint_sz(p, end, 4, ctx->is_be);
		break;
	case DW_FORM_data8:
		num = read_uint_sz(p, end, 8, ctx->is_be);
		break;
	case DW_FORM_data16:
		*p = (*p + 16 <= end) ? (*p + 16) : end;
		break;
	case DW_FORM_sdata:
		num = (uint64_t)read_sleb(p, end);
		break;
	case DW_FORM_udata:
		num = read_uleb(p, end);
		break;
	case DW_FORM_implicit_const:
		num = (uint64_t)impl_const;
		break;
	case DW_FORM_flag_present:
		num = 1;
		break;
	case DW_FORM_sec_offset:
		num = read_uint_sz(p, end, off_sz, ctx->is_be);
		break;
	case DW_FORM_string:
		str = read_cstr_safe(p, end);
		break;
	case DW_FORM_strp:
		num = read_uint_sz(p, end, off_sz, ctx->is_be);
		str = get_str_at(&ctx->debug_str, num);
		break;
	case DW_FORM_line_strp:
		num = read_uint_sz(p, end, off_sz, ctx->is_be);
		str = get_str_at(&ctx->debug_line_str, num);
		break;
	case DW_FORM_ref1:
		ref = cu_off + read_uint_sz(p, end, 1, ctx->is_be);
		break;
	case DW_FORM_ref2:
		ref = cu_off + read_uint_sz(p, end, 2, ctx->is_be);
		break;
	case DW_FORM_ref4:
		ref = cu_off + read_uint_sz(p, end, 4, ctx->is_be);
		break;
	case DW_FORM_ref8:
		ref = cu_off + read_uint_sz(p, end, 8, ctx->is_be);
		break;
	case DW_FORM_ref_udata:
		ref = cu_off + read_uleb(p, end);
		break;
	case DW_FORM_ref_addr:
		ref = read_uint_sz(p, end, off_sz, ctx->is_be);
		break;
	case DW_FORM_ref_sig8:
		*p = (*p + 8 <= end) ? (*p + 8) : end;
		break;
	case DW_FORM_ref_sup4:
		*p = (*p + 4 <= end) ? (*p + 4) : end;
		break;
	case DW_FORM_strp_sup:
		*p = (*p + off_sz <= end) ? (*p + off_sz) : end;
		break;
	case DW_FORM_block1: {
		uint64_t l = read_uint_sz(p, end, 1, ctx->is_be);
		*p = (l <= (uint64_t)(end - *p)) ? (*p + l) : end;
		break;
	}
	case DW_FORM_block2: {
		uint64_t l = read_uint_sz(p, end, 2, ctx->is_be);
		*p = (l <= (uint64_t)(end - *p)) ? (*p + l) : end;
		break;
	}
	case DW_FORM_block4: {
		uint64_t l = read_uint_sz(p, end, 4, ctx->is_be);
		*p = (l <= (uint64_t)(end - *p)) ? (*p + l) : end;
		break;
	}
	case DW_FORM_block:
	case DW_FORM_exprloc: {
		uint64_t l = read_uleb(p, end);
		*p = (l <= (uint64_t)(end - *p)) ? (*p + l) : end;
		break;
	}
	case DW_FORM_strx1: case DW_FORM_addrx1:
		read_uint_sz(p, end, 1, ctx->is_be);
		break;
	case DW_FORM_strx2: case DW_FORM_addrx2:
		read_uint_sz(p, end, 2, ctx->is_be);
		break;
	case DW_FORM_strx3: case DW_FORM_addrx3:
		read_uint_sz(p, end, 3, ctx->is_be);
		break;
	case DW_FORM_strx4: case DW_FORM_addrx4:
		read_uint_sz(p, end, 4, ctx->is_be);
		break;
	case DW_FORM_strx: case DW_FORM_addrx:
	case DW_FORM_loclistx: case DW_FORM_rnglistx:
		read_uleb(p, end);
		break;
	default:
		*p = end;
		break;
	}

	if (num_out) *num_out = num;
	if (str_out) *str_out = str;
	if (ref_out) *ref_out = ref;
}

static int addr_in_ranges_v4(const struct a2l_ctx *ctx, uint64_t ranges_off,
                             uint64_t cu_base, int addr_sz, uint64_t query)
{
	const uint8_t *p, *end;
	uint64_t base = cu_base;
	uint64_t max_addr = (addr_sz == 8) ? UINT64_MAX : 0xffffffffULL;

	if (!ctx->debug_ranges.data || ranges_off >= ctx->debug_ranges.size)
		return 0;
	p = ctx->debug_ranges.data + ranges_off;
	end = ctx->debug_ranges.data + ctx->debug_ranges.size;
	while (p < end) {
		uint64_t s = read_uint_sz(&p, end, addr_sz, ctx->is_be);
		uint64_t e = read_uint_sz(&p, end, addr_sz, ctx->is_be);
		if (s == 0 && e == 0)
			break;
		if (s == max_addr) {
			base = e;
		} else if (query >= base + s && query < base + e) {
			return 1;
		}
	}
	return 0;
}

static int addr_in_rnglists_v5(const struct a2l_ctx *ctx, uint64_t rle_off,
                               uint64_t cu_base, int addr_sz, uint64_t query)
{
	const uint8_t *p, *end;
	uint64_t base = cu_base;

	if (!ctx->debug_rnglists.data || rle_off >= ctx->debug_rnglists.size)
		return 0;
	p = ctx->debug_rnglists.data + rle_off;
	end = ctx->debug_rnglists.data + ctx->debug_rnglists.size;
	while (p < end) {
		uint8_t kind = *p++;
		if (kind == DW_RLE_end_of_list)
			break;
		switch (kind) {
		case DW_RLE_base_address:
			base = read_uint_sz(&p, end, addr_sz, ctx->is_be);
			break;
		case DW_RLE_offset_pair: {
			uint64_t s = base + read_uleb(&p, end);
			uint64_t e = base + read_uleb(&p, end);
			if (query >= s && query < e)
				return 1;
			break;
		}
		case DW_RLE_start_end: {
			uint64_t s = read_uint_sz(&p, end, addr_sz, ctx->is_be);
			uint64_t e = read_uint_sz(&p, end, addr_sz, ctx->is_be);
			if (query >= s && query < e)
				return 1;
			break;
		}
		case DW_RLE_start_length: {
			uint64_t s = read_uint_sz(&p, end, addr_sz, ctx->is_be);
			uint64_t l = read_uleb(&p, end);
			if (query >= s && query < s + l)
				return 1;
			break;
		}
		default:
			return 0;
		}
	}
	return 0;
}

static const char *resolve_die_name(const struct a2l_ctx *ctx, const struct a2l_abbrev *ab,
                                    size_t nab, int cu_addr_sz, int is_64_dwarf,
                                    uint64_t cu_off, const uint8_t *cu_end, uint64_t die_off,
                                    int depth)
{
	const uint8_t *p;
	uint64_t code;
	const struct a2l_abbrev *a;
	const char *name = NULL, *link_name = NULL;
	uint64_t origin_ref = 0;
	size_t i;

	if (depth > 8 || die_off >= ctx->debug_info.size)
		return NULL;
	p = ctx->debug_info.data + die_off;
	if (p >= cu_end)
		return NULL;
	code = read_uleb(&p, cu_end);
	a = find_abbrev(ab, nab, code);
	if (!a)
		return NULL;

	for (i = 0; i < a->nattrs && p < cu_end; i++) {
		const char *s = NULL;
		uint64_t r = 0;
		skip_or_read_attr(ctx, &p, cu_end, a->attrs[i].form, a->attrs[i].impl_const,
				cu_addr_sz, is_64_dwarf, cu_off, NULL, &s, &r);
		if (a->attrs[i].name == DW_AT_name && s) name = s;
		else if ((a->attrs[i].name == DW_AT_linkage_name || a->attrs[i].name == DW_AT_MIPS_linkage_name) && s) link_name = s;
		else if ((a->attrs[i].name == DW_AT_abstract_origin || a->attrs[i].name == DW_AT_specification) && r) origin_ref = r;
	}
	if (link_name) return link_name;
	if (name) return name;
	if (origin_ref)
		return resolve_die_name(ctx, ab, nab, cu_addr_sz, is_64_dwarf, cu_off, cu_end, origin_ref, depth + 1);
	return NULL;
}

static const char *lookup_elf_symbol(const struct bb_elf_ctx *elf, uint64_t addr)
{
	uint16_t s;
	const char *best = NULL;
	uint64_t best_val = 0;

	for (s = 0; s < elf->e_shnum; s++) {
		const struct bb_elf_shdr *sh = &elf->shdrs[s];
		const char *strtab;
		size_t str_sz, entsz, count, i;
		if (sh->sh_type != SHT_SYMTAB && sh->sh_type != SHT_DYNSYM)
			continue;
		if (sh->sh_link >= elf->e_shnum || !bb_elf_bounds_ok(elf->size, sh->sh_offset, sh->sh_size))
			continue;
		{
			const struct bb_elf_shdr *strsh = &elf->shdrs[sh->sh_link];
			if (!bb_elf_bounds_ok(elf->size, strsh->sh_offset, strsh->sh_size))
				continue;
			strtab = (const char *)(elf->buf + strsh->sh_offset);
			str_sz = (size_t)strsh->sh_size;
		}
		entsz = sh->sh_entsize ? (size_t)sh->sh_entsize : (elf->is_64 ? 24U : 16U);
		if (entsz < (elf->is_64 ? 24U : 16U))
			continue;
		count = (size_t)(sh->sh_size / entsz);
		for (i = 0; i < count; i++) {
			uint32_t st_name;
			uint8_t st_info, st_other;
			uint16_t st_shndx;
			uint64_t st_val, st_sz;
			uint8_t type;
			const char *sname;

			bb_elf_read_sym(elf, sh, i, &st_name, &st_info, &st_other,
					&st_shndx, &st_val, &st_sz);
			if (st_shndx == SHN_UNDEF || st_val == 0)
				continue;
			type = ELF32_ST_TYPE(st_info);
			if (type != STT_FUNC && type != STT_GNU_IFUNC)
				continue;
			if (st_sz > 0) {
				if (addr < st_val || addr >= st_val + st_sz)
					continue;
			} else if (addr < st_val) {
				continue;
			}
			sname = bb_elf_str(strtab, str_sz, st_name);
			if (sname[0] && (!best || st_val >= best_val)) {
				best = sname;
				best_val = st_val;
			}
		}
		if (best && sh->sh_type == SHT_SYMTAB)
			break;
	}
	return best;
}

static void resolve_address(const struct a2l_ctx *ctx, uint64_t query,
                            int want_funcs, int want_inlines,
                            struct a2l_frame **frames_out, size_t *nframes_out)
{
	struct a2l_frame *frames = NULL;
	size_t nframes = 0;
	char *line_file = NULL;
	uint64_t line_no = 0;
	char *top_func = NULL;
	char *matched_comp_dir = NULL;
	int have_line = 0;

	/* 1. Walk .debug_info compilation units for CU stmt_list + function + inline frames */
	if (ctx->debug_info.data && ctx->debug_abbrev.data) {
		const uint8_t *p = ctx->debug_info.data;
		const uint8_t *end = ctx->debug_info.data + ctx->debug_info.size;

		while (p < end) {
			uint64_t cu_off = (uint64_t)(p - ctx->debug_info.data);
			int is_64_dwarf = 0;
			uint64_t unit_len = read_uint_sz(&p, end, 4, ctx->is_be);
			const uint8_t *cu_end;
			uint16_t ver;
			uint64_t abbrev_off;
			int cu_addr_sz;
			struct a2l_abbrev *ab;
			size_t nab = 0;
			int depth = 0;
			const char *cu_comp_dir = NULL;
			uint64_t cu_stmt_list = UINT64_MAX;
			uint64_t cu_base_pc = 0;
			int cu_has_stmt = 0;
			int cu_matches = 0;

			if (unit_len == 0xffffffffU) {
				is_64_dwarf = 1;
				unit_len = read_uint_sz(&p, end, 8, ctx->is_be);
			}
			if (unit_len == 0 || unit_len > (uint64_t)(end - p))
				break;
			cu_end = p + unit_len;
			ver = (uint16_t)read_uint_sz(&p, cu_end, 2, ctx->is_be);
			if (ver >= 5) {
				(void)read_uint_sz(&p, cu_end, 1, ctx->is_be); /* unit_type */
				cu_addr_sz = (int)read_uint_sz(&p, cu_end, 1, ctx->is_be);
				abbrev_off = read_uint_sz(&p, cu_end, is_64_dwarf ? 8 : 4, ctx->is_be);
			} else {
				abbrev_off = read_uint_sz(&p, cu_end, is_64_dwarf ? 8 : 4, ctx->is_be);
				cu_addr_sz = (int)read_uint_sz(&p, cu_end, 1, ctx->is_be);
			}
			if (cu_addr_sz != 4 && cu_addr_sz != 8)
				cu_addr_sz = ctx->addr_sz;

			ab = parse_abbrev_table(ctx->debug_abbrev.data, ctx->debug_abbrev.size, abbrev_off, &nab);
			if (!ab) {
				p = cu_end;
				continue;
			}

			{
				struct a2l_frame inl[32];
				size_t n_inl = 0;
				struct a2l_line_cu lcu;
				int lcu_loaded = 0;
				memset(&lcu, 0, sizeof(lcu));

				while (p < cu_end) {
					uint64_t die_off = (uint64_t)(p - ctx->debug_info.data);
					uint64_t acode = read_uleb(&p, cu_end);
					const struct a2l_abbrev *a;
					size_t i;
					uint64_t low_pc = 0, high_pc = 0, high_form = 0, ranges_off = 0, ranges_form = 0;
					int has_low = 0, has_high = 0, has_ranges = 0;
					const char *d_name = NULL, *d_link = NULL;
					uint64_t origin_ref = 0, call_file = 0, call_line = 0, stmt_list = 0;
					int has_stmt = 0;
					int in_range = 0;

					if (acode == 0) {
						if (depth > 0) depth--;
						if (depth == 0) break;
						continue;
					}
					a = find_abbrev(ab, nab, acode);
					if (!a) break;

					for (i = 0; i < a->nattrs && p < cu_end; i++) {
						uint64_t n = 0, r = 0;
						const char *s = NULL;
						uint64_t an = a->attrs[i].name;
						uint64_t af = a->attrs[i].form;
						skip_or_read_attr(ctx, &p, cu_end, af, a->attrs[i].impl_const,
								cu_addr_sz, is_64_dwarf, cu_off, &n, &s, &r);
						if (an == DW_AT_comp_dir && s && a->tag == DW_TAG_compile_unit) cu_comp_dir = s;
						else if (an == DW_AT_stmt_list) { stmt_list = n; has_stmt = 1; }
						else if (an == DW_AT_low_pc) { low_pc = n; has_low = 1; }
						else if (an == DW_AT_high_pc) { high_pc = n; high_form = af; has_high = 1; }
						else if (an == DW_AT_ranges) { ranges_off = n; ranges_form = af; has_ranges = 1; }
						else if (an == DW_AT_name && s) d_name = s;
						else if ((an == DW_AT_linkage_name || an == DW_AT_MIPS_linkage_name) && s) d_link = s;
						else if ((an == DW_AT_abstract_origin || an == DW_AT_specification) && r) origin_ref = r;
						else if (an == DW_AT_call_file) call_file = n;
						else if (an == DW_AT_call_line) call_line = n;
					}

					if (a->tag == DW_TAG_compile_unit) {
						if (has_stmt) { cu_stmt_list = stmt_list; cu_has_stmt = 1; }
						if (has_low) cu_base_pc = low_pc;
					}

					if (has_low && has_high) {
						uint64_t end_pc = (high_form == DW_FORM_addr) ? high_pc : (low_pc + high_pc);
						if (query >= low_pc && query < end_pc)
							in_range = 1;
					} else if (has_ranges) {
						if (ver >= 5 && ranges_form == DW_FORM_sec_offset)
							in_range = addr_in_rnglists_v5(ctx, ranges_off, cu_base_pc, cu_addr_sz, query);
						else
							in_range = addr_in_ranges_v4(ctx, ranges_off, cu_base_pc, cu_addr_sz, query);
					}

					if (a->tag == DW_TAG_compile_unit && in_range) {
						cu_matches = 1;
						if (cu_comp_dir)
							matched_comp_dir = xstrdup(cu_comp_dir);
					}

					if (in_range && (a->tag == DW_TAG_subprogram || a->tag == DW_TAG_inlined_subroutine)) {
						const char *fn = d_link ? d_link : d_name;
						if (!fn && origin_ref)
							fn = resolve_die_name(ctx, ab, nab, cu_addr_sz, is_64_dwarf,
									cu_off, cu_end, origin_ref, 0);
						if (!fn)
							fn = resolve_die_name(ctx, ab, nab, cu_addr_sz, is_64_dwarf,
									cu_off, cu_end, die_off, 0);

						if (a->tag == DW_TAG_subprogram) {
							free(top_func);
							top_func = xstrdup(fn ? fn : "??");
							cu_matches = 1;
						} else if (want_inlines && n_inl < 32) {
							char *cfile = NULL;
							if (cu_has_stmt && !lcu_loaded) {
								lcu_loaded = eval_debug_line_cu(ctx, cu_stmt_list, UINT64_MAX,
										cu_comp_dir, NULL, NULL, &lcu, NULL);
							}
							if (lcu_loaded && call_file < lcu.nfiles) {
								const char *dn = (lcu.files[call_file].dir_idx < lcu.ndirs)
								               ? lcu.dirs[lcu.files[call_file].dir_idx] : "";
								cfile = join_dir_file(cu_comp_dir, dn, lcu.files[call_file].name);
							} else {
								cfile = xstrdup("??");
							}
							inl[n_inl].func = xstrdup(fn ? fn : "??");
							inl[n_inl].file = cfile;
							inl[n_inl].line = call_line;
							n_inl++;
						}
					}

					if (a->has_children)
						depth++;
				}

				if (lcu_loaded)
					free_line_cu(&lcu);

				if (cu_matches && cu_has_stmt) {
					have_line = eval_debug_line_cu(ctx, cu_stmt_list, query, cu_comp_dir,
							&line_file, &line_no, NULL, NULL);
					if (want_inlines && n_inl > 0 && have_line) {
						/* Innermost inline first -> outermost call sites */
						size_t k;
						frames = xzalloc((n_inl + 1) * sizeof(*frames));
						for (k = 0; k < n_inl; k++) {
							frames[k].func = xstrdup(inl[n_inl - 1 - k].func);
							if (k == 0) {
								frames[0].file = line_file;
								frames[0].line = line_no;
								line_file = NULL;
							} else {
								frames[k].file = xstrdup(inl[n_inl - k].file);
								frames[k].line = inl[n_inl - k].line;
							}
						}
						frames[n_inl].func = top_func ? top_func : xstrdup("??");
						top_func = NULL;
						frames[n_inl].file = xstrdup(inl[0].file);
						frames[n_inl].line = inl[0].line;
						nframes = n_inl + 1;
					}
				}
				{
					size_t k;
					for (k = 0; k < n_inl; k++) {
						free(inl[k].func);
						free(inl[k].file);
					}
				}
			}

			free_abbrevs(ab, nab);
			if (have_line || nframes > 0)
				break;
			p = cu_end;
		}
	}

	/* 2. Fallback: scan all .debug_line CUs linearly if .debug_info lacked range match */
	if (!have_line && ctx->debug_line.data) {
		uint64_t off = 0;
		while (off < ctx->debug_line.size) {
			uint64_t next_off = ctx->debug_line.size;
			if (eval_debug_line_cu(ctx, off, query, matched_comp_dir, &line_file, &line_no, NULL, &next_off)) {
				have_line = 1;
				break;
			}
			if (next_off <= off)
				break;
			off = next_off;
		}
	}

	/* 3. Output frames */
	if (nframes == 0) {
		const char *sym_fallback = NULL;
		if (want_funcs && !top_func)
			sym_fallback = lookup_elf_symbol(&ctx->elf, query);
		frames = xzalloc(sizeof(*frames));
		frames[0].func = top_func ? top_func : xstrdup(sym_fallback ? sym_fallback : "??");
		frames[0].file = line_file ? line_file : xstrdup("??");
		frames[0].line = have_line ? line_no : 0;
		nframes = 1;
	} else {
		free(top_func);
		free(line_file);
	}
	free(matched_comp_dir);

	*frames_out = frames;
	*nframes_out = nframes;
}

static void print_resolved(const struct a2l_ctx *ctx, uint64_t addr, uint64_t raw_addr,
                           int show_addr, int want_funcs, int demangle,
                           int basenames, int pretty, int want_inlines)
{
	struct a2l_frame *frames = NULL;
	size_t nframes = 0, i;

	resolve_address(ctx, addr, want_funcs, want_inlines, &frames, &nframes);

	for (i = 0; i < nframes; i++) {
		char *dem = NULL;
		const char *fn = frames[i].func;
		const char *fl = basenames ? bb_basename(frames[i].file) : frames[i].file;

#if ENABLE_CXXFILT
		if (demangle && fn && strcmp(fn, "??") != 0) {
			dem = bb_demangle_symbol(fn, BB_DMGL_DEFAULT, 0);
			if (dem)
				fn = dem;
		}
#else
		(void)demangle;
#endif

		if (pretty) {
			if (i == 0 && show_addr)
				printf("0x%0*llx: ", ctx->addr_sz * 2, (unsigned long long)raw_addr);
			if (i > 0)
				printf(" (inlined by) ");
			if (want_funcs)
				printf("%s at ", fn);
			printf("%s:%llu%s", fl, (unsigned long long)frames[i].line,
				(i + 1 == nframes) ? "\n" : "");
		} else {
			if (i == 0 && show_addr)
				printf("0x%0*llx\n", ctx->addr_sz * 2, (unsigned long long)raw_addr);
			if (want_funcs)
				printf("%s\n", fn);
			printf("%s:%llu\n", fl, (unsigned long long)frames[i].line);
		}

		free(dem);
		free(frames[i].func);
		free(frames[i].file);
	}
	free(frames);
}

int addr2line_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int addr2line_main(int argc, char **argv)
{
	const char *exe_path = "a.out";
	const char *section_name = NULL;
	int show_addr = 0, want_funcs = 0, demangle = 0;
	int basenames = 0, pretty = 0, want_inlines = 0;
	int i, first_addr = argc;
	struct stat st;
	int fd;
	uint8_t *map;
	struct a2l_ctx ctx;
	uint64_t sec_base = 0;

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "--") == 0) {
			first_addr = i + 1;
			break;
		}
		if (a[0] != '-' || a[1] == '\0') {
			first_addr = i;
			break;
		}
		if (strcmp(a, "-e") == 0 || strcmp(a, "--exe") == 0) {
			if (++i >= argc) bb_show_usage();
			exe_path = argv[i];
		} else if (strncmp(a, "--exe=", 6) == 0) {
			exe_path = a + 6;
		} else if (strcmp(a, "-j") == 0 || strcmp(a, "--section") == 0) {
			if (++i >= argc) bb_show_usage();
			section_name = argv[i];
		} else if (strncmp(a, "--section=", 10) == 0) {
			section_name = a + 10;
		} else if (strcmp(a, "--addresses") == 0) show_addr = 1;
		else if (strcmp(a, "--functions") == 0) want_funcs = 1;
		else if (strcmp(a, "--demangle") == 0) demangle = 1;
		else if (strcmp(a, "--basenames") == 0) basenames = 1;
		else if (strcmp(a, "--pretty-print") == 0) pretty = 1;
		else if (strcmp(a, "--inlines") == 0) want_inlines = 1;
		else {
			const char *p = a + 1;
			while (*p) {
				if (*p == 'a') show_addr = 1;
				else if (*p == 'f') want_funcs = 1;
				else if (*p == 'C') demangle = 1;
				else if (*p == 's') basenames = 1;
				else if (*p == 'p') pretty = 1;
				else if (*p == 'i') want_inlines = 1;
				else if (*p == 'e') {
					if (p[1]) { exe_path = p + 1; break; }
					if (++i >= argc) bb_show_usage();
					exe_path = argv[i];
					break;
				} else if (*p == 'j') {
					if (p[1]) { section_name = p + 1; break; }
					if (++i >= argc) bb_show_usage();
					section_name = argv[i];
					break;
				} else {
					bb_error_msg_and_die("invalid option -- '%c'", *p);
				}
				p++;
			}
		}
	}

	fd = xopen(exe_path, O_RDONLY);
	if (fstat(fd, &st) < 0)
		bb_perror_msg_and_die("fstat '%s'", exe_path);
	map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (map == MAP_FAILED)
		bb_perror_msg_and_die("mmap '%s'", exe_path);

	memset(&ctx, 0, sizeof(ctx));
	if (bb_elf_parse(&ctx.elf, map, (size_t)st.st_size) < 0)
		bb_error_msg_and_die("%s: file format not recognized", exe_path);

	ctx.is_be = ctx.elf.is_be;
	ctx.addr_sz = ctx.elf.is_64 ? 8 : 4;
	find_section(&ctx.elf, ".debug_line", &ctx.debug_line);
	find_section(&ctx.elf, ".debug_line_str", &ctx.debug_line_str);
	find_section(&ctx.elf, ".debug_info", &ctx.debug_info);
	find_section(&ctx.elf, ".debug_abbrev", &ctx.debug_abbrev);
	find_section(&ctx.elf, ".debug_str", &ctx.debug_str);
	find_section(&ctx.elf, ".debug_ranges", &ctx.debug_ranges);
	find_section(&ctx.elf, ".debug_rnglists", &ctx.debug_rnglists);

	if (section_name) {
		uint16_t s;
		int found_sec = 0;
		for (s = 0; s < ctx.elf.e_shnum; s++) {
			if (strcmp(ctx.elf.shdrs[s].name, section_name) == 0) {
				sec_base = ctx.elf.shdrs[s].sh_addr;
				found_sec = 1;
				break;
			}
		}
		if (!found_sec)
			bb_error_msg_and_die("section '%s' not found", section_name);
	}

	if (first_addr < argc) {
		for (i = first_addr; i < argc; i++) {
			uint64_t raw = strtoull(argv[i], NULL, 16);
			print_resolved(&ctx, sec_base + raw, raw,
					show_addr, want_funcs, demangle, basenames, pretty, want_inlines);
		}
	} else {
		char *line = NULL;
		size_t cap = 0;
		while (getline(&line, &cap, stdin) > 0) {
			uint64_t raw = strtoull(line, NULL, 16);
			print_resolved(&ctx, sec_base + raw, raw,
					show_addr, want_funcs, demangle, basenames, pretty, want_inlines);
			fflush(stdout);
		}
		free(line);
	}

	bb_elf_free(&ctx.elf);
	munmap(map, (size_t)st.st_size);
	return EXIT_SUCCESS;
}
