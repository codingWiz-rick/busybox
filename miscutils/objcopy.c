/* vi: set sw=4 ts=4: */
/*
 * objcopy - copy and translate ELF object files and raw binary payloads
 *
 * Implemented in pure C for BusyBox (GPLv2+) supporting ELF32/ELF64 (LE/BE),
 * raw binary extraction (-O binary), binary-to-ELF wrapping (-I binary),
 * section editing (--add/update/dump/rename/remove/only-section),
 * debug splitting (--only-keep-debug / --add-gnu-debuglink), stripping,
 * address adjustment, and symbol filtering/renaming.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config OBJCOPY
//config:	bool "objcopy (copy and translate ELF object files)"
//config:	default y
//config:	help
//config:	  objcopy translates and transforms ELF32/ELF64 object files, extracts
//config:	  raw binary images (-O binary), wraps binary blobs (-I binary),
//config:	  splits debug info (--only-keep-debug / --add-gnu-debuglink),
//config:	  and edits sections.

//applet:IF_OBJCOPY(APPLET(objcopy, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_OBJCOPY) += objcopy.o

//usage:#define objcopy_trivial_usage
//usage:       "[-I FMT] [-O FMT] [-B ARCH] [-j SEC] [-R SEC] [-Sg] INFILE [OUTFILE]"
//usage:#define objcopy_full_usage "\n\n"
//usage:       "Copy and translate ELF object files or extract/wrap raw binaries\n"
//usage:     "\n	-I FMT				Input format (default: elf; or 'binary')"
//usage:     "\n	-O FMT				Output format (default: same; or 'binary', elf64-*, elf32-*)"
//usage:     "\n	-B, --binary-architecture ARCH	Target arch for -I binary (aarch64, x86_64, arm, i386)"
//usage:     "\n	-j, --only-section PAT		Copy only matching sections"
//usage:     "\n	-R, --remove-section PAT	Remove matching sections"
//usage:     "\n	-S, --strip-all			Remove all symbols and relocation info"
//usage:     "\n	-g, --strip-debug		Remove debugging sections and symbols"
//usage:     "\n	--strip-unneeded		Remove symbols not needed for relocations"
//usage:     "\n	--only-keep-debug		Strip non-debug sections cleanly for split debug"
//usage:     "\n	--add-gnu-debuglink=FILE	Append .gnu_debuglink with CRC32 of FILE"
//usage:     "\n	--add-section SEC=FILE		Add section SEC with contents from FILE"
//usage:     "\n	--update-section SEC=FILE	Replace section SEC contents with FILE"
//usage:     "\n	--dump-section SEC=FILE		Write section SEC contents to FILE"
//usage:     "\n	--rename-section OLD=NEW[,FLG]	Rename section (and optionally override flags)"
//usage:     "\n	--set-section-flags SEC=FLG	Set section flags (alloc,load,readonly,code,data,debug)"
//usage:     "\n	--change-addresses INCR		Adjust VMA/LMA and entry point by INCR"
//usage:     "\n	--set-start ADDR		Set ELF entry point address"
//usage:     "\n	-N, --strip-symbol SYM		Do not copy symbol SYM"
//usage:     "\n	-K, --keep-symbol SYM		Keep symbol SYM"
//usage:     "\n	--weaken-symbol SYM		Convert global symbol SYM to STB_WEAK"
//usage:     "\n	--redefine-sym OLD=NEW		Rename symbol OLD to NEW"

#include "libbb.h"
#include "bb_elf.h"
#include <fnmatch.h>

struct oc_sec {
	char *name;
	uint32_t sh_type;
	uint64_t sh_flags;
	uint64_t sh_addr;
	uint64_t sh_offset;
	uint64_t sh_size;
	uint32_t sh_link;
	uint32_t sh_info;
	uint64_t sh_addralign;
	uint64_t sh_entsize;
	uint8_t *data;
	int keep;
	uint32_t orig_idx;
	uint32_t new_idx;
	uint64_t lma;
};

struct oc_phdr {
	uint32_t p_type;
	uint32_t p_flags;
	uint64_t p_offset;
	uint64_t p_vaddr;
	uint64_t p_paddr;
	uint64_t p_filesz;
	uint64_t p_memsz;
	uint64_t p_align;
};

struct oc_kv {
	char *key;
	char *val;
};

struct oc_sym {
	char *name;
	uint64_t st_value;
	uint64_t st_size;
	uint8_t st_info;
	uint8_t st_other;
	uint16_t st_shndx;
	int keep;
};

struct oc_opts {
	const char *in_fmt;
	const char *out_fmt;
	const char *bin_arch;
	const char **only_secs;
	size_t n_only;
	const char **rm_secs;
	size_t n_rm;
	struct oc_kv *add_secs;
	size_t n_add;
	struct oc_kv *upd_secs;
	size_t n_upd;
	struct oc_kv *dump_secs;
	size_t n_dump;
	struct oc_kv *ren_secs;
	size_t n_ren;
	struct oc_kv *set_flags;
	size_t n_flags;
	struct oc_kv *chg_sec_addr;
	size_t n_chg_sec;
	const char **strip_syms;
	size_t n_strip_sym;
	const char **keep_syms;
	size_t n_keep_sym;
	const char **weak_syms;
	size_t n_weak_sym;
	struct oc_kv *redef_syms;
	size_t n_redef_sym;
	const char *debuglink_file;
	int strip_all;
	int strip_debug;
	int strip_unneeded;
	int only_keep_debug;
	int has_chg_addr;
	int64_t chg_addr;
	int has_set_start;
	uint64_t set_start;
};

static void push_str(const char ***arr, size_t *n, const char *s)
{
	*arr = xrealloc(*arr, (*n + 1) * sizeof(**arr));
	(*arr)[(*n)++] = s;
}

static void push_kv(struct oc_kv **arr, size_t *n, const char *arg, const char *optname)
{
	const char *eq = strchr(arg, '=');
	if (!eq || eq == arg)
		bb_error_msg_and_die("%s requires NAME=VALUE (got '%s')", optname, arg);
	*arr = xrealloc(*arr, (*n + 1) * sizeof(**arr));
	(*arr)[*n].key = xstrndup(arg, (size_t)(eq - arg));
	(*arr)[*n].val = xstrdup(eq + 1);
	(*n)++;
}

static int parse_i64(const char *s, int64_t *out)
{
	char *end = NULL;
	long long v;
	errno = 0;
	v = strtoll(s, &end, 0);
	if (errno != 0 || !end || *end != '\0')
		return -1;
	*out = (int64_t)v;
	return 0;
}

static int parse_u64(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long v;
	errno = 0;
	v = strtoull(s, &end, 0);
	if (errno != 0 || !end || *end != '\0')
		return -1;
	*out = (uint64_t)v;
	return 0;
}

static uint8_t *read_entire_file(const char *path, size_t *out_sz)
{
	struct stat st;
	int fd = xopen(path, O_RDONLY);
	uint8_t *buf;

	if (fstat(fd, &st) < 0)
		bb_perror_msg_and_die("fstat '%s'", path);
	*out_sz = (size_t)st.st_size;
	buf = xmalloc(*out_sz ? *out_sz : 1);
	if (*out_sz > 0 && full_read(fd, buf, *out_sz) != (ssize_t)*out_sz)
		bb_perror_msg_and_die("read '%s'", path);
	close(fd);
	return buf;
}

static void write_file_atomic(const char *out_path, const uint8_t *buf, size_t sz, mode_t mode)
{
	char *tmp = xasprintf("%s.oc.%d", out_path, (int)getpid());
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode ? mode : 0644);
	if (fd < 0) {
		free(tmp);
		bb_perror_msg_and_die("cannot create '%s'", out_path);
	}
	if (sz > 0 && full_write(fd, buf, sz) != (ssize_t)sz) {
		int saved = errno;
		close(fd);
		unlink(tmp);
		free(tmp);
		errno = saved;
		bb_perror_msg_and_die("write '%s'", out_path);
	}
	if (close(fd) < 0) {
		unlink(tmp);
		free(tmp);
		bb_perror_msg_and_die("close '%s'", out_path);
	}
	if (rename(tmp, out_path) < 0) {
		unlink(tmp);
		free(tmp);
		bb_perror_msg_and_die("rename '%s'", out_path);
	}
	free(tmp);
}

static uint64_t parse_sec_flags(const char *spec, uint64_t cur_flags, uint32_t *sh_type)
{
	char *copy = xstrdup(spec);
	char *cur = copy;
	char *tok;
	uint64_t fl = SHF_WRITE;
	int seen_readonly = 0;

	(void)cur_flags;
	if (sh_type)
		*sh_type = SHT_PROGBITS;

	while ((tok = strsep(&cur, ",")) != NULL) {
		if (strcmp(tok, "alloc") == 0) fl |= SHF_ALLOC;
		else if (strcmp(tok, "code") == 0) fl |= SHF_EXECINSTR | SHF_ALLOC;
		else if (strcmp(tok, "readonly") == 0) { fl &= ~SHF_WRITE; seen_readonly = 1; }
		else if (strcmp(tok, "data") == 0) fl |= SHF_ALLOC | SHF_WRITE;
		else if (strcmp(tok, "noload") == 0) { if (sh_type) *sh_type = SHT_NOBITS; }
		else if (strcmp(tok, "load") == 0 || strcmp(tok, "contents") == 0) {
			if (sh_type && *sh_type == SHT_NOBITS) *sh_type = SHT_PROGBITS;
		} else if (strcmp(tok, "debug") == 0) {
			fl &= ~(uint64_t)SHF_ALLOC;
		} else if (strcmp(tok, "merge") == 0) fl |= SHF_MERGE;
		else if (strcmp(tok, "strings") == 0) fl |= SHF_STRINGS;
	}
	if (seen_readonly)
		fl &= ~(uint64_t)SHF_WRITE;
	free(copy);
	return fl;
}

/* Map -B / -O string to ELF class, endianness, and e_machine */
static void resolve_target_arch(const char *fmt, const char *arch,
                                int *is_64, int *is_be, uint16_t *e_machine)
{
	*is_64 = (sizeof(void *) == 8);
	*is_be = 0;
#if defined(__aarch64__)
	*e_machine = EM_AARCH64;
#elif defined(__x86_64__)
	*e_machine = EM_X86_64;
#elif defined(__arm__)
	*e_machine = EM_ARM;
#else
	*e_machine = EM_X86_64;
#endif
	if (fmt) {
		if (strstr(fmt, "elf32")) *is_64 = 0;
		if (strstr(fmt, "elf64")) *is_64 = 1;
		if (strstr(fmt, "big")) *is_be = 1;
		if (strstr(fmt, "little")) *is_be = 0;
		if (strstr(fmt, "aarch64")) { *is_64 = 1; *e_machine = EM_AARCH64; }
		else if (strstr(fmt, "x86-64") || strstr(fmt, "x86_64")) { *is_64 = 1; *e_machine = EM_X86_64; }
		else if (strstr(fmt, "i386")) { *is_64 = 0; *e_machine = EM_386; }
		else if (strstr(fmt, "arm")) { *is_64 = 0; *e_machine = EM_ARM; }
		else if (strstr(fmt, "riscv64")) { *is_64 = 1; *e_machine = EM_RISCV; }
		else if (strstr(fmt, "riscv32")) { *is_64 = 0; *e_machine = EM_RISCV; }
	}
	if (arch) {
		if (strcmp(arch, "aarch64") == 0) { *is_64 = 1; *e_machine = EM_AARCH64; }
		else if (strcmp(arch, "x86_64") == 0 || strcmp(arch, "i386:x86-64") == 0) { *is_64 = 1; *e_machine = EM_X86_64; }
		else if (strcmp(arch, "i386") == 0) { *is_64 = 0; *e_machine = EM_386; }
		else if (strcmp(arch, "arm") == 0) { *is_64 = 0; *e_machine = EM_ARM; }
		else if (strcmp(arch, "riscv:rv64") == 0 || strcmp(arch, "riscv64") == 0) { *is_64 = 1; *e_machine = EM_RISCV; }
	}
}

static char *sanitize_binary_sym_prefix(const char *path)
{
	size_t len = strlen(path), i;
	char *out = xasprintf("_binary_%s", path);
	for (i = 8; i < 8 + len; i++) {
		unsigned char c = (unsigned char)out[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '_')) {
			out[i] = '_';
		}
	}
	return out;
}

static size_t align_up(size_t val, size_t align)
{
	if (align <= 1)
		return val;
	return (val + align - 1) & ~(align - 1);
}

static void write_elf_sym_entry(int is_64, int is_be, uint8_t *dst,
                                uint32_t st_name, uint8_t st_info, uint8_t st_other,
                                uint16_t st_shndx, uint64_t st_value, uint64_t st_size)
{
	if (is_64) {
		bb_elf_put32(is_be, dst + 0, st_name);
		dst[4] = st_info;
		dst[5] = st_other;
		bb_elf_put16(is_be, dst + 6, st_shndx);
		bb_elf_put64(is_be, dst + 8, st_value);
		bb_elf_put64(is_be, dst + 16, st_size);
	} else {
		bb_elf_put32(is_be, dst + 0, st_name);
		bb_elf_put32(is_be, dst + 4, (uint32_t)st_value);
		bb_elf_put32(is_be, dst + 8, (uint32_t)st_size);
		dst[12] = st_info;
		dst[13] = st_other;
		bb_elf_put16(is_be, dst + 14, st_shndx);
	}
}

static void emit_elf_shdr(int is_64, int is_be, uint8_t *dst, const struct oc_sec *s)
{
	if (is_64) {
		bb_elf_put32(is_be, dst + 0, 0); /* sh_name filled separately */
		bb_elf_put32(is_be, dst + 4, s->sh_type);
		bb_elf_put64(is_be, dst + 8, s->sh_flags);
		bb_elf_put64(is_be, dst + 16, s->sh_addr);
		bb_elf_put64(is_be, dst + 24, s->sh_offset);
		bb_elf_put64(is_be, dst + 32, s->sh_size);
		bb_elf_put32(is_be, dst + 40, s->sh_link);
		bb_elf_put32(is_be, dst + 44, s->sh_info);
		bb_elf_put64(is_be, dst + 48, s->sh_addralign);
		bb_elf_put64(is_be, dst + 56, s->sh_entsize);
	} else {
		bb_elf_put32(is_be, dst + 0, 0);
		bb_elf_put32(is_be, dst + 4, s->sh_type);
		bb_elf_put32(is_be, dst + 8, (uint32_t)s->sh_flags);
		bb_elf_put32(is_be, dst + 12, (uint32_t)s->sh_addr);
		bb_elf_put32(is_be, dst + 16, (uint32_t)s->sh_offset);
		bb_elf_put32(is_be, dst + 20, (uint32_t)s->sh_size);
		bb_elf_put32(is_be, dst + 24, s->sh_link);
		bb_elf_put32(is_be, dst + 28, s->sh_info);
		bb_elf_put32(is_be, dst + 32, (uint32_t)s->sh_addralign);
		bb_elf_put32(is_be, dst + 36, (uint32_t)s->sh_entsize);
	}
}

static void serialize_elf_and_write(const char *out_path, mode_t out_mode,
                                    int is_64, int is_be, uint16_t e_type,
                                    uint16_t e_machine, uint32_t e_version,
                                    uint64_t e_entry, uint32_t e_flags,
                                    struct oc_phdr *phdrs, uint16_t phnum,
                                    struct oc_sec *secs, size_t nsecs)
{
	size_t ehdr_sz = is_64 ? 64 : 52;
	size_t phdr_sz = is_64 ? 56 : 32;
	size_t shdr_sz = is_64 ? 64 : 40;
	size_t cursor;
	size_t shstr_idx = 0;
	uint8_t *shstr = NULL;
	size_t shstr_sz = 1;
	uint32_t *sh_name_offs;
	size_t out_sz, i;
	uint8_t *out;
	uint64_t shoff;
	uint16_t kept_count = 0;
	uint32_t *idx_map;

	/* Assign new section indices for kept sections */
	idx_map = xzalloc((nsecs ? nsecs : 1) * sizeof(uint32_t));
	for (i = 0; i < nsecs; i++) {
		if (secs[i].keep) {
			secs[i].new_idx = kept_count;
			idx_map[i] = kept_count;
			if (strcmp(secs[i].name, ".shstrtab") == 0)
				shstr_idx = kept_count;
			kept_count++;
		}
	}

	/* Append .shstrtab if missing */
	if (shstr_idx == 0 && kept_count > 0)
		shstr_idx = kept_count - 1;

	/* Build .shstrtab string contents */
	sh_name_offs = xzalloc(nsecs * sizeof(uint32_t));
	shstr = xzalloc(1);
	for (i = 0; i < nsecs; i++) {
		size_t nl;
		if (!secs[i].keep || !secs[i].name[0])
			continue;
		nl = strlen(secs[i].name) + 1;
		sh_name_offs[i] = (uint32_t)shstr_sz;
		shstr = xrealloc(shstr, shstr_sz + nl);
		memcpy(shstr + shstr_sz, secs[i].name, nl);
		shstr_sz += nl;
	}

	if (shstr_idx < nsecs) {
		for (i = 0; i < nsecs; i++) {
			if (secs[i].keep && secs[i].new_idx == shstr_idx) {
				free(secs[i].data);
				secs[i].data = shstr;
				secs[i].sh_size = shstr_sz;
				secs[i].sh_type = SHT_STRTAB;
				secs[i].sh_addralign = 1;
				break;
			}
		}
	}

	/* Compute offsets: keep PT_LOAD-mapped ALLOC offsets when phdrs exist */
	cursor = ehdr_sz + (size_t)phnum * phdr_sz;
	if (phnum > 0) {
		for (i = 0; i < phnum; i++) {
			uint64_t end = phdrs[i].p_offset + phdrs[i].p_filesz;
			if (end > cursor)
				cursor = (size_t)end;
		}
		for (i = 1; i < nsecs; i++) {
			if (!secs[i].keep || secs[i].sh_type == SHT_NOBITS)
				continue;
			if ((secs[i].sh_flags & SHF_ALLOC) && secs[i].sh_offset >= ehdr_sz) {
				size_t end = (size_t)(secs[i].sh_offset + secs[i].sh_size);
				if (end > cursor)
					cursor = end;
				continue;
			}
			cursor = align_up(cursor, (size_t)(secs[i].sh_addralign ? secs[i].sh_addralign : 1));
			secs[i].sh_offset = cursor;
			cursor += (size_t)secs[i].sh_size;
		}
	} else {
		for (i = 1; i < nsecs; i++) {
			if (!secs[i].keep)
				continue;
			if (secs[i].sh_type == SHT_NOBITS) {
				secs[i].sh_offset = cursor;
				continue;
			}
			cursor = align_up(cursor, (size_t)(secs[i].sh_addralign ? secs[i].sh_addralign : 1));
			secs[i].sh_offset = cursor;
			cursor += (size_t)secs[i].sh_size;
		}
	}

	shoff = align_up(cursor, is_64 ? 8 : 4);
	out_sz = (size_t)shoff + (size_t)kept_count * shdr_sz;
	out = xzalloc(out_sz);

	/* Write ELF header */
	memcpy(out, ELFMAG, SELFMAG);
	out[EI_CLASS] = is_64 ? ELFCLASS64 : ELFCLASS32;
	out[EI_DATA] = is_be ? ELFDATA2MSB : ELFDATA2LSB;
	out[EI_VERSION] = EV_CURRENT;
	bb_elf_put16(is_be, out + 16, e_type);
	bb_elf_put16(is_be, out + 18, e_machine);
	bb_elf_put32(is_be, out + 20, e_version ? e_version : EV_CURRENT);
	if (is_64) {
		bb_elf_put64(is_be, out + 24, e_entry);
		bb_elf_put64(is_be, out + 32, phnum ? ehdr_sz : 0);
		bb_elf_put64(is_be, out + 40, kept_count ? shoff : 0);
		bb_elf_put32(is_be, out + 48, e_flags);
		bb_elf_put16(is_be, out + 52, (uint16_t)ehdr_sz);
		bb_elf_put16(is_be, out + 54, phnum ? (uint16_t)phdr_sz : 0);
		bb_elf_put16(is_be, out + 56, phnum);
		bb_elf_put16(is_be, out + 58, (uint16_t)shdr_sz);
		bb_elf_put16(is_be, out + 60, kept_count);
		bb_elf_put16(is_be, out + 62, (uint16_t)shstr_idx);
	} else {
		bb_elf_put32(is_be, out + 24, (uint32_t)e_entry);
		bb_elf_put32(is_be, out + 28, phnum ? (uint32_t)ehdr_sz : 0);
		bb_elf_put32(is_be, out + 32, kept_count ? (uint32_t)shoff : 0);
		bb_elf_put32(is_be, out + 36, e_flags);
		bb_elf_put16(is_be, out + 40, (uint16_t)ehdr_sz);
		bb_elf_put16(is_be, out + 42, phnum ? (uint16_t)phdr_sz : 0);
		bb_elf_put16(is_be, out + 44, phnum);
		bb_elf_put16(is_be, out + 46, (uint16_t)shdr_sz);
		bb_elf_put16(is_be, out + 48, kept_count);
		bb_elf_put16(is_be, out + 50, (uint16_t)shstr_idx);
	}

	/* Write program headers */
	for (i = 0; i < phnum; i++) {
		uint8_t *p = out + ehdr_sz + i * phdr_sz;
		if (is_64) {
			bb_elf_put32(is_be, p + 0, phdrs[i].p_type);
			bb_elf_put32(is_be, p + 4, phdrs[i].p_flags);
			bb_elf_put64(is_be, p + 8, phdrs[i].p_offset);
			bb_elf_put64(is_be, p + 16, phdrs[i].p_vaddr);
			bb_elf_put64(is_be, p + 24, phdrs[i].p_paddr);
			bb_elf_put64(is_be, p + 32, phdrs[i].p_filesz);
			bb_elf_put64(is_be, p + 40, phdrs[i].p_memsz);
			bb_elf_put64(is_be, p + 48, phdrs[i].p_align);
		} else {
			bb_elf_put32(is_be, p + 0, phdrs[i].p_type);
			bb_elf_put32(is_be, p + 4, (uint32_t)phdrs[i].p_offset);
			bb_elf_put32(is_be, p + 8, (uint32_t)phdrs[i].p_vaddr);
			bb_elf_put32(is_be, p + 12, (uint32_t)phdrs[i].p_paddr);
			bb_elf_put32(is_be, p + 16, (uint32_t)phdrs[i].p_filesz);
			bb_elf_put32(is_be, p + 20, (uint32_t)phdrs[i].p_memsz);
			bb_elf_put32(is_be, p + 24, phdrs[i].p_flags);
			bb_elf_put32(is_be, p + 28, (uint32_t)phdrs[i].p_align);
		}
	}

	/* Copy section payloads and emit section headers */
	for (i = 0; i < nsecs; i++) {
		uint8_t *sp;
		if (!secs[i].keep)
			continue;
		if (secs[i].sh_type != SHT_NOBITS && secs[i].sh_size > 0 && secs[i].data) {
			memcpy(out + secs[i].sh_offset, secs[i].data, (size_t)secs[i].sh_size);
		}
		if (secs[i].sh_link < nsecs)
			secs[i].sh_link = idx_map[secs[i].sh_link];
		if ((secs[i].sh_type == SHT_REL || secs[i].sh_type == SHT_RELA) && secs[i].sh_info < nsecs)
			secs[i].sh_info = idx_map[secs[i].sh_info];

		sp = out + shoff + (size_t)secs[i].new_idx * shdr_sz;
		emit_elf_shdr(is_64, is_be, sp, &secs[i]);
		bb_elf_put32(is_be, sp + 0, sh_name_offs[i]);
	}

	write_file_atomic(out_path, out, out_sz, out_mode);

	free(out);
	free(sh_name_offs);
	free(idx_map);
}

static int run_binary_to_elf(const struct oc_opts *opts, const char *in_path, const char *out_path)
{
	int is_64 = 1, is_be = 0;
	uint16_t e_machine = EM_X86_64;
	size_t raw_sz = 0;
	uint8_t *raw = read_entire_file(in_path, &raw_sz);
	char *sym_prefix = sanitize_binary_sym_prefix(in_path);
	char *s_start = xasprintf("%s_start", sym_prefix);
	char *s_end = xasprintf("%s_end", sym_prefix);
	char *s_size = xasprintf("%s_size", sym_prefix);
	struct oc_sec secs[5];
	uint8_t *strtab, *symtab;
	size_t str_len, sym_entsz;
	size_t o_start, o_end, o_size;
	const char *sec_name = ".data";
	uint64_t sec_flags = SHF_ALLOC | SHF_WRITE;
	uint32_t sec_type = SHT_PROGBITS;
	size_t k;

	resolve_target_arch(opts->out_fmt, opts->bin_arch, &is_64, &is_be, &e_machine);
	memset(secs, 0, sizeof(secs));

	for (k = 0; k < opts->n_ren; k++) {
		if (strcmp(opts->ren_secs[k].key, ".data") == 0) {
			const char *comma = strchr(opts->ren_secs[k].val, ',');
			sec_name = comma ? xstrndup(opts->ren_secs[k].val, (size_t)(comma - opts->ren_secs[k].val))
			                 : opts->ren_secs[k].val;
			if (comma)
				sec_flags = parse_sec_flags(comma + 1, sec_flags, &sec_type);
		}
	}
	for (k = 0; k < opts->n_flags; k++) {
		if (strcmp(opts->set_flags[k].key, sec_name) == 0)
			sec_flags = parse_sec_flags(opts->set_flags[k].val, sec_flags, &sec_type);
	}

	/* .strtab */
	o_start = 1;
	o_end = o_start + strlen(s_start) + 1;
	o_size = o_end + strlen(s_end) + 1;
	str_len = o_size + strlen(s_size) + 1;
	strtab = xzalloc(str_len);
	memcpy(strtab + o_start, s_start, strlen(s_start) + 1);
	memcpy(strtab + o_end, s_end, strlen(s_end) + 1);
	memcpy(strtab + o_size, s_size, strlen(s_size) + 1);

	/* .symtab: null, _start (sec 1, 0), _end (sec 1, raw_sz), _size (SHN_ABS, raw_sz) */
	sym_entsz = is_64 ? 24 : 16;
	symtab = xzalloc(4 * sym_entsz);
	write_elf_sym_entry(is_64, is_be, symtab + 1 * sym_entsz,
			(uint32_t)o_start, ELF32_ST_INFO(STB_GLOBAL, STT_NOTYPE), 0, 1, 0, 0);
	write_elf_sym_entry(is_64, is_be, symtab + 2 * sym_entsz,
			(uint32_t)o_end, ELF32_ST_INFO(STB_GLOBAL, STT_NOTYPE), 0, 1, raw_sz, 0);
	write_elf_sym_entry(is_64, is_be, symtab + 3 * sym_entsz,
			(uint32_t)o_size, ELF32_ST_INFO(STB_GLOBAL, STT_NOTYPE), 0, SHN_ABS, raw_sz, 0);

	secs[0].name = (char *)"";
	secs[0].keep = 1;

	secs[1].name = (char *)sec_name;
	secs[1].sh_type = sec_type;
	secs[1].sh_flags = sec_flags;
	secs[1].sh_size = raw_sz;
	secs[1].sh_addralign = 1;
	secs[1].data = raw;
	secs[1].keep = 1;

	secs[2].name = (char *)".symtab";
	secs[2].sh_type = SHT_SYMTAB;
	secs[2].sh_size = 4 * sym_entsz;
	secs[2].sh_link = 3;
	secs[2].sh_info = 1; /* 1 local (null) symbol */
	secs[2].sh_addralign = is_64 ? 8 : 4;
	secs[2].sh_entsize = sym_entsz;
	secs[2].data = symtab;
	secs[2].keep = 1;

	secs[3].name = (char *)".strtab";
	secs[3].sh_type = SHT_STRTAB;
	secs[3].sh_size = str_len;
	secs[3].sh_addralign = 1;
	secs[3].data = strtab;
	secs[3].keep = 1;

	secs[4].name = (char *)".shstrtab";
	secs[4].sh_type = SHT_STRTAB;
	secs[4].sh_addralign = 1;
	secs[4].keep = 1;

	serialize_elf_and_write(out_path, 0644, is_64, is_be, ET_REL, e_machine,
			EV_CURRENT, 0, 0, NULL, 0, secs, 5);

	free(sym_prefix);
	free(s_start);
	free(s_end);
	free(s_size);
	free(raw);
	free(symtab);
	free(strtab);
	free(secs[4].data);
	return 0;
}

static int match_list(const char *name, const char **pats, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		if (fnmatch(pats[i], name, 0) == 0)
			return 1;
	}
	return 0;
}

static int is_debug_section_name(const char *name)
{
	return strncmp(name, ".debug", 6) == 0 ||
	       strncmp(name, ".zdebug", 7) == 0 ||
	       strcmp(name, ".gdb_index") == 0;
}

static int cmp_sec_lma(const void *a, const void *b)
{
	const struct oc_sec *sa = *(const struct oc_sec *const *)a;
	const struct oc_sec *sb = *(const struct oc_sec *const *)b;
	if (sa->lma < sb->lma) return -1;
	if (sa->lma > sb->lma) return 1;
	if (sa->orig_idx < sb->orig_idx) return -1;
	if (sa->orig_idx > sb->orig_idx) return 1;
	return 0;
}

static int write_raw_binary(const char *out_path, struct oc_sec *secs, size_t nsecs)
{
	struct oc_sec **emit = NULL;
	size_t n_emit = 0, i;
	uint64_t base_lma = UINT64_MAX;
	uint64_t end_lma = 0;
	size_t raw_sz;
	uint8_t *raw;

	for (i = 1; i < nsecs; i++) {
		if (!secs[i].keep)
			continue;
		if (!(secs[i].sh_flags & SHF_ALLOC) || secs[i].sh_type == SHT_NOBITS || secs[i].sh_size == 0)
			continue;
		emit = xrealloc(emit, (n_emit + 1) * sizeof(*emit));
		emit[n_emit++] = &secs[i];
		if (secs[i].lma < base_lma)
			base_lma = secs[i].lma;
		if (secs[i].lma + secs[i].sh_size > end_lma)
			end_lma = secs[i].lma + secs[i].sh_size;
	}

	if (n_emit == 0) {
		write_file_atomic(out_path, (const uint8_t *)"", 0, 0644);
		free(emit);
		return 0;
	}

	qsort(emit, n_emit, sizeof(*emit), cmp_sec_lma);
	if (end_lma < base_lma || end_lma - base_lma > (uint64_t)1024 * 1024 * 1024)
		bb_error_msg_and_die("output binary span too large (%llu bytes)",
			(unsigned long long)(end_lma - base_lma));

	raw_sz = (size_t)(end_lma - base_lma);
	raw = xzalloc(raw_sz);
	for (i = 0; i < n_emit; i++) {
		size_t off = (size_t)(emit[i]->lma - base_lma);
		memcpy(raw + off, emit[i]->data, (size_t)emit[i]->sh_size);
	}

	write_file_atomic(out_path, raw, raw_sz, 0644);
	free(raw);
	free(emit);
	return 0;
}

int objcopy_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int objcopy_main(int argc, char **argv)
{
	struct oc_opts opts;
	const char *in_path = NULL;
	const char *out_path = NULL;
	int i;

	memset(&opts, 0, sizeof(opts));

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "-I") == 0 || strcmp(a, "--input-target") == 0) {
			if (++i >= argc) bb_show_usage();
			opts.in_fmt = argv[i];
		} else if (strncmp(a, "--input-target=", 15) == 0) {
			opts.in_fmt = a + 15;
		} else if (strcmp(a, "-O") == 0 || strcmp(a, "--output-target") == 0) {
			if (++i >= argc) bb_show_usage();
			opts.out_fmt = argv[i];
		} else if (strncmp(a, "--output-target=", 16) == 0) {
			opts.out_fmt = a + 16;
		} else if (strcmp(a, "-B") == 0 || strcmp(a, "--binary-architecture") == 0) {
			if (++i >= argc) bb_show_usage();
			opts.bin_arch = argv[i];
		} else if (strncmp(a, "--binary-architecture=", 22) == 0) {
			opts.bin_arch = a + 22;
		} else if (strcmp(a, "-j") == 0 || strcmp(a, "--only-section") == 0) {
			if (++i >= argc) bb_show_usage();
			push_str(&opts.only_secs, &opts.n_only, argv[i]);
		} else if (strcmp(a, "-R") == 0 || strcmp(a, "--remove-section") == 0) {
			if (++i >= argc) bb_show_usage();
			push_str(&opts.rm_secs, &opts.n_rm, argv[i]);
		} else if (strcmp(a, "-S") == 0 || strcmp(a, "--strip-all") == 0) {
			opts.strip_all = 1;
		} else if (strcmp(a, "-g") == 0 || strcmp(a, "--strip-debug") == 0 ||
		           strcmp(a, "-d") == 0) {
			opts.strip_debug = 1;
		} else if (strcmp(a, "--strip-unneeded") == 0) {
			opts.strip_unneeded = 1;
		} else if (strcmp(a, "--only-keep-debug") == 0) {
			opts.only_keep_debug = 1;
		} else if (strcmp(a, "--add-gnu-debuglink") == 0) {
			if (++i >= argc) bb_show_usage();
			opts.debuglink_file = argv[i];
		} else if (strncmp(a, "--add-gnu-debuglink=", 20) == 0) {
			opts.debuglink_file = a + 20;
		} else if (strcmp(a, "--add-section") == 0) {
			if (++i >= argc) bb_show_usage();
			push_kv(&opts.add_secs, &opts.n_add, argv[i], "--add-section");
		} else if (strcmp(a, "--update-section") == 0) {
			if (++i >= argc) bb_show_usage();
			push_kv(&opts.upd_secs, &opts.n_upd, argv[i], "--update-section");
		} else if (strcmp(a, "--dump-section") == 0) {
			if (++i >= argc) bb_show_usage();
			push_kv(&opts.dump_secs, &opts.n_dump, argv[i], "--dump-section");
		} else if (strcmp(a, "--rename-section") == 0) {
			if (++i >= argc) bb_show_usage();
			push_kv(&opts.ren_secs, &opts.n_ren, argv[i], "--rename-section");
		} else if (strcmp(a, "--set-section-flags") == 0) {
			if (++i >= argc) bb_show_usage();
			push_kv(&opts.set_flags, &opts.n_flags, argv[i], "--set-section-flags");
		} else if (strcmp(a, "--change-section-address") == 0 ||
		           strcmp(a, "--change-section-lma") == 0 ||
		           strcmp(a, "--change-section-vma") == 0) {
			if (++i >= argc) bb_show_usage();
			push_kv(&opts.chg_sec_addr, &opts.n_chg_sec, argv[i], a);
		} else if (strcmp(a, "--change-addresses") == 0 || strcmp(a, "--adjust-vma") == 0) {
			if (++i >= argc || parse_i64(argv[i], &opts.chg_addr) != 0)
				bb_error_msg_and_die("invalid address delta");
			opts.has_chg_addr = 1;
		} else if (strcmp(a, "--set-start") == 0) {
			if (++i >= argc || parse_u64(argv[i], &opts.set_start) != 0)
				bb_error_msg_and_die("invalid start address");
			opts.has_set_start = 1;
		} else if (strcmp(a, "-N") == 0 || strcmp(a, "--strip-symbol") == 0) {
			if (++i >= argc) bb_show_usage();
			push_str(&opts.strip_syms, &opts.n_strip_sym, argv[i]);
		} else if (strcmp(a, "-K") == 0 || strcmp(a, "--keep-symbol") == 0) {
			if (++i >= argc) bb_show_usage();
			push_str(&opts.keep_syms, &opts.n_keep_sym, argv[i]);
		} else if (strcmp(a, "--weaken-symbol") == 0) {
			if (++i >= argc) bb_show_usage();
			push_str(&opts.weak_syms, &opts.n_weak_sym, argv[i]);
		} else if (strcmp(a, "--redefine-sym") == 0) {
			if (++i >= argc) bb_show_usage();
			push_kv(&opts.redef_syms, &opts.n_redef_sym, argv[i], "--redefine-sym");
		} else if (a[0] == '-' && a[1] != '\0') {
			bb_error_msg_and_die("unrecognized option '%s'", a);
		} else {
			if (!in_path) in_path = a;
			else if (!out_path) out_path = a;
			else bb_show_usage();
		}
	}

	if (!in_path)
		bb_show_usage();
	if (!out_path)
		out_path = in_path;

	if (opts.in_fmt && strcmp(opts.in_fmt, "binary") == 0)
		return run_binary_to_elf(&opts, in_path, out_path);

	{
		struct stat st;
		size_t in_sz = 0;
		uint8_t *in_buf;
		struct bb_elf_ctx ctx;
		struct oc_sec *secs = NULL;
		size_t nsecs = 0;
		struct oc_phdr *phdrs = NULL;
		uint64_t entry;
		size_t k, s;

		if (stat(in_path, &st) < 0)
			bb_perror_msg_and_die("'%s'", in_path);
		in_buf = read_entire_file(in_path, &in_sz);

		if (bb_elf_parse(&ctx, in_buf, in_sz) < 0)
			bb_error_msg_and_die("%s: file format not recognized", in_path);

		entry = ctx.e_entry;

		if (ctx.e_phnum > 0 && ctx.e_phoff > 0 &&
		    bb_elf_bounds_ok(in_sz, ctx.e_phoff, (uint64_t)ctx.e_phnum * ctx.e_phentsize)) {
			phdrs = xzalloc(ctx.e_phnum * sizeof(*phdrs));
			for (k = 0; k < ctx.e_phnum; k++) {
				const uint8_t *p = in_buf + ctx.e_phoff + k * ctx.e_phentsize;
				if (ctx.is_64) {
					phdrs[k].p_type   = bb_elf_get32(ctx.is_be, p + 0);
					phdrs[k].p_flags  = bb_elf_get32(ctx.is_be, p + 4);
					phdrs[k].p_offset = bb_elf_get64(ctx.is_be, p + 8);
					phdrs[k].p_vaddr  = bb_elf_get64(ctx.is_be, p + 16);
					phdrs[k].p_paddr  = bb_elf_get64(ctx.is_be, p + 24);
					phdrs[k].p_filesz = bb_elf_get64(ctx.is_be, p + 32);
					phdrs[k].p_memsz  = bb_elf_get64(ctx.is_be, p + 40);
					phdrs[k].p_align  = bb_elf_get64(ctx.is_be, p + 48);
				} else {
					phdrs[k].p_type   = bb_elf_get32(ctx.is_be, p + 0);
					phdrs[k].p_offset = bb_elf_get32(ctx.is_be, p + 4);
					phdrs[k].p_vaddr  = bb_elf_get32(ctx.is_be, p + 8);
					phdrs[k].p_paddr  = bb_elf_get32(ctx.is_be, p + 12);
					phdrs[k].p_filesz = bb_elf_get32(ctx.is_be, p + 16);
					phdrs[k].p_memsz  = bb_elf_get32(ctx.is_be, p + 20);
					phdrs[k].p_flags  = bb_elf_get32(ctx.is_be, p + 24);
					phdrs[k].p_align  = bb_elf_get32(ctx.is_be, p + 28);
				}
			}
		}

		nsecs = ctx.e_shnum;
		secs = xzalloc((nsecs ? nsecs : 1) * sizeof(*secs));
		for (s = 0; s < nsecs; s++) {
			secs[s].name = xstrdup(ctx.shdrs[s].name);
			secs[s].sh_type = ctx.shdrs[s].sh_type;
			secs[s].sh_flags = ctx.shdrs[s].sh_flags;
			secs[s].sh_addr = ctx.shdrs[s].sh_addr;
			secs[s].sh_offset = ctx.shdrs[s].sh_offset;
			secs[s].sh_size = ctx.shdrs[s].sh_size;
			secs[s].sh_link = ctx.shdrs[s].sh_link;
			secs[s].sh_info = ctx.shdrs[s].sh_info;
			secs[s].sh_addralign = ctx.shdrs[s].sh_addralign;
			secs[s].sh_entsize = ctx.shdrs[s].sh_entsize;
			secs[s].orig_idx = (uint32_t)s;
			secs[s].keep = 1;
			secs[s].lma = secs[s].sh_addr;

			if (secs[s].sh_type != SHT_NOBITS && secs[s].sh_size > 0 &&
			    bb_elf_bounds_ok(in_sz, secs[s].sh_offset, secs[s].sh_size)) {
				secs[s].data = xmalloc((size_t)secs[s].sh_size);
				memcpy(secs[s].data, in_buf + secs[s].sh_offset, (size_t)secs[s].sh_size);
			}

			/* Compute section LMA from covering PT_LOAD segment if present */
			for (k = 0; k < ctx.e_phnum; k++) {
				if (phdrs[k].p_type == PT_LOAD &&
				    secs[s].sh_offset >= phdrs[k].p_offset &&
				    secs[s].sh_offset < phdrs[k].p_offset + phdrs[k].p_filesz) {
					secs[s].lma = phdrs[k].p_paddr + (secs[s].sh_offset - phdrs[k].p_offset);
					break;
				}
			}
		}

		/* --dump-section SEC=FILE */
		for (k = 0; k < opts.n_dump; k++) {
			int found = 0;
			for (s = 1; s < nsecs; s++) {
				if (strcmp(secs[s].name, opts.dump_secs[k].key) == 0) {
					write_file_atomic(opts.dump_secs[k].val,
							secs[s].data ? secs[s].data : (const uint8_t *)"",
							(size_t)secs[s].sh_size, 0644);
					found = 1;
					break;
				}
			}
			if (!found)
				bb_error_msg("section '%s' not found", opts.dump_secs[k].key);
		}

		/* Filter sections (-j, -R, -S, -g, --only-keep-debug) */
		for (s = 1; s < nsecs; s++) {
			if (s == ctx.e_shstrndx)
				continue;
			if (opts.n_only > 0 && !match_list(secs[s].name, opts.only_secs, opts.n_only))
				secs[s].keep = 0;
			if (opts.n_rm > 0 && match_list(secs[s].name, opts.rm_secs, opts.n_rm))
				secs[s].keep = 0;
			if (opts.strip_all && (secs[s].sh_type == SHT_SYMTAB || secs[s].sh_type == SHT_STRTAB ||
			                       is_debug_section_name(secs[s].name))) {
				if (!(secs[s].sh_flags & SHF_ALLOC))
					secs[s].keep = 0;
			}
			if (opts.strip_debug && is_debug_section_name(secs[s].name))
				secs[s].keep = 0;
			if (opts.only_keep_debug) {
				if ((secs[s].sh_flags & SHF_ALLOC) &&
				    strncmp(secs[s].name, ".note", 5) != 0 &&
				    !is_debug_section_name(secs[s].name)) {
					secs[s].sh_type = SHT_NOBITS;
					free(secs[s].data);
					secs[s].data = NULL;
				}
			}
		}

		/* --update-section SEC=FILE */
		for (k = 0; k < opts.n_upd; k++) {
			int found = 0;
			for (s = 1; s < nsecs; s++) {
				if (strcmp(secs[s].name, opts.upd_secs[k].key) == 0) {
					size_t rsz = 0;
					uint8_t *rb = read_entire_file(opts.upd_secs[k].val, &rsz);
					free(secs[s].data);
					secs[s].data = rb;
					secs[s].sh_size = rsz;
					secs[s].sh_type = SHT_PROGBITS;
					found = 1;
					break;
				}
			}
			if (!found)
				bb_error_msg_and_die("cannot update missing section '%s'", opts.upd_secs[k].key);
		}

		/* --add-section SEC=FILE */
		for (k = 0; k < opts.n_add; k++) {
			size_t rsz = 0;
			uint8_t *rb = read_entire_file(opts.add_secs[k].val, &rsz);
			secs = xrealloc(secs, (nsecs + 1) * sizeof(*secs));
			memset(&secs[nsecs], 0, sizeof(secs[nsecs]));
			secs[nsecs].name = xstrdup(opts.add_secs[k].key);
			secs[nsecs].sh_type = SHT_PROGBITS;
			secs[nsecs].sh_size = rsz;
			secs[nsecs].sh_addralign = 1;
			secs[nsecs].data = rb;
			secs[nsecs].keep = 1;
			secs[nsecs].orig_idx = (uint32_t)nsecs;
			nsecs++;
		}

		/* --add-gnu-debuglink=FILE */
		if (opts.debuglink_file) {
			size_t dsz = 0;
			uint8_t *dbuf = read_entire_file(opts.debuglink_file, &dsz);
			uint32_t crc = bb_elf_crc32(dbuf, dsz);
			const char *bname = bb_basename(opts.debuglink_file);
			size_t blen = strlen(bname) + 1;
			size_t pad_len = align_up(blen, 4);
			uint8_t *payload = xzalloc(pad_len + 4);
			memcpy(payload, bname, blen);
			bb_elf_put32(ctx.is_be, payload + pad_len, crc);
			free(dbuf);

			secs = xrealloc(secs, (nsecs + 1) * sizeof(*secs));
			memset(&secs[nsecs], 0, sizeof(secs[nsecs]));
			secs[nsecs].name = xstrdup(".gnu_debuglink");
			secs[nsecs].sh_type = SHT_PROGBITS;
			secs[nsecs].sh_size = pad_len + 4;
			secs[nsecs].sh_addralign = 4;
			secs[nsecs].data = payload;
			secs[nsecs].keep = 1;
			secs[nsecs].orig_idx = (uint32_t)nsecs;
			nsecs++;
		}

		/* --rename-section and --set-section-flags */
		for (s = 1; s < nsecs; s++) {
			for (k = 0; k < opts.n_ren; k++) {
				if (strcmp(secs[s].name, opts.ren_secs[k].key) == 0) {
					const char *comma = strchr(opts.ren_secs[k].val, ',');
					free(secs[s].name);
					secs[s].name = comma
						? xstrndup(opts.ren_secs[k].val, (size_t)(comma - opts.ren_secs[k].val))
						: xstrdup(opts.ren_secs[k].val);
					if (comma)
						secs[s].sh_flags = parse_sec_flags(comma + 1, secs[s].sh_flags, &secs[s].sh_type);
				}
			}
			for (k = 0; k < opts.n_flags; k++) {
				if (strcmp(secs[s].name, opts.set_flags[k].key) == 0)
					secs[s].sh_flags = parse_sec_flags(opts.set_flags[k].val, secs[s].sh_flags, &secs[s].sh_type);
			}
			if (opts.has_chg_addr) {
				if (secs[s].sh_flags & SHF_ALLOC) {
					secs[s].sh_addr = (uint64_t)((int64_t)secs[s].sh_addr + opts.chg_addr);
					secs[s].lma = (uint64_t)((int64_t)secs[s].lma + opts.chg_addr);
				}
			}
			for (k = 0; k < opts.n_chg_sec; k++) {
				if (strcmp(secs[s].name, opts.chg_sec_addr[k].key) == 0) {
					int64_t delta = 0;
					if (opts.chg_sec_addr[k].val[0] == '+' || opts.chg_sec_addr[k].val[0] == '-') {
						if (parse_i64(opts.chg_sec_addr[k].val, &delta) == 0) {
							secs[s].sh_addr = (uint64_t)((int64_t)secs[s].sh_addr + delta);
							secs[s].lma = (uint64_t)((int64_t)secs[s].lma + delta);
						}
					} else {
						uint64_t naddr = 0;
						if (parse_u64(opts.chg_sec_addr[k].val, &naddr) == 0) {
							secs[s].sh_addr = naddr;
							secs[s].lma = naddr;
						}
					}
				}
			}
		}

		if (opts.has_chg_addr) {
			entry = (uint64_t)((int64_t)entry + opts.chg_addr);
			for (k = 0; k < ctx.e_phnum; k++) {
				if (phdrs[k].p_type == PT_LOAD) {
					phdrs[k].p_vaddr = (uint64_t)((int64_t)phdrs[k].p_vaddr + opts.chg_addr);
					phdrs[k].p_paddr = (uint64_t)((int64_t)phdrs[k].p_paddr + opts.chg_addr);
				}
			}
		}
		if (opts.has_set_start)
			entry = opts.set_start;

		/* Symbol table modifications (-N, -K, --weaken-symbol, --redefine-sym, --strip-unneeded) */
		if (opts.n_strip_sym || opts.n_weak_sym || opts.n_redef_sym || opts.strip_unneeded) {
			for (s = 1; s < nsecs; s++) {
				struct oc_sym *syms;
				size_t entsz, scount, idx, new_cnt = 0, str_sz = 1, last_local = 0;
				uint32_t str_idx;
				uint8_t *new_symtab, *new_strtab;

				if (!secs[s].keep || secs[s].sh_type != SHT_SYMTAB)
					continue;
				str_idx = secs[s].sh_link;
				if (str_idx >= nsecs || !secs[str_idx].data)
					continue;

				entsz = secs[s].sh_entsize ? (size_t)secs[s].sh_entsize : (ctx.is_64 ? 24U : 16U);
				scount = (size_t)(secs[s].sh_size / entsz);
				if (scount == 0 || !secs[s].data)
					continue;

				syms = xzalloc(scount * sizeof(*syms));
				for (idx = 0; idx < scount; idx++) {
					const uint8_t *sp = secs[s].data + idx * entsz;
					uint32_t st_name;
					uint8_t st_info, st_other;
					uint16_t st_shndx;
					uint64_t st_val, st_sz;
					const char *orig_name;

					if (ctx.is_64) {
						st_name  = bb_elf_get32(ctx.is_be, sp + 0);
						st_info  = sp[4];
						st_other = sp[5];
						st_shndx = bb_elf_get16(ctx.is_be, sp + 6);
						st_val   = bb_elf_get64(ctx.is_be, sp + 8);
						st_sz    = bb_elf_get64(ctx.is_be, sp + 16);
					} else {
						st_name  = bb_elf_get32(ctx.is_be, sp + 0);
						st_val   = bb_elf_get32(ctx.is_be, sp + 4);
						st_sz    = bb_elf_get32(ctx.is_be, sp + 8);
						st_info  = sp[12];
						st_other = sp[13];
						st_shndx = bb_elf_get16(ctx.is_be, sp + 14);
					}

					orig_name = bb_elf_str((const char *)secs[str_idx].data,
							(size_t)secs[str_idx].sh_size, st_name);
					syms[idx].name = xstrdup(orig_name);
					syms[idx].st_info = st_info;
					syms[idx].st_other = st_other;
					syms[idx].st_shndx = st_shndx;
					syms[idx].st_value = st_val;
					syms[idx].st_size = st_sz;
					syms[idx].keep = 1;

					if (idx == 0)
						continue;

					for (k = 0; k < opts.n_redef_sym; k++) {
						if (strcmp(syms[idx].name, opts.redef_syms[k].key) == 0) {
							free(syms[idx].name);
							syms[idx].name = xstrdup(opts.redef_syms[k].val);
							break;
						}
					}
					for (k = 0; k < opts.n_weak_sym; k++) {
						if (strcmp(syms[idx].name, opts.weak_syms[k]) == 0 &&
						    ELF32_ST_BIND(syms[idx].st_info) == STB_GLOBAL) {
							syms[idx].st_info = ELF32_ST_INFO(STB_WEAK,
									ELF32_ST_TYPE(syms[idx].st_info));
						}
					}
					if (opts.strip_unneeded &&
					    ELF32_ST_BIND(syms[idx].st_info) == STB_LOCAL &&
					    ELF32_ST_TYPE(syms[idx].st_info) != STT_SECTION &&
					    ELF32_ST_TYPE(syms[idx].st_info) != STT_FILE) {
						syms[idx].keep = 0;
					}
					if (opts.n_strip_sym && match_list(syms[idx].name, opts.strip_syms, opts.n_strip_sym))
						syms[idx].keep = 0;
					if (opts.n_keep_sym && match_list(syms[idx].name, opts.keep_syms, opts.n_keep_sym))
						syms[idx].keep = 1;
				}

				for (idx = 0; idx < scount; idx++) {
					if (syms[idx].keep) {
						new_cnt++;
						if (syms[idx].name[0])
							str_sz += strlen(syms[idx].name) + 1;
					}
				}

				new_symtab = xzalloc(new_cnt * entsz);
				new_strtab = xzalloc(str_sz);
				{
					size_t cur_str = 1;
					size_t cur_sym = 0;
					for (idx = 0; idx < scount; idx++) {
						uint32_t noff = 0;
						if (!syms[idx].keep)
							continue;
						if (syms[idx].name[0]) {
							size_t nl = strlen(syms[idx].name) + 1;
							noff = (uint32_t)cur_str;
							memcpy(new_strtab + cur_str, syms[idx].name, nl);
							cur_str += nl;
						}
						write_elf_sym_entry(ctx.is_64, ctx.is_be,
								new_symtab + cur_sym * entsz,
								noff, syms[idx].st_info, syms[idx].st_other,
								syms[idx].st_shndx, syms[idx].st_value, syms[idx].st_size);
						if (ELF32_ST_BIND(syms[idx].st_info) == STB_LOCAL)
							last_local = cur_sym + 1;
						cur_sym++;
					}
				}

				free(secs[s].data);
				secs[s].data = new_symtab;
				secs[s].sh_size = new_cnt * entsz;
				secs[s].sh_info = (uint32_t)last_local;

				free(secs[str_idx].data);
				secs[str_idx].data = new_strtab;
				secs[str_idx].sh_size = str_sz;

				for (idx = 0; idx < scount; idx++)
					free(syms[idx].name);
				free(syms);
			}
		}

		if (opts.out_fmt && strcmp(opts.out_fmt, "binary") == 0) {
			write_raw_binary(out_path, secs, nsecs);
		} else {
			serialize_elf_and_write(out_path, st.st_mode & 07777,
					ctx.is_64, ctx.is_be, ctx.e_type, ctx.e_machine,
					ctx.e_version, entry, ctx.e_flags,
					phdrs, ctx.e_phnum, secs, nsecs);
		}

		for (s = 0; s < nsecs; s++) {
			free(secs[s].name);
			free(secs[s].data);
		}
		free(secs);
		free(phdrs);
		bb_elf_free(&ctx);
		free(in_buf);
	}

	return EXIT_SUCCESS;
}
