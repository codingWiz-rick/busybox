/* vi: set sw=4 ts=4: */
/*
 * Shared bounds-checked ELF32/ELF64 and UNIX ar archive helpers for BusyBox binutils
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

#ifndef BB_ELF_H
#define BB_ELF_H 1

#include "libbb.h"
#include <elf.h>

#ifndef SHF_COMPRESSED
# define SHF_COMPRESSED (1 << 11)
#endif
#ifndef STT_GNU_IFUNC
# define STT_GNU_IFUNC 10
#endif
#ifndef STB_GNU_UNIQUE
# define STB_GNU_UNIQUE 10
#endif

#define BB_AR_MAG      "!<arch>\n"
#define BB_AR_MAG_LEN  8
#define BB_AR_HDR_LEN  60
#define BB_AR_FMAG     "`\n"

struct bb_elf_shdr {
	uint32_t sh_name;
	uint32_t sh_type;
	uint64_t sh_flags;
	uint64_t sh_addr;
	uint64_t sh_offset;
	uint64_t sh_size;
	uint32_t sh_link;
	uint32_t sh_info;
	uint64_t sh_addralign;
	uint64_t sh_entsize;
	const char *name;
};

struct bb_elf_ctx {
	const uint8_t *buf;
	size_t size;
	int is_64;
	int is_be;
	uint16_t e_type;
	uint16_t e_machine;
	uint32_t e_version;
	uint64_t e_entry;
	uint64_t e_phoff;
	uint64_t e_shoff;
	uint32_t e_flags;
	uint16_t e_ehsize;
	uint16_t e_phentsize;
	uint16_t e_phnum;
	uint16_t e_shentsize;
	uint16_t e_shnum;
	uint16_t e_shstrndx;
	struct bb_elf_shdr *shdrs;
	const char *shstrtab;
	size_t shstrtab_size;
};

static ALWAYS_INLINE uint16_t bb_elf_get16(int is_be, const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	if (is_be)
		return (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
	return (uint16_t)(b[0] | ((uint16_t)b[1] << 8));
}

static ALWAYS_INLINE uint32_t bb_elf_get32(int is_be, const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	if (is_be)
		return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16)
		     | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8)
	     | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static ALWAYS_INLINE uint64_t bb_elf_get64(int is_be, const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	if (is_be)
		return ((uint64_t)bb_elf_get32(1, b) << 32) | bb_elf_get32(1, b + 4);
	return (uint64_t)bb_elf_get32(0, b) | ((uint64_t)bb_elf_get32(0, b + 4) << 32);
}

static ALWAYS_INLINE void bb_elf_put16(int is_be, void *p, uint16_t v)
{
	uint8_t *b = (uint8_t *)p;
	if (is_be) {
		b[0] = (uint8_t)(v >> 8);
		b[1] = (uint8_t)v;
	} else {
		b[0] = (uint8_t)v;
		b[1] = (uint8_t)(v >> 8);
	}
}

static ALWAYS_INLINE void bb_elf_put32(int is_be, void *p, uint32_t v)
{
	uint8_t *b = (uint8_t *)p;
	if (is_be) {
		b[0] = (uint8_t)(v >> 24);
		b[1] = (uint8_t)(v >> 16);
		b[2] = (uint8_t)(v >> 8);
		b[3] = (uint8_t)v;
	} else {
		b[0] = (uint8_t)v;
		b[1] = (uint8_t)(v >> 8);
		b[2] = (uint8_t)(v >> 16);
		b[3] = (uint8_t)(v >> 24);
	}
}

static ALWAYS_INLINE void bb_elf_put64(int is_be, void *p, uint64_t v)
{
	uint8_t *b = (uint8_t *)p;
	if (is_be) {
		bb_elf_put32(1, b, (uint32_t)(v >> 32));
		bb_elf_put32(1, b + 4, (uint32_t)v);
	} else {
		bb_elf_put32(0, b, (uint32_t)v);
		bb_elf_put32(0, b + 4, (uint32_t)(v >> 32));
	}
}

static ALWAYS_INLINE int bb_elf_bounds_ok(size_t total, uint64_t off, uint64_t len)
{
	return off <= total && len <= total - off;
}

static ALWAYS_INLINE void bb_elf_free(struct bb_elf_ctx *ctx)
{
	if (!ctx)
		return;
	free(ctx->shdrs);
	ctx->shdrs = NULL;
}

/*
 * Parse ELF32 or ELF64 header and all section headers into ctx.
 * Returns 0 on success, -1 if buf is not a valid/bounded ELF image.
 */
static int bb_elf_parse(struct bb_elf_ctx *ctx, const uint8_t *buf, size_t size)
{
	uint16_t i;
	size_t min_ehdr;

	memset(ctx, 0, sizeof(*ctx));
	ctx->buf = buf;
	ctx->size = size;

	if (size < EI_NIDENT || memcmp(buf, ELFMAG, SELFMAG) != 0)
		return -1;

	if (buf[EI_CLASS] == ELFCLASS64)
		ctx->is_64 = 1;
	else if (buf[EI_CLASS] == ELFCLASS32)
		ctx->is_64 = 0;
	else
		return -1;

	if (buf[EI_DATA] == ELFDATA2MSB)
		ctx->is_be = 1;
	else if (buf[EI_DATA] == ELFDATA2LSB)
		ctx->is_be = 0;
	else
		return -1;

	min_ehdr = ctx->is_64 ? sizeof(Elf64_Ehdr) : sizeof(Elf32_Ehdr);
	if (size < min_ehdr)
		return -1;

	ctx->e_type    = bb_elf_get16(ctx->is_be, buf + 16);
	ctx->e_machine = bb_elf_get16(ctx->is_be, buf + 18);
	ctx->e_version = bb_elf_get32(ctx->is_be, buf + 20);

	if (ctx->is_64) {
		ctx->e_entry     = bb_elf_get64(ctx->is_be, buf + 24);
		ctx->e_phoff     = bb_elf_get64(ctx->is_be, buf + 32);
		ctx->e_shoff     = bb_elf_get64(ctx->is_be, buf + 40);
		ctx->e_flags     = bb_elf_get32(ctx->is_be, buf + 48);
		ctx->e_ehsize    = bb_elf_get16(ctx->is_be, buf + 52);
		ctx->e_phentsize = bb_elf_get16(ctx->is_be, buf + 54);
		ctx->e_phnum     = bb_elf_get16(ctx->is_be, buf + 56);
		ctx->e_shentsize = bb_elf_get16(ctx->is_be, buf + 58);
		ctx->e_shnum     = bb_elf_get16(ctx->is_be, buf + 60);
		ctx->e_shstrndx  = bb_elf_get16(ctx->is_be, buf + 62);
	} else {
		ctx->e_entry     = bb_elf_get32(ctx->is_be, buf + 24);
		ctx->e_phoff     = bb_elf_get32(ctx->is_be, buf + 28);
		ctx->e_shoff     = bb_elf_get32(ctx->is_be, buf + 32);
		ctx->e_flags     = bb_elf_get32(ctx->is_be, buf + 36);
		ctx->e_ehsize    = bb_elf_get16(ctx->is_be, buf + 40);
		ctx->e_phentsize = bb_elf_get16(ctx->is_be, buf + 42);
		ctx->e_phnum     = bb_elf_get16(ctx->is_be, buf + 44);
		ctx->e_shentsize = bb_elf_get16(ctx->is_be, buf + 46);
		ctx->e_shnum     = bb_elf_get16(ctx->is_be, buf + 48);
		ctx->e_shstrndx  = bb_elf_get16(ctx->is_be, buf + 50);
	}

	if (ctx->e_shnum == 0 || ctx->e_shoff == 0)
		return 0;

	{
		uint16_t min_sh = ctx->is_64 ? 64 : 40;
		if (ctx->e_shentsize < min_sh)
			return -1;
		if (!bb_elf_bounds_ok(size, ctx->e_shoff, (uint64_t)ctx->e_shnum * ctx->e_shentsize))
			return -1;
	}

	ctx->shdrs = xzalloc((size_t)ctx->e_shnum * sizeof(*ctx->shdrs));
	for (i = 0; i < ctx->e_shnum; i++) {
		const uint8_t *p = buf + ctx->e_shoff + (size_t)i * ctx->e_shentsize;
		struct bb_elf_shdr *sh = &ctx->shdrs[i];
		sh->sh_name = bb_elf_get32(ctx->is_be, p + 0);
		sh->sh_type = bb_elf_get32(ctx->is_be, p + 4);
		if (ctx->is_64) {
			sh->sh_flags     = bb_elf_get64(ctx->is_be, p + 8);
			sh->sh_addr      = bb_elf_get64(ctx->is_be, p + 16);
			sh->sh_offset    = bb_elf_get64(ctx->is_be, p + 24);
			sh->sh_size      = bb_elf_get64(ctx->is_be, p + 32);
			sh->sh_link      = bb_elf_get32(ctx->is_be, p + 40);
			sh->sh_info      = bb_elf_get32(ctx->is_be, p + 44);
			sh->sh_addralign = bb_elf_get64(ctx->is_be, p + 48);
			sh->sh_entsize   = bb_elf_get64(ctx->is_be, p + 56);
		} else {
			sh->sh_flags     = bb_elf_get32(ctx->is_be, p + 8);
			sh->sh_addr      = bb_elf_get32(ctx->is_be, p + 12);
			sh->sh_offset    = bb_elf_get32(ctx->is_be, p + 16);
			sh->sh_size      = bb_elf_get32(ctx->is_be, p + 20);
			sh->sh_link      = bb_elf_get32(ctx->is_be, p + 24);
			sh->sh_info      = bb_elf_get32(ctx->is_be, p + 28);
			sh->sh_addralign = bb_elf_get32(ctx->is_be, p + 32);
			sh->sh_entsize   = bb_elf_get32(ctx->is_be, p + 36);
		}
	}

	if (ctx->e_shstrndx < ctx->e_shnum) {
		struct bb_elf_shdr *ss = &ctx->shdrs[ctx->e_shstrndx];
		if (ss->sh_type != SHT_NOBITS && bb_elf_bounds_ok(size, ss->sh_offset, ss->sh_size)) {
			ctx->shstrtab = (const char *)(buf + ss->sh_offset);
			ctx->shstrtab_size = (size_t)ss->sh_size;
		}
	}

	for (i = 0; i < ctx->e_shnum; i++) {
		struct bb_elf_shdr *sh = &ctx->shdrs[i];
		if (ctx->shstrtab && sh->sh_name < ctx->shstrtab_size) {
			/* Ensure NUL termination before trusting section string pointer */
			const char *s = ctx->shstrtab + sh->sh_name;
			size_t max_len = ctx->shstrtab_size - sh->sh_name;
			if (memchr(s, '\0', max_len) != NULL)
				sh->name = s;
			else
				sh->name = "";
		} else {
			sh->name = "";
		}
	}

	return 0;
}

static ALWAYS_INLINE const char *bb_elf_str(const char *tab, size_t tab_sz, uint32_t off)
{
	const char *s;
	if (!tab || off >= tab_sz)
		return "";
	s = tab + off;
	return memchr(s, '\0', tab_sz - off) ? s : "";
}

/* Read ELF symbol table entry i from symtab section sh */
static ALWAYS_INLINE void bb_elf_read_sym(const struct bb_elf_ctx *ctx,
                                          const struct bb_elf_shdr *sh,
                                          size_t idx,
                                          uint32_t *st_name, uint8_t *st_info,
                                          uint8_t *st_other, uint16_t *st_shndx,
                                          uint64_t *st_value, uint64_t *st_size)
{
	size_t entsz = sh->sh_entsize ? (size_t)sh->sh_entsize : (ctx->is_64 ? 24U : 16U);
	const uint8_t *p = ctx->buf + sh->sh_offset + idx * entsz;
	if (ctx->is_64) {
		*st_name  = bb_elf_get32(ctx->is_be, p + 0);
		*st_info  = p[4];
		*st_other = p[5];
		*st_shndx = bb_elf_get16(ctx->is_be, p + 6);
		*st_value = bb_elf_get64(ctx->is_be, p + 8);
		*st_size  = bb_elf_get64(ctx->is_be, p + 16);
	} else {
		*st_name  = bb_elf_get32(ctx->is_be, p + 0);
		*st_value = bb_elf_get32(ctx->is_be, p + 4);
		*st_size  = bb_elf_get32(ctx->is_be, p + 8);
		*st_info  = p[12];
		*st_other = p[13];
		*st_shndx = bb_elf_get16(ctx->is_be, p + 14);
	}
}

/* Iterate POSIX/GNU ar archive members cleanly */
struct bb_ar_member {
	char name[512];
	const uint8_t *data;
	size_t size;
	size_t hdr_offset;
	char raw_hdr[BB_AR_HDR_LEN];
	int is_symtab;
	int is_strtab;
};

static inline int bb_ar_parse_decimal(const char *fld, size_t width, unsigned long long *out)
{
	char tmp[32];
	char *end = NULL;
	size_t n = 0;

	if (width >= sizeof(tmp))
		return -1;
	while (n < width && fld[n] != ' ' && fld[n] != '\0') {
		tmp[n] = fld[n];
		n++;
	}
	tmp[n] = '\0';
	if (n == 0)
		return -1;
	errno = 0;
	*out = strtoull(tmp, &end, 10);
	if (errno != 0 || !end || *end != '\0')
		return -1;
	return 0;
}

/*
 * Parse the ar member header at *offset and advance *offset to next member.
 * Returns 1 on member, 0 at EOF, -1 on corrupt header.
 */
static inline int bb_ar_next(const uint8_t *ar_buf, size_t ar_sz, size_t *offset,
                      const char *longnames, size_t longnames_sz,
                      struct bb_ar_member *m)
{
	const char *hdr;
	unsigned long long msz = 0;
	size_t data_off, payload_adj = 0;
	char namebuf[24];
	size_t nlen;

	if (*offset >= ar_sz)
		return 0;
	/* Align odd offset to 2-byte boundary */
	if (*offset & 1)
		(*offset)++;
	if (*offset >= ar_sz)
		return 0;
	if (ar_sz - *offset < BB_AR_HDR_LEN)
		return -1;

	hdr = (const char *)(ar_buf + *offset);
	if (memcmp(hdr + 58, BB_AR_FMAG, 2) != 0)
		return -1;

	if (bb_ar_parse_decimal(hdr + 48, 10, &msz) != 0)
		return -1;
	data_off = *offset + BB_AR_HDR_LEN;
	if (msz > ar_sz - data_off)
		return -1;

	memset(m, 0, sizeof(*m));
	m->hdr_offset = *offset;
	memcpy(m->raw_hdr, hdr, BB_AR_HDR_LEN);

	memcpy(namebuf, hdr, 16);
	namebuf[16] = '\0';
	nlen = 16;
	while (nlen > 0 && namebuf[nlen - 1] == ' ')
		namebuf[--nlen] = '\0';

	if (strcmp(namebuf, "/") == 0 || strcmp(namebuf, "/SYM64/") == 0) {
		m->is_symtab = 1;
		snprintf(m->name, sizeof(m->name), "%s", namebuf);
	} else if (strcmp(namebuf, "//") == 0) {
		m->is_strtab = 1;
		snprintf(m->name, sizeof(m->name), "//");
	} else if (namebuf[0] == '/' && namebuf[1] >= '0' && namebuf[1] <= '9') {
		unsigned long long loff = 0;
		if (bb_ar_parse_decimal(namebuf + 1, strlen(namebuf + 1), &loff) == 0 &&
		    longnames && loff < longnames_sz) {
			size_t avail = longnames_sz - (size_t)loff;
			const char *s = longnames + loff;
			size_t k = 0;
			while (k < avail && k + 1 < sizeof(m->name) && s[k] != '/' && s[k] != '\n' && s[k] != '\0') {
				m->name[k] = s[k];
				k++;
			}
			m->name[k] = '\0';
		} else {
			snprintf(m->name, sizeof(m->name), "%s", namebuf);
		}
	} else if (strncmp(namebuf, "#1/", 3) == 0) {
		unsigned long long bsd_len = 0;
		if (bb_ar_parse_decimal(namebuf + 3, strlen(namebuf + 3), &bsd_len) == 0 &&
		    bsd_len <= msz) {
			size_t cp = (size_t)bsd_len;
			if (cp >= sizeof(m->name))
				cp = sizeof(m->name) - 1;
			memcpy(m->name, ar_buf + data_off, cp);
			m->name[cp] = '\0';
			while (cp > 0 && m->name[cp - 1] == '\0')
				cp--;
			payload_adj = (size_t)bsd_len;
		}
	} else {
		if (nlen > 0 && namebuf[nlen - 1] == '/')
			namebuf[--nlen] = '\0';
		snprintf(m->name, sizeof(m->name), "%s", namebuf);
	}

	m->data = ar_buf + data_off + payload_adj;
	m->size = (size_t)msz - payload_adj;
	*offset = data_off + (size_t)msz;
	return 1;
}

/* Standard IEEE 802.3 CRC32 (matches GNU objcopy .gnu_debuglink checksum) */
static inline uint32_t bb_elf_crc32(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffffU;
	size_t i;
	int b;

	for (i = 0; i < len; i++) {
		crc ^= buf[i];
		for (b = 0; b < 8; b++) {
			crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0U);
		}
	}
	return ~crc;
}

#endif /* BB_ELF_H */
