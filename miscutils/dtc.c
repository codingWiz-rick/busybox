/* vi: set sw=4 ts=4: */
/*
 * dtc: Device Tree Compiler & Decompiler (dts <-> dtb)
 *
 * Zero-dependency Flattened Device Tree (FDT v17) compiler and decompiler.
 * Supports DTB -> DTS decompilation (with /memreserve/, string-list/cell/byte
 * heuristics) and DTS -> DTB compilation (with comments, /dts-v1/, /memreserve/,
 * node labels, &phandle references, and string-table deduplication).
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config DTC
//config:	bool "dtc (Device Tree Compiler: dts <-> dtb)"
//config:	default y
//config:	help
//config:	  dtc compiles Device Tree Source (.dts) into Flattened Device Tree
//config:	  blobs (.dtb) and decompiles .dtb back into .dts.

//applet:IF_DTC(APPLET_NOEXEC(dtc, dtc, BB_DIR_USR_BIN, BB_SUID_DROP, dtc))

//kbuild:lib-$(CONFIG_DTC) += dtc.o

//usage:#define dtc_trivial_usage
//usage:       "[-I dts|dtb] [-O dts|dtb] [-o OUTFILE] [-q] [-f] [INFILE]"
//usage:
//usage:#define dtc_full_usage "\n\n"
//usage:       "Compile Device Tree Source (dts) to DTB or decompile DTB to DTS\n"
//usage:     "\n	-I FMT	Input format: dts or dtb (auto-detected if omitted)"
//usage:     "\n	-O FMT	Output format: dts or dtb"
//usage:     "\n	-o FILE	Output file (default: stdout)"
//usage:     "\n	-q	Quiet (suppress non-fatal warnings)"
//usage:     "\n	-f	Force output"

#include "libbb.h"

#define FDT_MAGIC		0xd00dfeedU
#define FDT_BEGIN_NODE		0x00000001U
#define FDT_END_NODE		0x00000002U
#define FDT_PROP		0x00000003U
#define FDT_NOP			0x00000004U
#define FDT_END			0x00000009U

struct fdt_hdr {
	uint32_t magic;
	uint32_t totalsize;
	uint32_t off_dt_struct;
	uint32_t off_dt_strings;
	uint32_t off_mem_rsvmap;
	uint32_t version;
	uint32_t last_comp_version;
	uint32_t boot_cpuid_phys;
	uint32_t size_dt_strings;
	uint32_t size_dt_struct;
};

static uint32_t dtc_be32(const void *p)
{
	const uint8_t *b = p;
	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16)
		| ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static uint64_t dtc_be64(const void *p)
{
	return ((uint64_t)dtc_be32(p) << 32) | (uint64_t)dtc_be32((const uint8_t *)p + 4);
}

static void dtc_put_be32(void *p, uint32_t v)
{
	uint8_t *b = p;
	b[0] = (v >> 24) & 0xff;
	b[1] = (v >> 16) & 0xff;
	b[2] = (v >> 8) & 0xff;
	b[3] = v & 0xff;
}

static void dtc_put_be64(void *p, uint64_t v)
{
	dtc_put_be32(p, (uint32_t)(v >> 32));
	dtc_put_be32((uint8_t *)p + 4, (uint32_t)(v & 0xffffffffU));
}

/* =========================================================================
 * DTB -> DTS Decompiler
 * ========================================================================= */
static bool dtc_is_printable_strlist(const uint8_t *data, uint32_t len, int *nstrs)
{
	uint32_t i;
	int cnt = 0;

	if (len == 0 || data[len - 1] != '\0')
		return false;
	for (i = 0; i < len; i++) {
		uint8_t c = data[i];
		if (c == '\0') {
			cnt++;
		} else if (c < 0x20 || c >= 0x7f) {
			if (c != '\t' && c != '\n' && c != '\r')
				return false;
		}
	}
	*nstrs = cnt;
	return cnt > 0;
}

static void dtc_print_escaped_str(FILE *out, const char *s)
{
	fputc('"', out);
	for (; *s; s++) {
		if (*s == '"' || *s == '\\') {
			fputc('\\', out);
			fputc(*s, out);
		} else if (*s == '\n') {
			fputs("\\n", out);
		} else if (*s == '\r') {
			fputs("\\r", out);
		} else if (*s == '\t') {
			fputs("\\t", out);
		} else {
			fputc(*s, out);
		}
	}
	fputc('"', out);
}

static void dtc_indent(FILE *out, int depth)
{
	int i;
	for (i = 0; i < depth; i++)
		fputc('\t', out);
}

static int dtc_dtb_to_dts(const uint8_t *buf, size_t len, FILE *out)
{
	uint32_t magic, totalsize, off_struct, off_strings, off_rsv, sz_struct, sz_strings;
	const uint8_t *st, *strs;
	size_t off = 0;
	int depth = 0;

	if (len < sizeof(struct fdt_hdr))
		bb_error_msg_and_die("DTB too small");

	magic = dtc_be32(buf + 0);
	if (magic != FDT_MAGIC)
		bb_error_msg_and_die("bad FDT magic 0x%08x", magic);

	totalsize = dtc_be32(buf + 4);
	off_struct = dtc_be32(buf + 8);
	off_strings = dtc_be32(buf + 12);
	off_rsv = dtc_be32(buf + 16);
	sz_strings = dtc_be32(buf + 32);
	sz_struct = dtc_be32(buf + 36);

	if (totalsize > len || off_struct + sz_struct > totalsize || off_strings + sz_strings > totalsize)
		bb_error_msg_and_die("corrupt FDT header bounds");

	fputs("/dts-v1/;\n\n", out);

	/* /memreserve/ entries */
	if (off_rsv + 16 <= totalsize) {
		size_t roff = off_rsv;
		while (roff + 16 <= totalsize) {
			uint64_t addr = dtc_be64(buf + roff);
			uint64_t size = dtc_be64(buf + roff + 8);
			if (addr == 0 && size == 0)
				break;
			fprintf(out, "/memreserve/\t0x%016llx 0x%016llx;\n",
				(unsigned long long)addr, (unsigned long long)size);
			roff += 16;
		}
	}

	st = buf + off_struct;
	strs = buf + off_strings;

	while (off + 4 <= sz_struct) {
		uint32_t tok = dtc_be32(st + off);
		off += 4;

		if (tok == FDT_NOP)
			continue;
		if (tok == FDT_END)
			break;

		if (tok == FDT_BEGIN_NODE) {
			const char *name = (const char *)(st + off);
			size_t nlen = strnlen(name, sz_struct - off);
			dtc_indent(out, depth);
			fprintf(out, "%s {\n", name[0] ? name : "/");
			off += ((nlen + 1) + 3) & ~(size_t)3;
			depth++;
		} else if (tok == FDT_END_NODE) {
			if (depth > 0) depth--;
			dtc_indent(out, depth);
			fputs("};\n", out);
		} else if (tok == FDT_PROP) {
			uint32_t plen, nameoff;
			const char *pname;
			const uint8_t *pdata;
			int nstrs = 0;

			if (off + 8 > sz_struct)
				break;
			plen = dtc_be32(st + off);
			nameoff = dtc_be32(st + off + 4);
			off += 8;
			if (off + plen > sz_struct || nameoff >= sz_strings)
				bb_error_msg_and_die("corrupt FDT_PROP");
			pname = (const char *)(strs + nameoff);
			pdata = st + off;
			off += (plen + 3) & ~(size_t)3;

			dtc_indent(out, depth);
			if (plen == 0) {
				fprintf(out, "%s;\n", pname);
			} else if (dtc_is_printable_strlist(pdata, plen, &nstrs)) {
				uint32_t pos = 0;
				int sidx = 0;
				fprintf(out, "%s = ", pname);
				while (pos < plen) {
					if (sidx++ > 0) fputs(", ", out);
					dtc_print_escaped_str(out, (const char *)(pdata + pos));
					pos += (uint32_t)strlen((const char *)(pdata + pos)) + 1;
				}
				fputs(";\n", out);
			} else if ((plen % 4) == 0) {
				uint32_t i;
				fprintf(out, "%s = <", pname);
				for (i = 0; i < plen; i += 4) {
					if (i > 0) fputc(' ', out);
					fprintf(out, "0x%x", dtc_be32(pdata + i));
				}
				fputs(">;\n", out);
			} else {
				uint32_t i;
				fprintf(out, "%s = [", pname);
				for (i = 0; i < plen; i++) {
					if (i > 0) fputc(' ', out);
					fprintf(out, "%02x", pdata[i]);
				}
				fputs("];\n", out);
			}
		} else {
			bb_error_msg_and_die("unknown FDT token 0x%08x at 0x%zx", tok, off - 4);
		}
	}
	return 0;
}

/* =========================================================================
 * DTS -> DTB Compiler
 * ========================================================================= */
struct dts_fixup {
	size_t cell_off;   /* byte offset inside prop->data */
	char *label;
};

struct dts_prop {
	char *name;
	uint8_t *data;
	size_t len;
	size_t cap;
	struct dts_fixup *fixups;
	int nfixups;
	struct dts_prop *next;
};

struct dts_node {
	char *name;
	char *label;
	uint32_t phandle;
	struct dts_prop *props;
	struct dts_node *children;
	struct dts_node *next;
};

struct dts_memrsv {
	uint64_t addr;
	uint64_t size;
};

struct dts_parser {
	const char *src;
	size_t len;
	size_t pos;
	int line;
	struct dts_node *root;
	struct dts_memrsv *rsv;
	int nrsv;
	uint32_t next_phandle;
};

static void dts_skip_ws(struct dts_parser *p)
{
	while (p->pos < p->len) {
		char c = p->src[p->pos];
		if (c == ' ' || c == '\t' || c == '\r') {
			p->pos++;
		} else if (c == '\n') {
			p->line++;
			p->pos++;
		} else if (c == '/' && p->pos + 1 < p->len && p->src[p->pos + 1] == '*') {
			p->pos += 2;
			while (p->pos + 1 < p->len && !(p->src[p->pos] == '*' && p->src[p->pos + 1] == '/')) {
				if (p->src[p->pos] == '\n') p->line++;
				p->pos++;
			}
			if (p->pos + 1 < p->len) p->pos += 2;
		} else if (c == '/' && p->pos + 1 < p->len && p->src[p->pos + 1] == '/') {
			p->pos += 2;
			while (p->pos < p->len && p->src[p->pos] != '\n')
				p->pos++;
		} else if (c == '#' && p->pos + 1 < p->len &&
			   (p->src[p->pos + 1] == ' ' || p->src[p->pos + 1] == '\t' ||
			    strncmp(p->src + p->pos + 1, "include", 7) == 0 ||
			    strncmp(p->src + p->pos + 1, "define", 6) == 0 ||
			    strncmp(p->src + p->pos + 1, "if", 2) == 0 ||
			    strncmp(p->src + p->pos + 1, "else", 4) == 0 ||
			    strncmp(p->src + p->pos + 1, "elif", 4) == 0 ||
			    strncmp(p->src + p->pos + 1, "endif", 5) == 0 ||
			    strncmp(p->src + p->pos + 1, "pragma", 6) == 0)) {
			while (p->pos < p->len && p->src[p->pos] != '\n')
				p->pos++;
		} else {
			break;
		}
	}
}

static bool dts_consume(struct dts_parser *p, char ch)
{
	dts_skip_ws(p);
	if (p->pos < p->len && p->src[p->pos] == ch) {
		p->pos++;
		return true;
	}
	return false;
}

static void dts_expect(struct dts_parser *p, char ch)
{
	if (!dts_consume(p, ch))
		bb_error_msg_and_die("dts line %d: expected '%c'", p->line, ch);
}

static bool dts_starts_with(struct dts_parser *p, const char *kw)
{
	size_t klen = strlen(kw);
	dts_skip_ws(p);
	if (p->pos + klen <= p->len && strncmp(p->src + p->pos, kw, klen) == 0) {
		p->pos += klen;
		return true;
	}
	return false;
}

static char *dts_read_ident(struct dts_parser *p, const char *extra_chars)
{
	size_t start;
	dts_skip_ws(p);
	start = p->pos;
	while (p->pos < p->len) {
		unsigned char c = (unsigned char)p->src[p->pos];
		if (isalnum(c) || c == '_' || c == '-' || c == ',' || c == '.' || c == '+'
		 || (extra_chars && strchr(extra_chars, c)))
			p->pos++;
		else
			break;
	}
	if (p->pos == start)
		return NULL;
	return xstrndup(p->src + start, p->pos - start);
}

static uint64_t dts_read_u64(struct dts_parser *p)
{
	char *end = NULL;
	unsigned long long v;
	dts_skip_ws(p);
	errno = 0;
	v = strtoull(p->src + p->pos, &end, 0);
	if (errno || end == p->src + p->pos)
		bb_error_msg_and_die("dts line %d: expected integer", p->line);
	p->pos = (size_t)(end - p->src);
	return (uint64_t)v;
}

static void prop_append(struct dts_prop *pr, const void *data, size_t n)
{
	if (pr->len + n > pr->cap) {
		pr->cap = (pr->len + n) * 2 + 32;
		pr->data = xrealloc(pr->data, pr->cap);
	}
	memcpy(pr->data + pr->len, data, n);
	pr->len += n;
}

static struct dts_node *dts_find_or_add_child(struct dts_node *parent, const char *name)
{
	struct dts_node *c, **tail = &parent->children;
	for (c = parent->children; c; c = c->next) {
		if (strcmp(c->name, name) == 0)
			return c;
		tail = &c->next;
	}
	c = xzalloc(sizeof(*c));
	c->name = xstrdup(name);
	*tail = c;
	return c;
}

static struct dts_node *dts_find_by_label(struct dts_node *n, const char *label)
{
	struct dts_node *c, *found;
	if (!n) return NULL;
	if (n->label && strcmp(n->label, label) == 0)
		return n;
	for (c = n->children; c; c = c->next) {
		found = dts_find_by_label(c, label);
		if (found) return found;
	}
	return NULL;
}

static void dts_set_prop(struct dts_node *node, struct dts_prop *np)
{
	struct dts_prop *cur, **tail = &node->props;
	for (cur = node->props; cur; cur = cur->next) {
		if (strcmp(cur->name, np->name) == 0) {
			free(cur->data);
			free(cur->fixups);
			cur->data = np->data;
			cur->len = np->len;
			cur->cap = np->cap;
			cur->fixups = np->fixups;
			cur->nfixups = np->nfixups;
			free(np->name);
			free(np);
			return;
		}
		tail = &cur->next;
	}
	*tail = np;
}

static void dts_parse_prop_value(struct dts_parser *p, struct dts_prop *pr)
{
	do {
		dts_skip_ws(p);
		if (p->pos >= p->len)
			bb_error_msg_and_die("dts line %d: unexpected EOF in property '%s'", p->line, pr->name);

		if (p->src[p->pos] == '"') {
			p->pos++;
			while (p->pos < p->len && p->src[p->pos] != '"') {
				char ch = p->src[p->pos++];
				if (ch == '\\' && p->pos < p->len) {
					char esc = p->src[p->pos++];
					if (esc == 'n') ch = '\n';
					else if (esc == 'r') ch = '\r';
					else if (esc == 't') ch = '\t';
					else if (esc == '0') ch = '\0';
					else ch = esc;
				}
				prop_append(pr, &ch, 1);
			}
			dts_expect(p, '"');
			{
				char nul = '\0';
				prop_append(pr, &nul, 1);
			}
		} else if (p->src[p->pos] == '<') {
			p->pos++;
			while (!dts_consume(p, '>')) {
				dts_skip_ws(p);
				if (p->pos >= p->len)
					bb_error_msg_and_die("dts line %d: unterminated '<...>'", p->line);
				if (p->src[p->pos] == '&') {
					char *ref;
					uint8_t z[4] = {0, 0, 0, 0};
					p->pos++;
					ref = dts_read_ident(p, NULL);
					if (!ref)
						bb_error_msg_and_die("dts line %d: expected label after '&'", p->line);
					pr->fixups = xrealloc(pr->fixups, (size_t)(pr->nfixups + 1) * sizeof(*pr->fixups));
					pr->fixups[pr->nfixups].cell_off = pr->len;
					pr->fixups[pr->nfixups].label = ref;
					pr->nfixups++;
					prop_append(pr, z, 4);
				} else {
					uint32_t v = (uint32_t)dts_read_u64(p);
					uint8_t be[4];
					dtc_put_be32(be, v);
					prop_append(pr, be, 4);
				}
			}
		} else if (p->src[p->pos] == '[') {
			p->pos++;
			while (!dts_consume(p, ']')) {
				char hex[3];
				uint8_t b;
				dts_skip_ws(p);
				if (p->pos + 1 >= p->len || !isxdigit((unsigned char)p->src[p->pos])
				 || !isxdigit((unsigned char)p->src[p->pos + 1]))
					bb_error_msg_and_die("dts line %d: expected hex byte in '[...]'", p->line);
				hex[0] = p->src[p->pos++];
				hex[1] = p->src[p->pos++];
				hex[2] = '\0';
				b = (uint8_t)strtoul(hex, NULL, 16);
				prop_append(pr, &b, 1);
			}
		} else if (p->src[p->pos] == '&') {
			char *ref;
			p->pos++;
			ref = dts_read_ident(p, NULL);
			if (!ref)
				bb_error_msg_and_die("dts line %d: expected path/label after '&'", p->line);
			prop_append(pr, ref, strlen(ref) + 1);
			free(ref);
		} else {
			bb_error_msg_and_die("dts line %d: unexpected token '%c' in property '%s'",
				p->line, p->src[p->pos], pr->name);
		}
	} while (dts_consume(p, ','));
}

static void dts_parse_node_body(struct dts_parser *p, struct dts_node *node)
{
	while (!dts_consume(p, '}')) {
		char *tok;
		char *lbl = NULL;

		dts_skip_ws(p);
		if (p->pos >= p->len)
			bb_error_msg_and_die("dts line %d: unexpected EOF inside node '%s'", p->line, node->name);

		if (dts_starts_with(p, "/delete-property/")) {
			char *pname = dts_read_ident(p, "#@");
			free(pname);
			dts_expect(p, ';');
			continue;
		}
		if (dts_starts_with(p, "/delete-node/")) {
			char *nname = dts_read_ident(p, "@:");
			free(nname);
			dts_expect(p, ';');
			continue;
		}

		tok = dts_read_ident(p, "#@/");
		if (!tok)
			bb_error_msg_and_die("dts line %d: unexpected char '%c'", p->line, p->src[p->pos]);

		/* Check for "label: node@addr {" */
		if (dts_consume(p, ':')) {
			lbl = tok;
			tok = dts_read_ident(p, "@");
			if (!tok)
				bb_error_msg_and_die("dts line %d: expected node name after label '%s:'", p->line, lbl);
		}

		if (dts_consume(p, '{')) {
			struct dts_node *child = dts_find_or_add_child(node, tok);
			free(tok);
			if (lbl) {
				free(child->label);
				child->label = lbl;
			}
			dts_parse_node_body(p, child);
			dts_expect(p, ';');
		} else {
			struct dts_prop *pr = xzalloc(sizeof(*pr));
			free(lbl);
			pr->name = tok;
			if (dts_consume(p, '='))
				dts_parse_prop_value(p, pr);
			dts_expect(p, ';');
			dts_set_prop(node, pr);
		}
	}
}

static void dts_resolve_fixups(struct dts_parser *p, struct dts_node *node)
{
	struct dts_prop *pr;
	struct dts_node *c;

	for (pr = node->props; pr; pr = pr->next) {
		int i;
		for (i = 0; i < pr->nfixups; i++) {
			struct dts_node *target = dts_find_by_label(p->root, pr->fixups[i].label);
			uint8_t be[4];
			if (!target)
				bb_error_msg_and_die("undefined phandle label '&%s'", pr->fixups[i].label);
			if (target->phandle == 0) {
				struct dts_prop *php = xzalloc(sizeof(*php));
				uint8_t pbe[4];
				target->phandle = p->next_phandle++;
				php->name = xstrdup("phandle");
				dtc_put_be32(pbe, target->phandle);
				prop_append(php, pbe, 4);
				dts_set_prop(target, php);
			}
			dtc_put_be32(be, target->phandle);
			memcpy(pr->data + pr->fixups[i].cell_off, be, 4);
			free(pr->fixups[i].label);
		}
	}
	for (c = node->children; c; c = c->next)
		dts_resolve_fixups(p, c);
}

struct fdt_buf {
	uint8_t *data;
	size_t len;
	size_t cap;
};

static void fdt_buf_append(struct fdt_buf *b, const void *src, size_t n)
{
	if (b->len + n > b->cap) {
		b->cap = (b->len + n) * 2 + 256;
		b->data = xrealloc(b->data, b->cap);
	}
	memcpy(b->data + b->len, src, n);
	b->len += n;
}

static void fdt_buf_align4(struct fdt_buf *b)
{
	while (b->len & 3) {
		uint8_t z = 0;
		fdt_buf_append(b, &z, 1);
	}
}

static void fdt_buf_u32(struct fdt_buf *b, uint32_t v)
{
	uint8_t be[4];
	dtc_put_be32(be, v);
	fdt_buf_append(b, be, 4);
}

static uint32_t fdt_add_string(struct fdt_buf *strs, const char *s)
{
	size_t slen = strlen(s) + 1;
	size_t off = 0;
	while (off + slen <= strs->len) {
		if (memcmp(strs->data + off, s, slen) == 0)
			return (uint32_t)off;
		off += strlen((const char *)(strs->data + off)) + 1;
	}
	off = strs->len;
	fdt_buf_append(strs, s, slen);
	return (uint32_t)off;
}

static void fdt_emit_node(struct fdt_buf *st, struct fdt_buf *strs, const struct dts_node *n, bool is_root)
{
	const struct dts_prop *pr;
	const struct dts_node *c;
	const char *name = is_root ? "" : n->name;

	fdt_buf_u32(st, FDT_BEGIN_NODE);
	fdt_buf_append(st, name, strlen(name) + 1);
	fdt_buf_align4(st);

	for (pr = n->props; pr; pr = pr->next) {
		fdt_buf_u32(st, FDT_PROP);
		fdt_buf_u32(st, (uint32_t)pr->len);
		fdt_buf_u32(st, fdt_add_string(strs, pr->name));
		if (pr->len > 0)
			fdt_buf_append(st, pr->data, pr->len);
		fdt_buf_align4(st);
	}

	for (c = n->children; c; c = c->next)
		fdt_emit_node(st, strs, c, false);

	fdt_buf_u32(st, FDT_END_NODE);
}

static void dts_free_node(struct dts_node *n)
{
	struct dts_prop *pr, *npr;
	struct dts_node *c, *nc;
	if (!n) return;
	for (pr = n->props; pr; pr = npr) {
		npr = pr->next;
		free(pr->name);
		free(pr->data);
		free(pr->fixups);
		free(pr);
	}
	for (c = n->children; c; c = nc) {
		nc = c->next;
		dts_free_node(c);
	}
	free(n->name);
	free(n->label);
	free(n);
}

static int dtc_dts_to_dtb(const char *src, size_t len, FILE *out)
{
	struct dts_parser p;
	struct fdt_buf st = {0}, strs = {0};
	uint8_t hdr_buf[40];
	size_t rsv_off, rsv_sz, st_off, strs_off, total_sz;
	int i;

	memset(&p, 0, sizeof(p));
	p.src = src;
	p.len = len;
	p.line = 1;
	p.next_phandle = 1;
	p.root = xzalloc(sizeof(*p.root));
	p.root->name = xstrdup("");

	while (1) {
		dts_skip_ws(&p);
		if (p.pos >= p.len)
			break;
		if (dts_starts_with(&p, "/dts-v1/;"))
			continue;
		if (dts_starts_with(&p, "/memreserve/")) {
			uint64_t a = dts_read_u64(&p);
			uint64_t s = dts_read_u64(&p);
			dts_expect(&p, ';');
			p.rsv = xrealloc(p.rsv, (size_t)(p.nrsv + 1) * sizeof(*p.rsv));
			p.rsv[p.nrsv].addr = a;
			p.rsv[p.nrsv].size = s;
			p.nrsv++;
			continue;
		}
		if (dts_consume(&p, '/')) {
			dts_expect(&p, '{');
			dts_parse_node_body(&p, p.root);
			dts_expect(&p, ';');
			continue;
		}
		if (dts_consume(&p, '&')) {
			char *lbl = dts_read_ident(&p, NULL);
			struct dts_node *target = lbl ? dts_find_by_label(p.root, lbl) : NULL;
			if (!target)
				bb_error_msg_and_die("dts line %d: unknown node reference '&%s'", p.line, lbl ? lbl : "");
			free(lbl);
			dts_expect(&p, '{');
			dts_parse_node_body(&p, target);
			dts_expect(&p, ';');
			continue;
		}
		bb_error_msg_and_die("dts line %d: unexpected top-level token", p.line);
	}

	dts_resolve_fixups(&p, p.root);
	fdt_emit_node(&st, &strs, p.root, true);
	fdt_buf_u32(&st, FDT_END);

	rsv_off = (sizeof(hdr_buf) + 7) & ~(size_t)7;
	rsv_sz = (size_t)(p.nrsv + 1) * 16;
	st_off = rsv_off + rsv_sz;
	strs_off = st_off + st.len;
	total_sz = strs_off + strs.len;

	memset(hdr_buf, 0, sizeof(hdr_buf));
	dtc_put_be32(hdr_buf + 0,  FDT_MAGIC);
	dtc_put_be32(hdr_buf + 4,  (uint32_t)total_sz);
	dtc_put_be32(hdr_buf + 8,  (uint32_t)st_off);
	dtc_put_be32(hdr_buf + 12, (uint32_t)strs_off);
	dtc_put_be32(hdr_buf + 16, (uint32_t)rsv_off);
	dtc_put_be32(hdr_buf + 20, 17); /* version */
	dtc_put_be32(hdr_buf + 24, 16); /* last_comp_version */
	dtc_put_be32(hdr_buf + 28, 0);  /* boot_cpuid_phys */
	dtc_put_be32(hdr_buf + 32, (uint32_t)strs.len);
	dtc_put_be32(hdr_buf + 36, (uint32_t)st.len);

	fwrite(hdr_buf, 1, sizeof(hdr_buf), out);
	for (i = 0; i < (int)(rsv_off - sizeof(hdr_buf)); i++)
		fputc(0, out);
	for (i = 0; i < p.nrsv; i++) {
		uint8_t e[16];
		dtc_put_be64(e, p.rsv[i].addr);
		dtc_put_be64(e + 8, p.rsv[i].size);
		fwrite(e, 1, 16, out);
	}
	{
		uint8_t zero16[16] = {0};
		fwrite(zero16, 1, 16, out);
	}
	fwrite(st.data, 1, st.len, out);
	fwrite(strs.data, 1, strs.len, out);

	free(st.data);
	free(strs.data);
	free(p.rsv);
	dts_free_node(p.root);
	return 0;
}

int dtc_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int dtc_main(int argc UNUSED_PARAM, char **argv)
{
	const char *in_fmt = NULL, *out_fmt = NULL, *out_path = NULL;
	const char *in_path = "-";
	size_t in_len = 16 * 1024 * 1024;
	uint8_t *in_buf;
	FILE *out_fp = stdout;
	int rc;

	getopt32(argv, "I:O:o:qf", &in_fmt, &out_fmt, &out_path);
	argv += optind;
	if (argv[0])
		in_path = argv[0];

	in_buf = xmalloc_open_read_close(in_path, &in_len);
	if (!in_buf)
		bb_perror_msg_and_die("cannot read %s", in_path);

	if (!in_fmt) {
		in_fmt = (in_len >= 4 && dtc_be32(in_buf) == FDT_MAGIC) ? "dtb" : "dts";
	}
	if (!out_fmt) {
		out_fmt = (strcmp(in_fmt, "dtb") == 0) ? "dts" : "dtb";
	}

	if (out_path && strcmp(out_path, "-") != 0)
		out_fp = xfopen_for_write(out_path);

	if (strcmp(in_fmt, "dtb") == 0 && strcmp(out_fmt, "dts") == 0)
		rc = dtc_dtb_to_dts(in_buf, in_len, out_fp);
	else if (strcmp(in_fmt, "dts") == 0 && strcmp(out_fmt, "dtb") == 0)
		rc = dtc_dts_to_dtb((const char *)in_buf, in_len, out_fp);
	else
		bb_error_msg_and_die("unsupported conversion: %s -> %s", in_fmt, out_fmt);

	if (out_fp != stdout)
		fclose(out_fp);
	free(in_buf);
	return rc;
}