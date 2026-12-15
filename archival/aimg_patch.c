/* vi: set sw=4 ts=4: */
/*
 * aimg_patch.c — Direct Kernel Security & Module Vermagic Patching Engine
 *
 * Implements direct kernel security neutralization (CONFIG_MODULE_SIG_FORCE,
 * KCFI, Forward-Edge CFI, SELinux permissive, Samsung RKP) and module vermagic /
 * ELF relocation patchers for aimg (Android Image Tool).
 *
 * Included directly into archival/aimg.c translation unit.
 * Conforms to Linux Kernel Coding Style & ISO C99/C11 standards.
 */

/* =========================================================================
 * 10. Direct Kernel Security & Manipulation Engine
 * ========================================================================= */

static inline uint32_t arm64_read_u32(const uint8_t *buf, size_t off) {
	return (uint32_t)buf[off] |
	       ((uint32_t)buf[off + 1] << 8) |
	       ((uint32_t)buf[off + 2] << 16) |
	       ((uint32_t)buf[off + 3] << 24);
}

static inline void arm64_write_u32(uint8_t *buf, size_t off, uint32_t val) {
	buf[off]     = (uint8_t)(val & 0xff);
	buf[off + 1] = (uint8_t)((val >> 8) & 0xff);
	buf[off + 2] = (uint8_t)((val >> 16) & 0xff);
	buf[off + 3] = (uint8_t)((val >> 24) & 0xff);
}

static inline uint16_t arm64_read_u16(const uint8_t *buf, size_t off) {
	return (uint16_t)buf[off] | ((uint16_t)buf[off + 1] << 8);
}

static inline uint64_t arm64_read_u64(const uint8_t *buf, size_t off) {
	return (uint64_t)arm64_read_u32(buf, off) |
	       ((uint64_t)arm64_read_u32(buf, off + 4) << 32);
}

static size_t kimg_va_limit(const uint8_t *buf, size_t size) {
	size_t limit = size + (16 * 1024 * 1024);

	if (buf && size >= sizeof(arm64_image_header_t)) {
		const arm64_image_header_t *hdr = (const arm64_image_header_t *)buf;
		if (hdr->magic == ARM64_IMAGE_MAGIC &&
		    hdr->image_size >= size && hdr->image_size <= (256ULL * 1024 * 1024)) {
			limit = (size_t)hdr->image_size;
		}
	}
	return limit;
}

static inline int64_t arm64_decode_adrp_imm(uint32_t adrp_insn) {
	int64_t immlo = (int64_t)((adrp_insn >> 29) & 0x3U);
	int64_t immhi = (int64_t)((adrp_insn >> 5) & 0x7ffffU);
	int64_t imm = (immhi << 2) | immlo;
	if (imm & (1LL << 20))
		imm -= (1LL << 21);
	return imm;
}

static inline bool arm64_decode_adrp(uint32_t insn, uint64_t pc, int *rd, uint64_t *page_addr) {
	if ((insn & ARM64_ADRP_MASK) != ARM64_ADRP_VAL)
		return false;

	if (rd) *rd = (int)(insn & 0x1fU);

	if (page_addr) {
		int64_t imm = arm64_decode_adrp_imm(insn);
		*page_addr = (pc & ~0xfffULL) + (uint64_t)(imm << 12);
	}
	return true;
}

static inline bool arm64_decode_ldr_imm(uint32_t insn, int *rt, int *rn,
                                        int32_t *offset, int *size, bool *is_signed) {
	uint32_t u_cls = insn & 0x3fc00000U;
	uint32_t s_cls;

	if (u_cls == 0x39400000U || u_cls == 0x39800000U) {
		int sz = 1 << ((insn >> 30) & 0x3);
		if (rt) *rt = (int)(insn & 0x1fU);
		if (rn) *rn = (int)((insn >> 5) & 0x1fU);
		if (offset) *offset = (int32_t)(((insn >> 10) & 0xfffU) * sz);
		if (size) *size = sz;
		if (is_signed) *is_signed = (u_cls == 0x39800000U);
		return true;
	}

	s_cls = insn & 0x3fe00c00U;
	if (s_cls == 0x38400000U || s_cls == 0x38800000U) {
		int sz = 1 << ((insn >> 30) & 0x3);
		int32_t simm9 = (int32_t)((insn >> 12) & 0x1ffU);
		if (simm9 & 0x100U)
			simm9 |= ~0x1ff;
		if (rt) *rt = (int)(insn & 0x1fU);
		if (rn) *rn = (int)((insn >> 5) & 0x1fU);
		if (offset) *offset = simm9;
		if (size) *size = sz;
		if (is_signed) *is_signed = (s_cls == 0x38800000U);
		return true;
	}

	return false;
}

static inline bool arm64_decode_str_imm(uint32_t insn, int *rt, int *rn,
                                        int32_t *offset, int *size) {
	if ((insn & 0x3fc00000U) == 0x39000000U) {
		int sz = 1 << ((insn >> 30) & 0x3);
		if (rt) *rt = (int)(insn & 0x1fU);
		if (rn) *rn = (int)((insn >> 5) & 0x1fU);
		if (offset) *offset = (int32_t)(((insn >> 10) & 0xfffU) * sz);
		if (size) *size = sz;
		return true;
	}
	return false;
}

static inline bool arm64_decode_cbz(uint32_t insn, uint64_t pc, int *rt,
                                    bool *is_cbnz, bool *is_64bit, uint64_t *target) {
	if ((insn & 0x7e000000U) != 0x34000000U)
		return false;

	if (rt) *rt = (int)(insn & 0x1fU);
	if (is_cbnz) *is_cbnz = ((insn & (1U << 24)) != 0);
	if (is_64bit) *is_64bit = ((insn & (1U << 31)) != 0);

	if (target) {
		int64_t imm19 = (int64_t)((insn >> 5) & 0x7ffffU);
		if (imm19 & (1LL << 18))
			imm19 -= (1LL << 19);
		*target = pc + (uint64_t)(imm19 << 2);
	}
	return true;
}

static inline bool arm64_decode_b_bl(uint32_t insn, uint64_t pc, bool *is_bl, uint64_t *target) {
	if ((insn & 0x7c000000U) != 0x14000000U)
		return false;

	if (is_bl) *is_bl = ((insn & 0x80000000U) != 0);

	if (target) {
		int64_t imm26 = (int64_t)(insn & 0x03ffffffU);
		if (imm26 & (1LL << 25))
			imm26 -= (1LL << 26);
		*target = pc + (uint64_t)(imm26 << 2);
	}
	return true;
}

static inline bool arm64_decode_blr(uint32_t insn, int *rn) {
	if ((insn & 0xfffffc1fU) == 0xd63f0000U) {
		if (rn) *rn = (int)((insn >> 5) & 0x1fU);
		return true;
	}
	return false;
}

static inline bool arm64_decode_blr_auth(uint32_t insn, int *rn, bool *use_b_key, bool *use_zero) {
	if ((insn & 0xffff0800U) == 0xd73f0800U) {
		if (rn) *rn = (int)((insn >> 5) & 0x1fU);
		if (use_b_key) *use_b_key = ((insn >> 10) & 1) != 0;
		if (use_zero) *use_zero = (insn & 0x1fU) == 31;
		return true;
	}
	return false;
}

static inline bool arm64_decode_mov_wide(uint32_t insn, int *rd, uint16_t *imm16,
                                         int *shift, int *opcode) {
	if ((insn & 0x1f800000U) != 0x12800000U)
		return false;

	if (rd) *rd = (int)(insn & 0x1fU);
	if (imm16) *imm16 = (uint16_t)((insn >> 5) & 0xffffU);
	if (shift) *shift = (int)(((insn >> 21) & 0x3U) * 16);
	if (opcode) *opcode = (int)((insn >> 29) & 0x3U);
	return true;
}

static inline bool arm64_decode_add_sub_imm(uint32_t insn, int *rd, int *rn,
                                            uint32_t *imm, bool *is_sub, bool *is_64bit) {
	if ((insn & 0x1f000000U) != 0x11000000U)
		return false;

	if (rd) *rd = (int)(insn & 0x1fU);
	if (rn) *rn = (int)((insn >> 5) & 0x1fU);
	if (is_sub) *is_sub = ((insn & (1U << 30)) != 0);
	if (is_64bit) *is_64bit = ((insn & (1U << 31)) != 0);

	if (imm) {
		uint32_t val = (insn >> 10) & 0xfffU;
		if (insn & (1U << 22))
			val <<= 12;
		*imm = val;
	}
	return true;
}

static inline bool arm64_decode_tbz(uint32_t insn, uint64_t pc, int *rt,
                                    int *bit_pos, bool *is_tbnz, uint64_t *target) {
	if ((insn & 0x7e000000U) != 0x36000000U)
		return false;

	if (rt) *rt = (int)(insn & 0x1fU);
	if (is_tbnz) *is_tbnz = ((insn & (1U << 24)) != 0);

	if (bit_pos) {
		uint32_t b5 = (insn >> 31) & 0x1U;
		uint32_t b40 = (insn >> 19) & 0x1fU;
		*bit_pos = (int)((b5 << 5) | b40);
	}

	if (target) {
		int64_t imm14 = (int64_t)((insn >> 5) & 0x3fffU);
		if (imm14 & (1LL << 13))
			imm14 -= (1LL << 14);
		*target = pc + (uint64_t)(imm14 << 2);
	}
	return true;
}

static inline bool arm64_decode_ldp_stp(uint32_t insn, int *rt, int *rt2, int *rn,
                                        int32_t *offset, bool *is_load, bool *is_64bit) {
	bool sf;

	if ((insn & 0x3a000000U) != 0x28000000U)
		return false;

	if (rt) *rt = (int)(insn & 0x1fU);
	if (rn) *rn = (int)((insn >> 5) & 0x1fU);
	if (rt2) *rt2 = (int)((insn >> 10) & 0x1fU);
	if (is_load) *is_load = ((insn & (1U << 22)) != 0);

	sf = ((insn & (1U << 31)) != 0);
	if (is_64bit) *is_64bit = sf;

	if (offset) {
		int scale = sf ? 8 : 4;
		int32_t imm7 = (int32_t)((insn >> 15) & 0x7fU);
		if (imm7 & 0x40)
			imm7 |= ~0x7f;
		*offset = imm7 * scale;
	}
	return true;
}

static inline bool arm64_decode_ret(uint32_t insn, int *rn, bool *is_auth) {
	if ((insn & 0xfffffc1fU) == 0xd65f0000U) {
		if (rn) *rn = (int)((insn >> 5) & 0x1fU);
		if (is_auth) *is_auth = false;
		return true;
	}
	if ((insn & 0xfffffbffU) == 0xd65f0bffU) {
		if (rn) *rn = 30; /* LR */
		if (is_auth) *is_auth = true;
		return true;
	}
	return false;
}

static inline bool arm64_decode_pac_bti(uint32_t insn, bool *is_pac, bool *is_bti) {
	if ((insn & 0xfffff01fU) == 0xd503201fU) {
		uint32_t crm_op2 = (insn >> 5) & 0x7fU;
		if (crm_op2 == 0x19 || crm_op2 == 0x1b || crm_op2 == 0x07) {
			if (is_pac) *is_pac = true;
			if (is_bti) *is_bti = false;
			return true;
		}
		if (crm_op2 == 0x22 || crm_op2 == 0x24 || crm_op2 == 0x26) {
			if (is_pac) *is_pac = false;
			if (is_bti) *is_bti = true;
			return true;
		}
	}
	return false;
}

static inline bool arm64_decode_mrs_sp_el0(uint32_t insn, int *rt) {
	if ((insn & 0xffffffe0U) == 0xd5384100U) {
		if (rt) *rt = (int)(insn & 0x1fU);
		return true;
	}
	return false;
}

static inline uint64_t arm64_peel_branch(const uint8_t *data, size_t size, uint64_t pc, int max_depth) {
	uint64_t cur = pc;
	int d;
	bool is_bl;
	uint64_t branch_target;

	for (d = 0; d < max_depth && cur + 4 <= size; d++) {
		uint32_t insn = *(const uint32_t *)(data + cur);
		bool is_pac = false, is_bti = false;
		if (arm64_decode_pac_bti(insn, &is_pac, &is_bti)) {
			cur += 4;
			continue;
		}
		is_bl = false;
		branch_target = 0;
		if (arm64_decode_b_bl(insn, cur, &is_bl, &branch_target) && !is_bl) {
			if (branch_target + 4 <= size && branch_target != cur) {
				cur = branch_target;
				continue;
			}
		}
		break;
	}
	return cur;
}

static inline bool arm64_decode_adr(uint32_t insn, uint64_t pc, int *rd, uint64_t *target_addr) {
	if ((insn & 0x9f000000U) != 0x10000000U)
		return false;

	if (rd) *rd = (int)(insn & 0x1fU);

	if (target_addr) {
		int64_t immlo = (int64_t)((insn >> 29) & 0x3U);
		int64_t immhi = (int64_t)((insn >> 5) & 0x7ffffU);
		int64_t imm = (immhi << 2) | immlo;
		if (imm & (1LL << 20))
			imm -= (1LL << 21);
		*target_addr = pc + (uint64_t)imm;
	}
	return true;
}

static inline bool arm64_decode_brk(uint32_t insn, uint16_t *imm16) {
	if ((insn & 0xffe0001fU) == 0xd4200000U) {
		if (imm16) *imm16 = (uint16_t)((insn >> 5) & 0xffffU);
		return true;
	}
	return false;
}

static inline bool arm64_decode_sysreg_mrs_msr(uint32_t insn, bool *is_mrs, int *rt, uint16_t *sysreg_id) {
	if ((insn & 0xffd00000U) != 0xd5100000U)
		return false;

	if (is_mrs) *is_mrs = ((insn & 0x00200000U) != 0);
	if (rt) *rt = (int)(insn & 0x1fU);
	if (sysreg_id) *sysreg_id = (uint16_t)((insn >> 5) & 0xffffU);
	return true;
}

static inline bool arm64_decode_uaccess(uint32_t insn, bool *is_load, int *rt, int *rn,
                                        int32_t *offset, int *size) {
	uint32_t cls = insn & 0x3fc00c00U;
	int sz;

	if (cls != 0x38400800U && cls != 0x38000800U)
		return false;

	if (is_load) *is_load = (cls == 0x38400800U);
	if (rt) *rt = (int)(insn & 0x1fU);
	if (rn) *rn = (int)((insn >> 5) & 0x1fU);

	sz = 1 << ((insn >> 30) & 0x3);
	if (size) *size = sz;

	if (offset) {
		int32_t simm9 = (int32_t)((insn >> 12) & 0x1ffU);
		if (simm9 & 0x100)
			simm9 |= ~0x1ff;
		*offset = simm9;
	}
	return true;
}

static inline bool arm64_decode_b_cond(uint32_t insn, uint64_t pc, int *cond, uint64_t *target) {
	if ((insn & 0xff000010U) != 0x54000000U)
		return false;

	if (cond) *cond = (int)(insn & 0x0fU);

	if (target) {
		int64_t imm19 = (int64_t)((insn >> 5) & 0x7ffffU);
		if (imm19 & (1LL << 18))
			imm19 -= (1LL << 19);
		*target = pc + (uint64_t)(imm19 << 2);
	}
	return true;
}

static inline bool arm64_decode_cmp_imm(uint32_t insn, int *rn, uint32_t *imm, bool *is_64bit) {
	if ((insn & 0x3f80001fU) != 0x3100001fU)
		return false;

	if (is_64bit) *is_64bit = ((insn & (1U << 31)) != 0);
	if (rn) *rn = (int)((insn >> 5) & 0x1fU);

	if (imm) {
		uint32_t shift = (insn >> 22) & 1U;
		uint32_t imm12 = (insn >> 10) & 0xfffU;
		*imm = imm12 << (shift ? 12 : 0);
	}
	return true;
}

/**
 * kroot_elf_locate_kernel_payload - Dynamically locate uncompressed ARM64 kernel within a buffer
 */
static int kroot_elf_locate_kernel_payload(const uint8_t *buf, size_t buf_size,
                                           const uint8_t **out_payload, size_t *out_payload_size) {
	const arm64_image_header_t *arm64_hdr;
	size_t scan_limit;
	size_t off;

	if (!buf || buf_size < sizeof(arm64_image_header_t) || !out_payload || !out_payload_size)
		return -EINVAL;

	/* 1. Direct ARM64 kernel Image detection */
	arm64_hdr = (const arm64_image_header_t *)buf;
	if (arm64_hdr->magic == ARM64_IMAGE_MAGIC) {
		*out_payload = buf;
		*out_payload_size = (arm64_hdr->image_size > 0 && arm64_hdr->image_size <= buf_size) ?
			(size_t)arm64_hdr->image_size : buf_size;
		return 0;
	}

	/* 2. Android boot.img header detection (v0 - v4) */
	if (buf_size >= sizeof(struct boot_img_hdr_v0) && memcmp(buf, BOOT_MAGIC, BOOT_MAGIC_SIZE) == 0) {
		const struct boot_img_hdr_v0 *v0 = (const struct boot_img_hdr_v0 *)buf;
		size_t k_off = 0;
		size_t k_sz = 0;

		if (v0->header_version >= 3) {
			const struct boot_img_hdr_v3 *v3 = (const struct boot_img_hdr_v3 *)buf;
			k_off = 4096;
			k_sz = v3->kernel_size;
		} else {
			size_t page_sz = (v0->page_size >= 2048 && (v0->page_size & (v0->page_size - 1)) == 0) ?
				v0->page_size : 2048;
			k_off = page_sz;
			k_sz = v0->kernel_size;
		}

		if (k_off < buf_size) {
			const uint8_t *k_start = buf + k_off;
			size_t max_avail = buf_size - k_off;
			size_t actual_sz = (k_sz > 0 && k_sz <= max_avail) ? k_sz : max_avail;

			if (actual_sz >= sizeof(arm64_image_header_t)) {
				const arm64_image_header_t *inner_hdr = (const arm64_image_header_t *)k_start;
				if (inner_hdr->magic == ARM64_IMAGE_MAGIC) {
					*out_payload = k_start;
					*out_payload_size = (inner_hdr->image_size > 0 && inner_hdr->image_size <= actual_sz) ?
						(size_t)inner_hdr->image_size : actual_sz;
					return 0;
				}
			}

			*out_payload = k_start;
			*out_payload_size = actual_sz;
			return 0;
		}
	}

	/* 3. Dynamic scan: search for canonical ARM64 Image magic on 64-byte aligned boundaries */
	scan_limit = (buf_size > 64 * 1024 * 1024) ? (64 * 1024 * 1024) : buf_size;
	for (off = 0; off + sizeof(arm64_image_header_t) <= scan_limit; off += 64) {
		const arm64_image_header_t *cand = (const arm64_image_header_t *)(buf + off);
		if (cand->magic == ARM64_IMAGE_MAGIC && cand->image_size > 0 && off + cand->image_size <= buf_size) {
			*out_payload = buf + off;
			*out_payload_size = (size_t)cand->image_size;
			return 0;
		}
	}

	*out_payload = buf;
	*out_payload_size = buf_size;
	return 0;
}

/*
 * Translate an Elf64_Sym into a bounds-checked file offset inside ctx->buf.
 * Handles both ET_REL section-relative values and ET_EXEC/ET_DYN virtual addresses.
 */
static int elf64_sym_file_offset(const struct elf64_ctx *ctx, const Elf64_Sym *sym,
                                 size_t min_bytes, bool allow_nobits,
                                 size_t *out_off, bool *out_is_nobits) {
	const Elf64_Shdr *sh;
	uint64_t sec_off;
	uint64_t file_off;

	if (out_is_nobits) *out_is_nobits = false;
	if (!ctx || !sym || sym->st_shndx == SHN_UNDEF || sym->st_shndx >= ctx->shnum)
		return -1;

	sh = &ctx->shdrs[sym->st_shndx];
	if (sh->sh_type == SHT_NOBITS) {
		if (!allow_nobits)
			return -1;
		if (out_is_nobits) *out_is_nobits = true;
		if (out_off) *out_off = 0;
		return 0;
	}

	if (ctx->ehdr->e_type == ET_REL) {
		sec_off = sym->st_value;
	} else {
		if (sym->st_value < sh->sh_addr)
			return -1;
		sec_off = sym->st_value - sh->sh_addr;
	}

	if (sec_off > sh->sh_size || (uint64_t)min_bytes > sh->sh_size - sec_off)
		return -1;
	if (sh->sh_offset > ctx->size || sec_off > ctx->size - sh->sh_offset)
		return -1;

	file_off = sh->sh_offset + sec_off;
	if ((uint64_t)min_bytes > ctx->size - file_off)
		return -1;

	if (out_off) *out_off = (size_t)file_off;
	return 0;
}

/*
 * Open an ELF64 little-endian context that contains a valid SHT_SYMTAB.
 * Returns false (and cleans up ctx) if buffer is not an ELF64 with symbols.
 */
static bool elf64_open_symtab_ctx(const uint8_t *buf, size_t size, struct elf64_ctx *ctx) {
	Elf64_Shdr *symtab = NULL;

	if (!buf || !ctx || size < sizeof(Elf64_Ehdr))
		return false;
	if (memcmp(buf, ELFMAG, SELFMAG) != 0 || buf[EI_CLASS] != ELFCLASS64)
		return false;
	if (!elf64_init_ctx(ctx, (uint8_t *)buf, size, size, false))
		return false;
	if (ctx->ehdr->e_ident[EI_DATA] != ELFDATA2LSB ||
	    elf64_find_section_by_type(ctx, SHT_SYMTAB, &symtab, NULL) != 0) {
		elf64_free_ctx(ctx);
		return false;
	}
	return true;
}

static size_t arm64_skip_bti_prefix(const uint8_t *buf, size_t size, size_t off, size_t max_len) {
	uint32_t insn;
	bool is_pac = false;
	bool is_bti = false;

	if (!buf || off + 4 > size)
		return off;
	if (max_len > 0 && max_len < 12)
		return off;

	insn = arm64_read_u32(buf, off);
	if (arm64_decode_pac_bti(insn, &is_pac, &is_bti) && is_bti)
		return off + 4;
	return off;
}

static bool arm64_is_ret_zero_fn(const uint8_t *buf, size_t size, size_t fn_off) {
	size_t p;
	uint32_t i0, i1;

	if (!buf || fn_off + 8 > size)
		return false;

	p = arm64_skip_bti_prefix(buf, size, fn_off, 0);
	if (p + 8 > size)
		return false;

	i0 = arm64_read_u32(buf, p);
	i1 = arm64_read_u32(buf, p + 4);
	return ((i0 == ARM64_MOV_W0_WZR_OPCODE || i0 == 0x52800000U) && i1 == ARM64_RET_OPCODE);
}

static bool arm64_is_ret_one_fn(const uint8_t *buf, size_t size, size_t fn_off) {
	size_t p;
	uint32_t i0, i1;

	if (!buf || fn_off + 8 > size)
		return false;

	p = arm64_skip_bti_prefix(buf, size, fn_off, 0);
	if (p + 8 > size)
		return false;

	i0 = arm64_read_u32(buf, p);
	i1 = arm64_read_u32(buf, p + 4);
	return ((i0 == 0x52800020U || i0 == 0x320003e0U) && i1 == ARM64_RET_OPCODE);
}

static bool arm64_patch_ret_zero_fn(uint8_t *buf, size_t size, size_t fn_off,
                                    size_t max_len, bool *out_changed) {
	size_t p;

	if (out_changed) *out_changed = false;
	if (!buf || fn_off + 8 > size)
		return false;
	if (max_len > 0 && max_len < 8)
		return false;

	if (arm64_is_ret_zero_fn(buf, size, fn_off))
		return true;

	p = arm64_skip_bti_prefix(buf, size, fn_off, max_len);
	if (p + 8 > size || (max_len > 0 && (p - fn_off) + 8 > max_len))
		p = fn_off;

	arm64_write_u32(buf, p, ARM64_MOV_W0_WZR_OPCODE);
	arm64_write_u32(buf, p + 4, ARM64_RET_OPCODE);
	if (out_changed) *out_changed = true;
	return true;
}

static bool arm64_patch_void_ret_fn(uint8_t *buf, size_t size, size_t fn_off,
                                    size_t max_len, bool *out_changed) {
	size_t p;

	if (out_changed) *out_changed = false;
	if (!buf || fn_off + 4 > size)
		return false;
	if (max_len > 0 && max_len < 4)
		return false;

	p = arm64_skip_bti_prefix(buf, size, fn_off, (max_len > 0 && max_len < 8) ? max_len : 0);
	if (p + 4 > size || (max_len > 0 && (p - fn_off) + 4 > max_len))
		p = fn_off;

	if (arm64_read_u32(buf, p) == ARM64_RET_OPCODE)
		return true;

	arm64_write_u32(buf, p, ARM64_RET_OPCODE);
	if (out_changed) *out_changed = true;
	return true;
}

static bool arm64_patch_ret_one_fn(uint8_t *buf, size_t size, size_t fn_off,
                                   size_t max_len, bool *out_changed) {
	size_t p;

	if (out_changed) *out_changed = false;
	if (!buf || fn_off + 8 > size)
		return false;
	if (max_len > 0 && max_len < 8)
		return false;

	if (arm64_is_ret_one_fn(buf, size, fn_off))
		return true;

	p = arm64_skip_bti_prefix(buf, size, fn_off, max_len);
	if (p + 8 > size || (max_len > 0 && (p - fn_off) + 8 > max_len))
		p = fn_off;

	arm64_write_u32(buf, p, 0x52800020U); /* MOV w0, #1 */
	arm64_write_u32(buf, p + 4, ARM64_RET_OPCODE);
	if (out_changed) *out_changed = true;
	return true;
}

static bool arm64_is_void_ret_fn(const uint8_t *buf, size_t size, size_t fn_off) {
	size_t p;

	if (!buf || fn_off + 4 > size)
		return false;
	p = arm64_skip_bti_prefix(buf, size, fn_off, 0);
	if (p + 4 > size)
		return false;
	return (arm64_read_u32(buf, p) == ARM64_RET_OPCODE);
}

/*
 * Clear a scalar/boolean ELF64 symbol in .data/.rodata (or recognize .bss SHT_NOBITS).
 * Returns 1 if cleared, 0 if already zero/.bss, -1 if not found or out of bounds.
 */
static int elf64_clear_scalar_sym(struct elf64_ctx *ctx, const char *name,
                                  size_t max_bytes, bool *out_found) {
	Elf64_Sym sym;
	size_t var_off = 0;
	bool is_nobits = false;
	size_t clear_len;

	if (out_found) *out_found = false;
	if (elf64_find_symbol(ctx, name, &sym, NULL) != 0)
		return -1;

	clear_len = (sym.st_size >= 1 && sym.st_size <= max_bytes) ? (size_t)sym.st_size : 1;
	if (elf64_sym_file_offset(ctx, &sym, clear_len, true, &var_off, &is_nobits) != 0)
		return -1;

	if (out_found) *out_found = true;
	if (is_nobits) {
		fprintf(stderr, "[*] [ELF] Symbol '%s' resides in SHT_NOBITS (.bss); initial value is 0\n", name);
		return 0;
	}

	{
		size_t k;
		bool non_zero = false;
		for (k = 0; k < clear_len; k++) {
			if (ctx->buf[var_off + k] != 0) {
				non_zero = true;
				break;
			}
		}
		if (non_zero) {
			uint8_t old_b = ctx->buf[var_off];
			memset(ctx->buf + var_off, 0, clear_len);
			fprintf(stderr, "[+] [ELF] Cleared '%s' @ file 0x%08zX (%zu B): 0x%02X -> 0x00\n",
			        name, var_off, clear_len, old_b);
			return 1;
		}
		fprintf(stderr, "[*] [ELF] Symbol '%s' @ file 0x%08zX is already 0x00\n", name, var_off);
		return 0;
	}
}

static bool kimg_is_valid_ksym_name(const uint8_t *buf, size_t size, size_t off) {
	size_t n = 0;
	unsigned char c;

	if (!buf || off >= size)
		return false;

	c = buf[off];
	if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'))
		return false;

	while (off + n < size && n < 128) {
		c = buf[off + n];
		if (c == '\0')
			return (n >= 2);
		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		      (c >= '0' && c <= '9') || c == '_' || c == '.'))
			return false;
		n++;
	}
	return false;
}

/*
 * Locate an exported kernel symbol inside a raw ARM64 kernel Image via __ksymtab.
 * Supports both 64-bit struct kernel_symbol { u64 value; u64 name; } (Linux <= 4.19)
 * and 32-bit PREL32 struct kernel_symbol { s32 value_off; s32 name_off; [s32 ns_off]; }.
 */
static int kimg_find_ksymtab_symbol(const uint8_t *buf, size_t size,
                                    const char *sym_name, size_t *out_val_off) {
	size_t slen;
	size_t s_off;
	size_t va_limit;

	if (!buf || !sym_name || !out_val_off || size < 64)
		return -1;

	va_limit = kimg_va_limit(buf, size);

	slen = strlen(sym_name);
	if (slen == 0 || slen + 1 > size)
		return -1;

	for (s_off = 0; s_off + slen + 1 <= size; s_off++) {
		size_t p;

		if (buf[s_off] != (uint8_t)sym_name[0])
			continue;
		if (s_off > 0 && buf[s_off - 1] != '\0')
			continue;
		if (memcmp(buf + s_off, sym_name, slen + 1) != 0)
			continue;

		/* 1. 64-bit struct kernel_symbol { uint64_t value; uint64_t name; } */
		for (p = 0; p + 16 <= size; p += 8) {
			uint64_t name_va = arm64_read_u64(buf, p + 8);
			uint64_t val_va;
			uint64_t kbase;
			bool neighbor_ok = false;

			if ((name_va >> 48) < 0xffffULL || name_va < (uint64_t)s_off)
				continue;
			kbase = name_va - (uint64_t)s_off;
			if ((kbase & 0xfffULL) != 0)
				continue;

			val_va = arm64_read_u64(buf, p);
			if (val_va < kbase || val_va - kbase >= va_limit)
				continue;

			if (p >= 16) {
				uint64_t pv = arm64_read_u64(buf, p - 16);
				uint64_t pn = arm64_read_u64(buf, p - 8);
				if (pv >= kbase && pv - kbase < va_limit &&
				    pn >= kbase && pn - kbase < size &&
				    kimg_is_valid_ksym_name(buf, size, (size_t)(pn - kbase))) {
					neighbor_ok = true;
				}
			}
			if (!neighbor_ok && p + 32 <= size) {
				uint64_t nv = arm64_read_u64(buf, p + 16);
				uint64_t nn = arm64_read_u64(buf, p + 24);
				if (nv >= kbase && nv - kbase < va_limit &&
				    nn >= kbase && nn - kbase < size &&
				    kimg_is_valid_ksym_name(buf, size, (size_t)(nn - kbase))) {
					neighbor_ok = true;
				}
			}
			if (neighbor_ok) {
				*out_val_off = (size_t)(val_va - kbase);
				return 0;
			}
		}

		/* 2. 32-bit PREL32 struct kernel_symbol (8-byte or 12-byte with namespace_offset) */
		for (p = 0; p + 8 <= size; p += 4) {
			int32_t name_rel = (int32_t)arm64_read_u32(buf, p + 4);
			int32_t val_rel;
			int64_t name_tgt = (int64_t)(p + 4) + (int64_t)name_rel;
			int64_t val_tgt;
			size_t strides[2];
			int si;

			if (name_tgt != (int64_t)s_off)
				continue;

			val_rel = (int32_t)arm64_read_u32(buf, p);
			val_tgt = (int64_t)p + (int64_t)val_rel;
			if (val_tgt < 0 || (uint64_t)val_tgt >= va_limit)
				continue;

			strides[0] = 8;
			strides[1] = 12;
			for (si = 0; si < 2; si++) {
				size_t stride = strides[si];
				bool neighbor_ok = false;

				if (p >= stride) {
					int32_t pv = (int32_t)arm64_read_u32(buf, p - stride);
					int32_t pn = (int32_t)arm64_read_u32(buf, p - stride + 4);
					int64_t pt = (int64_t)(p - stride) + (int64_t)pv;
					int64_t nt = (int64_t)(p - stride + 4) + (int64_t)pn;
					if (pt >= 0 && (uint64_t)pt < va_limit &&
					    nt >= 0 && (uint64_t)nt < size &&
					    kimg_is_valid_ksym_name(buf, size, (size_t)nt)) {
						neighbor_ok = true;
					}
				}
				if (!neighbor_ok && p + stride + 8 <= size) {
					int32_t nv = (int32_t)arm64_read_u32(buf, p + stride);
					int32_t nn = (int32_t)arm64_read_u32(buf, p + stride + 4);
					int64_t pt = (int64_t)(p + stride) + (int64_t)nv;
					int64_t nt = (int64_t)(p + stride + 4) + (int64_t)nn;
					if (pt >= 0 && (uint64_t)pt < va_limit &&
					    nt >= 0 && (uint64_t)nt < size &&
					    kimg_is_valid_ksym_name(buf, size, (size_t)nt)) {
						neighbor_ok = true;
					}
				}
				if (neighbor_ok) {
					*out_val_off = (size_t)val_tgt;
					return 0;
				}
			}
		}
	}

	return -1;
}

/* =========================================================================
 * Embedded Raw ARM64 Image kallsyms + Pure-Silicon .rodata XREF Engine
 * ========================================================================= */

struct kimg_kallsyms {
	const uint8_t *buf;
	size_t size;
	size_t va_limit;
	size_t token_table_off;
	size_t token_index_off;
	size_t names_off;
	size_t names_end;
	size_t num_syms;
	size_t table_off;
	bool is_relative;
	bool is_pc_relative;
	uint64_t rel_base;
	uint64_t kbase;
	const char *abi_desc;
	bool initialized;
};

static inline size_t kimg_align_up(size_t val, size_t align) {
	if (!align || (align & (align - 1U)) != 0U)
		return 0;
	if (val > SIZE_MAX - (align - 1U))
		return 0;
	return (val + align - 1U) & ~(align - 1U);
}

static bool kimg_ks_name_matches(const char *sym_name, const char *target) {
	size_t tlen;
	char suffix;

	if (!sym_name || !target)
		return false;
	if (strcmp(sym_name, target) == 0)
		return true;

	tlen = strlen(target);
	if (tlen == 0 || strncmp(sym_name, target, tlen) != 0)
		return false;

	/* Match Clang ThinLTO ($hash) or FullLTO (.llvm.hash), skip CFI jump tables */
	suffix = sym_name[tlen];
	if (suffix == '$')
		return true;
	if (strncmp(sym_name + tlen, ".llvm.", 6) == 0)
		return true;
	return false;
}

/* Decompress one compressed entry from kallsyms_names within [off, bound_end). */
static bool kimg_ks_expand_name(const uint8_t *buf, size_t bound_end,
                                size_t token_table_off, size_t token_index_off,
                                size_t off, size_t *out_next_off,
                                char *result, size_t maxlen, char *out_type) {
	size_t len, hdr_len = 1;
	size_t p, remain;
	bool skipped_first = false;
	char *dst = result;

	if (!buf || off >= bound_end)
		return false;

	len = buf[off];
	if (len & 0x80U) {
		if (off + 2 > bound_end)
			return false;
		len = (len & 0x7fU) | ((size_t)buf[off + 1] << 7);
		hdr_len = 2;
	}
	if (off + hdr_len > bound_end || len > bound_end - (off + hdr_len))
		return false;

	p = off + hdr_len;
	if (out_next_off) *out_next_off = p + len;
	if (out_type) *out_type = '\0';

	remain = (maxlen > 0) ? maxlen : 0;
	while (len > 0) {
		uint16_t tok_off = arm64_read_u16(buf, token_index_off + ((size_t)buf[p++] * 2));
		size_t t = token_table_off + tok_off;
		len--;

		while (t < token_index_off && buf[t] != '\0') {
			char ch = (char)buf[t++];
			if (!skipped_first) {
				if (out_type) *out_type = ch;
				skipped_first = true;
			} else if (dst && remain > 1) {
				*dst++ = ch;
				remain--;
			}
		}
	}
	if (dst && remain > 0)
		*dst = '\0';
	return skipped_first;
}

static bool kimg_ks_locate_token_table(const uint8_t *buf, size_t idx_off,
                                       size_t *out_tbl_off) {
	size_t cur = idx_off;
	size_t pad_zeros = 0, tok_chars = 0;
	size_t tbl_off;
	uint16_t idx255;
	int i;

	if (arm64_read_u16(buf, idx_off) != 0)
		return false;

	for (i = 0; i < 255; i++) {
		uint16_t a = arm64_read_u16(buf, idx_off + (size_t)i * 2);
		uint16_t b = arm64_read_u16(buf, idx_off + (size_t)(i + 1) * 2);
		if (b <= a || (b - a) > 64)
			return false;
	}
	idx255 = arm64_read_u16(buf, idx_off + 255 * 2);
	if (idx255 < 300 || idx255 > 8000)
		return false;

	/* Walk backward past trailing .align/.balign zero padding + token[255] */
	while (pad_zeros < 264 && cur > 0) {
		if (buf[cur - 1] != 0)
			break;
		cur--;
		pad_zeros++;
	}
	if (pad_zeros == 0 || pad_zeros >= 264 || cur == 0)
		return false;

	while (tok_chars < 64 && cur > 0) {
		uint8_t ch = buf[cur - 1];
		if (ch == 0)
			break;
		if (ch < 32 || ch > 126)
			return false;
		cur--;
		tok_chars++;
	}
	if (tok_chars == 0 || tok_chars >= 64 || cur < idx255)
		return false;

	tbl_off = cur - idx255;
	for (i = 0; i < 255; i++) {
		uint16_t c_off = arm64_read_u16(buf, idx_off + (size_t)i * 2);
		uint16_t n_off = arm64_read_u16(buf, idx_off + (size_t)(i + 1) * 2);
		size_t t = tbl_off + c_off;
		size_t t_len = 0;

		while (t + t_len < idx_off && t_len < 64 && buf[t + t_len] != '\0') {
			uint8_t ch = buf[t + t_len];
			if (ch < 32 || ch > 126)
				return false;
			t_len++;
		}
		if (t + t_len >= idx_off || buf[t + t_len] != '\0' || (uint16_t)(t_len + 1) != (n_off - c_off))
			return false;
	}

	*out_tbl_off = tbl_off;
	return true;
}

static bool kimg_ks_resolve_entry(const struct kimg_kallsyms *ks, size_t idx,
                                  uint64_t *out_va, size_t *out_off) {
	uint64_t va = 0;

	if (!ks || idx >= ks->num_syms)
		return false;

	if (ks->is_pc_relative) {
		size_t slot = ks->table_off + idx * 4;
		int32_t disp;
		int64_t tgt;
		if (slot + 4 > ks->size)
			return false;
		disp = (int32_t)arm64_read_u32(ks->buf, slot);
		tgt = (int64_t)slot + (int64_t)disp;
		if (tgt < 0 || (uint64_t)tgt >= ks->va_limit)
			return false;
		if (out_va) *out_va = ks->kbase + (uint64_t)tgt;
		if (out_off) *out_off = (size_t)tgt;
		return true;
	}

	if (ks->is_relative) {
		size_t slot = ks->table_off + idx * 4;
		uint32_t raw;
		int32_t sraw;
		if (slot + 4 > ks->size)
			return false;
		raw = arm64_read_u32(ks->buf, slot);
		sraw = (int32_t)raw;
		va = ks->rel_base + (uint64_t)raw;
		if (sraw < 0 && (ks->kbase == 0 || va < ks->kbase || va - ks->kbase >= ks->va_limit)) {
			/* Fallback for negative CONFIG_KALLSYMS_ABSOLUTE_PERCPU offsets */
			va = ks->rel_base - 1ULL - (uint64_t)(int64_t)sraw;
		}
	} else {
		size_t slot = ks->table_off + idx * 8;
		if (slot + 8 > ks->size)
			return false;
		va = arm64_read_u64(ks->buf, slot);
	}

	if ((va >> 48) < 0xffffULL)
		return false;
	if (out_va) *out_va = va;
	if (out_off) {
		uint64_t base = ks->kbase ? ks->kbase : ks->rel_base;
		if (base == 0 || va < base || va - base >= ks->va_limit)
			return false;
		*out_off = (size_t)(va - base);
	}
	return true;
}

static bool kimg_ks_validate_table(struct kimg_kallsyms *ks,
                                   size_t idx_text, size_t idx_lk, size_t idx_sp) {
	uint64_t base_va = 0, va_lk = 0, va_sp = 0, prev_va = 0;
	size_t tbl_bytes, i;

	tbl_bytes = ks->num_syms * ((ks->is_relative || ks->is_pc_relative) ? 4 : 8);
	if (ks->table_off > ks->size || tbl_bytes > ks->size - ks->table_off)
		return false;

	if (ks->is_pc_relative) {
		ks->kbase = 0xffff800080000000ULL;
		if (idx_text < ks->num_syms) {
			size_t text_off = 0;
			if (!kimg_ks_resolve_entry(ks, idx_text, NULL, &text_off) || text_off != 0)
				return false;
		}
	} else {
		if (!kimg_ks_resolve_entry(ks, 0, &prev_va, NULL))
			return false;
		for (i = 1; i < 16 && i < ks->num_syms; i++) {
			uint64_t cur = 0;
			if (!kimg_ks_resolve_entry(ks, i, &cur, NULL) || cur < prev_va || (cur - prev_va) > 0x200000ULL)
				return false;
			prev_va = cur;
		}

		if (idx_text < ks->num_syms && kimg_ks_resolve_entry(ks, idx_text, &base_va, NULL)) {
			ks->kbase = base_va;
		} else if (ks->is_relative && ks->rel_base != 0) {
			ks->kbase = ks->rel_base;
		} else {
			if (!kimg_ks_resolve_entry(ks, 0, &base_va, NULL))
				return false;
			ks->kbase = base_va & ~0xfffULL;
		}

		if (ks->is_relative && (ks->rel_base < ks->kbase || (ks->rel_base - ks->kbase) > 0x200000ULL)) {
			if (ks->kbase > ks->rel_base && (ks->kbase - ks->rel_base) > 0x200000ULL)
				return false;
		}
	}

	if (idx_lk < ks->num_syms) {
		size_t lk_off = 0;
		if (!kimg_ks_resolve_entry(ks, idx_lk, &va_lk, &lk_off) || lk_off >= ks->size || (lk_off & 3U))
			return false;
	}
	if (idx_sp < ks->num_syms) {
		size_t sp_off = 0;
		if (!kimg_ks_resolve_entry(ks, idx_sp, &va_sp, &sp_off) || sp_off >= ks->size || (sp_off & 3U))
			return false;
	}
	if (va_lk && va_sp) {
		uint64_t diff = (va_sp >= va_lk) ? (va_sp - va_lk) : (va_lk - va_sp);
		if (diff > 0x40000ULL)
			return false;
	}
	return (idx_text < ks->num_syms || idx_lk < ks->num_syms || idx_sp < ks->num_syms);
}

static bool kimg_ks_bind_layout(struct kimg_kallsyms *ks, size_t ns_off,
                                size_t idx_text, size_t idx_lk, size_t idx_sp) {
	static const size_t aligns[3] = { 256, 8, 4 };
	size_t post_ti = ks->token_index_off + 256 * 2;
	size_t s32_bytes = ks->num_syms * 4;
	size_t u64_bytes = ks->num_syms * 8;
	size_t ai;

	/* Variant 1: PRE base_relative (4.19 / 5.10 / 6.1) */
	if (s32_bytes <= ks->size) {
		for (ai = 0; ai < ARRAY_SIZE(aligns); ai++) {
			size_t al = aligns[ai];
			size_t rb_off, span;
			uint64_t rb_val;

			if (ns_off < al)
				continue;
			rb_off = ((al <= 8) ? (ns_off - 8) : (ns_off - al)) & ~(al - 1U);
			if (rb_off + 8 > ns_off)
				continue;
			rb_val = arm64_read_u64(ks->buf, rb_off);
			if ((rb_val >> 48) < 0xffffULL || (rb_val & 0xfffULL) != 0)
				continue;
			span = kimg_align_up(s32_bytes, al);
			if (span == 0 || rb_off < span)
				continue;

			ks->table_off = rb_off - span;
			ks->is_relative = true;
			ks->is_pc_relative = false;
			ks->rel_base = rb_val;
			ks->kbase = 0;
			if (kimg_ks_validate_table(ks, idx_text, idx_lk, idx_sp)) {
				ks->abi_desc = "PRE relative";
				ks->initialized = true;
				return true;
			}
		}
	}

	/* Variant 2: PRE absolute u64 addresses */
	if (u64_bytes <= ks->size) {
		for (ai = 0; ai < 2; ai++) {
			size_t span = kimg_align_up(u64_bytes, aligns[ai]);
			if (span == 0 || ns_off < span)
				continue;
			ks->table_off = ns_off - span;
			ks->is_relative = false;
			ks->is_pc_relative = false;
			ks->rel_base = 0;
			ks->kbase = 0;
			if (kimg_ks_validate_table(ks, idx_text, idx_lk, idx_sp)) {
				ks->abi_desc = "PRE absolute";
				ks->initialized = true;
				return true;
			}
		}
	}

	/* Variant 3: POST base_relative (Linux 6.6) */
	if (s32_bytes + 8 <= ks->size) {
		for (ai = 0; ai < ARRAY_SIZE(aligns); ai++) {
			size_t al = aligns[ai];
			size_t po = kimg_align_up(post_ti, al);
			size_t rb_al = (al < 8) ? 8 : al;
			size_t rb_off;
			uint64_t rb_val;

			if (po == 0 || po + s32_bytes > ks->size)
				continue;
			rb_off = kimg_align_up(po + s32_bytes, rb_al);
			if (rb_off == 0 || rb_off + 8 > ks->size)
				continue;
			rb_val = arm64_read_u64(ks->buf, rb_off);
			if ((rb_val >> 48) < 0xffffULL || (rb_val & 0xfffULL) != 0)
				continue;

			ks->table_off = po;
			ks->is_relative = true;
			ks->is_pc_relative = false;
			ks->rel_base = rb_val;
			ks->kbase = 0;
			if (kimg_ks_validate_table(ks, idx_text, idx_lk, idx_sp)) {
				ks->abi_desc = "POST relative";
				ks->initialized = true;
				return true;
			}
		}
	}

	/* Variant 4: POST absolute addresses */
	if (u64_bytes <= ks->size) {
		for (ai = 0; ai < 2; ai++) {
			size_t po = kimg_align_up(post_ti, aligns[ai]);
			if (po == 0 || po + u64_bytes > ks->size)
				continue;
			ks->table_off = po;
			ks->is_relative = false;
			ks->is_pc_relative = false;
			ks->rel_base = 0;
			ks->kbase = 0;
			if (kimg_ks_validate_table(ks, idx_text, idx_lk, idx_sp)) {
				ks->abi_desc = "POST absolute";
				ks->initialized = true;
				return true;
			}
		}
	}

	/* Variant 5: POST PC-relative s32 offsets (Linux 6.12+) */
	if (s32_bytes <= ks->size) {
		for (ai = 0; ai < 2; ai++) {
			size_t al = (ai == 0) ? 4 : 8;
			size_t po = kimg_align_up(post_ti, al);
			if (po == 0 || po + s32_bytes > ks->size)
				continue;
			ks->table_off = po;
			ks->is_relative = false;
			ks->is_pc_relative = true;
			ks->rel_base = 0;
			ks->kbase = 0;
			if (kimg_ks_validate_table(ks, idx_text, idx_lk, idx_sp)) {
				ks->abi_desc = "POST PC-relative";
				ks->initialized = true;
				return true;
			}
		}
	}

	return false;
}

static bool kimg_ks_try_bind_markers(struct kimg_kallsyms *ks) {
	static const size_t aligns[3] = { 256, 8, 4 };
	size_t min_m = (ks->token_table_off > 0x200000U) ? (ks->token_table_off - 0x200000U) : 0;
	unsigned int stride;

	for (stride = 8; stride >= 4; stride -= 4) {
		size_t m_off;

		if (ks->token_table_off < (size_t)stride * 8U)
			continue;

		m_off = (ks->token_table_off - (size_t)stride * 8U) & ~((size_t)stride - 1U);
		for (; m_off > min_m; m_off -= stride) {
			uint64_t vals[8];
			uint64_t prev = 0;
			size_t num_markers = 0, last_marker, min_syms, max_syms;
			size_t approx_ns, end_ns, ns_off;
			bool seq_ok = true;
			int k;

			for (k = 0; k < 8; k++) {
				size_t p = m_off + (size_t)k * stride;
				vals[k] = (stride == 8) ? arm64_read_u64(ks->buf, p) : arm64_read_u32(ks->buf, p);
			}
			if (vals[0] != 0)
				continue;
			for (k = 0; k < 7; k++) {
				if (vals[k + 1] <= vals[k] || (vals[k + 1] - vals[k]) < 256 || (vals[k + 1] - vals[k]) > 32768) {
					seq_ok = false;
					break;
				}
			}
			if (!seq_ok)
				continue;

			while (m_off + (num_markers + 1U) * stride <= ks->token_table_off) {
				size_t slot = m_off + num_markers * stride;
				uint64_t cur = (stride == 8) ? arm64_read_u64(ks->buf, slot) : arm64_read_u32(ks->buf, slot);
				if (num_markers > 0 && (cur <= prev || (cur - prev) < 128 || (cur - prev) > 32768))
					break;
				prev = cur;
				num_markers++;
			}
			if (num_markers < 8 || prev > m_off)
				continue;

			last_marker = (size_t)prev;
			min_syms = (num_markers - 1U) * 256U + 1U;
			max_syms = num_markers * 256U;
			end_ns = m_off - last_marker;
			approx_ns = (end_ns > 16384U) ? (end_ns - 16384U) : 0;

			for (ns_off = approx_ns & ~3U; ns_off < end_ns; ns_off += 4U) {
				int ns_width;
				for (ns_width = 8; ns_width >= 4; ns_width -= 4) {
					size_t nsyms, ai;

					if (ns_width == 8 && (ns_off & 7U))
						continue;
					if (ns_off + (size_t)ns_width > m_off)
						continue;
					nsyms = (ns_width == 8) ?
						(size_t)arm64_read_u64(ks->buf, ns_off) :
						(size_t)arm64_read_u32(ks->buf, ns_off);
					if (nsyms < min_syms || nsyms > max_syms)
						continue;

					for (ai = 0; ai < ARRAY_SIZE(aligns); ai++) {
						size_t names_off = kimg_align_up(ns_off + (size_t)ns_width, aligns[ai]);
						size_t np, next_np, s, tail_cnt;
						bool blk_ok = true;

						if (names_off == 0 || names_off >= m_off || last_marker >= m_off - names_off)
							continue;
						if (ai > 0 && names_off == kimg_align_up(ns_off + (size_t)ns_width, aligns[ai - 1]))
							continue;

						np = names_off;
						for (s = 0; s < 256; s++) {
							if (!kimg_ks_expand_name(ks->buf, m_off, ks->token_table_off,
							                         ks->token_index_off, np, &next_np,
							                         NULL, 0, NULL)) {
								blk_ok = false;
								break;
							}
							np = next_np;
						}
						if (!blk_ok || np != names_off + (size_t)vals[1])
							continue;

						np = names_off + last_marker;
						tail_cnt = nsyms - ((num_markers - 1U) * 256U);
						for (s = 0; s < tail_cnt; s++) {
							if (!kimg_ks_expand_name(ks->buf, m_off, ks->token_table_off,
							                         ks->token_index_off, np, &next_np,
							                         NULL, 0, NULL)) {
								blk_ok = false;
								break;
							}
							np = next_np;
						}
						if (!blk_ok || np > m_off || (m_off - np) > 256U)
							continue;

						/* Scan decompressed names for validation anchors */
						{
							size_t idx_text = SIZE_MAX, idx_lk = SIZE_MAX, idx_sp = SIZE_MAX;
							size_t cur_off = names_off;
							char sym_buf[128];

							for (s = 0; s < nsyms; s++) {
								if (!kimg_ks_expand_name(ks->buf, np, ks->token_table_off,
								                         ks->token_index_off, cur_off, &next_np,
								                         sym_buf, sizeof(sym_buf), NULL))
									break;
								if (idx_text == SIZE_MAX &&
								    (strcmp(sym_buf, "_text") == 0 || strcmp(sym_buf, "_head") == 0))
									idx_text = s;
								else if (strcmp(sym_buf, "kallsyms_lookup_name") == 0)
									idx_lk = s;
								else if (strcmp(sym_buf, "sprint_symbol") == 0)
									idx_sp = s;
								cur_off = next_np;
							}

							ks->names_off = names_off;
							ks->names_end = np;
							ks->num_syms = nsyms;
							if (kimg_ks_bind_layout(ks, ns_off, idx_text, idx_lk, idx_sp))
								return true;
						}
					}
				}
			}
		}
	}
	return false;
}

static bool kimg_kallsyms_init(struct kimg_kallsyms *ks, const uint8_t *buf, size_t size) {
	size_t off;

	if (!ks || !buf || size < 65536)
		return false;

	memset(ks, 0, sizeof(*ks));
	ks->buf = buf;
	ks->size = size;
	ks->va_limit = kimg_va_limit(buf, size);

	for (off = 0; off + 512 <= size; off += 2) {
		uint16_t i0, i1, i255;
		size_t tbl_off = 0;

		if (arm64_read_u16(buf, off) != 0)
			continue;
		i0 = arm64_read_u16(buf, off + 2);
		if (i0 < 2 || i0 > 64)
			continue;
		i1 = arm64_read_u16(buf, off + 4);
		if (i1 <= i0 || (i1 - i0) > 64)
			continue;
		i255 = arm64_read_u16(buf, off + 510);
		if (i255 < 300 || i255 > 8000)
			continue;

		if (!kimg_ks_locate_token_table(buf, off, &tbl_off))
			continue;

		ks->token_index_off = off;
		ks->token_table_off = tbl_off;
		if (kimg_ks_try_bind_markers(ks))
			return true;
	}
	return false;
}

/* Single-pass batch resolver across embedded kallsyms_names. */
static void kimg_kallsyms_lookup_many(const struct kimg_kallsyms *ks,
                                      const char * const *names, size_t n_names,
                                      size_t *out_offs, bool *out_found, bool *out_is_bss) {
	size_t i, cur_off, next_off, k;
	char sym_buf[192];

	for (k = 0; k < n_names; k++) {
		out_offs[k] = 0;
		out_found[k] = false;
		if (out_is_bss) out_is_bss[k] = false;
	}
	if (!ks || !ks->initialized || n_names == 0)
		return;

	cur_off = ks->names_off;
	for (i = 0; i < ks->num_syms; i++) {
		char stype = '\0';
		if (!kimg_ks_expand_name(ks->buf, ks->names_end, ks->token_table_off,
		                         ks->token_index_off, cur_off, &next_off,
		                         sym_buf, sizeof(sym_buf), &stype))
			break;

		for (k = 0; k < n_names; k++) {
			size_t resolved_off = 0;
			if (out_found[k])
				continue;
			if (!kimg_ks_name_matches(sym_buf, names[k]))
				continue;
			if (kimg_ks_resolve_entry(ks, i, NULL, &resolved_off)) {
				out_offs[k] = resolved_off;
				out_found[k] = true;
				if (out_is_bss) {
					bool is_bss = (resolved_off >= ks->size) ||
					              (stype == 'b' || stype == 'B');
					out_is_bss[k] = is_bss;
				}
			}
		}
		cur_off = next_off;
	}
}

static size_t kimg_find_string_lit(const uint8_t *buf, size_t size,
                                   const char *needle, size_t nlen) {
	size_t i;

	if (!buf || !needle || nlen == 0 || size < nlen)
		return SIZE_MAX;

	for (i = 0; i + nlen <= size; i++) {
		if (buf[i] == (uint8_t)needle[0] && memcmp(buf + i, needle, nlen) == 0)
			return i;
	}
	return SIZE_MAX;
}

/* Account for 2-byte KERN_SOH ("\001<lvl>") prefixes used by pr_info/pr_err. */
static inline size_t kimg_effective_str_off(const uint8_t *buf, size_t str_off) {
	if (str_off >= 2 && buf[str_off - 2] == 0x01 &&
	    buf[str_off - 1] >= '0' && buf[str_off - 1] <= 'z') {
		return str_off - 2;
	}
	return str_off;
}

static inline bool kimg_match_str_addr(uint64_t addr, size_t str_off, size_t eff_off) {
	return (addr == (uint64_t)str_off || addr == (uint64_t)eff_off);
}

static size_t kimg_find_fn_prologue(const uint8_t *buf, size_t size, size_t pc, size_t max_back) {
	size_t min_off = (pc > max_back) ? (pc - max_back) : 0;
	size_t cur;

	if (!buf || pc >= size)
		return 0;

	cur = pc & ~3U;
	while (cur >= min_off + 4) {
		uint32_t insn = arm64_read_u32(buf, cur);
		uint32_t prev = arm64_read_u32(buf, cur - 4);
		int rn = 0;
		bool is_auth = false, is_pac = false, is_bti = false;
		int rt = 0, rt2 = 0, sp_rn = 0;
		int32_t imm7 = 0;
		bool is_load = false, is_64 = false;

		/* Previous instruction was RET / RETAA / RETAB (possibly followed by NOP padding) */
		if (arm64_decode_ret(prev, &rn, &is_auth)) {
			size_t entry = cur;
			while (entry + 4 <= pc && arm64_read_u32(buf, entry) == ARM64_NOP_OPCODE)
				entry += 4;
			return entry;
		}
		/* Pre-indexed frame setup: STP x29, x30, [sp, #-N]! */
		if ((insn & 0xffc07fffU) == 0xa9807bfdU ||
		    (arm64_decode_ldp_stp(insn, &rt, &rt2, &sp_rn, &imm7, &is_load, &is_64) &&
		     !is_load && is_64 && sp_rn == 31 && rt == 29 && rt2 == 30 && imm7 < 0 &&
		     (insn & 0xffe00000U) == 0xa9800000U)) {
			/* Include preceding PACIASP / BTI c if present */
			if (cur >= 4 && arm64_decode_pac_bti(prev, &is_pac, &is_bti))
				return cur - 4;
			return cur;
		}
		/* BTI c / BTI jc followed by PACIASP or frame setup */
		if (arm64_decode_pac_bti(insn, &is_pac, &is_bti) && is_bti &&
		    (arm64_decode_ret(prev, &rn, &is_auth) || prev == ARM64_NOP_OPCODE ||
		     prev == 0xd4200000U || (prev & 0xffff0000U) == 0xd4200000U)) {
			return cur;
		}
		cur -= 4;
	}
	return 0;
}

static size_t kimg_find_fn_end(const uint8_t *buf, size_t size, size_t fn_off, size_t max_len) {
	size_t end_lim = (fn_off + max_len <= size) ? (fn_off + max_len) : size;
	size_t pc;

	for (pc = fn_off + 16; pc + 4 <= end_lim; pc += 4) {
		uint32_t insn = arm64_read_u32(buf, pc);
		bool is_pac = false, is_bti = false;
		if (arm64_decode_pac_bti(insn, &is_pac, &is_bti) && is_bti)
			return pc;
		if (insn == 0xd503233fU) /* PACIASP of next function */
			return pc;
	}
	return end_lim;
}

/* Locate a kernel function in raw Image via ADRP+ADD or ADR xref to a .rodata string literal. */
static bool kimg_find_string_xref_fn(const uint8_t *buf, size_t size,
                                     const char *needle, size_t *out_fn_off,
                                     size_t *out_xref_pc, size_t *out_str_off) {
	size_t str_off, eff_off, adrp_pc[32] = { 0 };
	uint64_t adrp_page[32] = { 0 };
	uint64_t page1, page2;
	size_t pc;

	if (!buf || !needle || size < 64)
		return false;

	str_off = kimg_find_string_lit(buf, size, needle, strlen(needle));
	if (str_off == SIZE_MAX)
		return false;

	eff_off = kimg_effective_str_off(buf, str_off);
	page1 = (uint64_t)(str_off & ~0xfffULL);
	page2 = (uint64_t)(eff_off & ~0xfffULL);

	for (pc = 0; pc + 4 <= size; pc += 4) {
		uint32_t insn = arm64_read_u32(buf, pc);
		int rd = 0, rn = 0;
		uint64_t pg = 0, adr_tgt = 0;
		uint32_t imm = 0;
		bool is_sub = false, is_64 = false;

		if (arm64_decode_adrp(insn, (uint64_t)pc, &rd, &pg)) {
			if (pg == page1 || pg == page2) {
				adrp_page[rd] = pg;
				adrp_pc[rd] = pc;
			} else {
				adrp_pc[rd] = 0;
			}
			continue;
		}

		if (arm64_decode_add_sub_imm(insn, &rd, &rn, &imm, &is_sub, &is_64) &&
		    !is_sub && adrp_pc[rn] != 0 && pc > adrp_pc[rn] && (pc - adrp_pc[rn]) <= 64U) {
			if (kimg_match_str_addr(adrp_page[rn] + imm, str_off, eff_off)) {
				size_t fn_off = kimg_find_fn_prologue(buf, size, pc, 768);
				if (fn_off > 0) {
					if (out_fn_off) *out_fn_off = fn_off;
					if (out_xref_pc) *out_xref_pc = pc;
					if (out_str_off) *out_str_off = eff_off;
					return true;
				}
			}
		}

		if (arm64_decode_adr(insn, (uint64_t)pc, &rd, &adr_tgt) &&
		    kimg_match_str_addr(adr_tgt, str_off, eff_off)) {
			size_t fn_off = kimg_find_fn_prologue(buf, size, pc, 768);
			if (fn_off > 0) {
				if (out_fn_off) *out_fn_off = fn_off;
				if (out_xref_pc) *out_xref_pc = pc;
				if (out_str_off) *out_str_off = eff_off;
				return true;
			}
		}
	}
	return false;
}

static bool kimg_fn_has_indirect_branch(const uint8_t *buf, size_t size, size_t fn_off) {
	size_t fn_end = kimg_find_fn_end(buf, size, fn_off, 512);
	size_t pc;

	for (pc = fn_off; pc + 4 <= fn_end; pc += 4) {
		uint32_t insn = arm64_read_u32(buf, pc);
		int rn = 0;
		bool ub = false, uz = false, ia = false;

		if (arm64_decode_blr(insn, &rn) || arm64_decode_blr_auth(insn, &rn, &ub, &uz))
			return true;
		/* BR Xn / BRAAZ Xn */
		if ((insn & 0xfffffc1fU) == 0xd61f0000U || (insn & 0xfffffbffU) == 0xd71f081fU)
			return true;
		if (pc > fn_off + 8 && arm64_decode_ret(insn, &rn, &ia))
			break;
	}
	return false;
}

/*
 * Scan raw kernel text [k_off, k_off + k_sz) for ADRP + [ADD] + STR/LDR accessing
 * an exact byte/word global `target_off`.
 */
static int kimg_patch_global_bool_refs(uint8_t *buf, size_t k_off, size_t k_sz,
                                       size_t target_off, bool zero_store_to_wzr,
                                       bool nop_store, bool patch_readers_to_wzr,
                                       bool allow_u32, bool apply_patch,
                                       int *out_already) {
	int patched = 0, already = 0;
	uint64_t target_page = (uint64_t)(target_off & ~0xfffULL);
	uint32_t target_poff = (uint32_t)(target_off & 0xfffULL);
	size_t limit = (k_sz >= 16) ? (k_sz - 16) : 0;
	size_t i, j, k;

	for (i = 0; i < limit; i += 4) {
		uint32_t inst0 = arm64_read_u32(buf, k_off + i);
		int adrp_rd = 0;
		uint64_t page_addr = 0;

		if (!arm64_decode_adrp(inst0, (uint64_t)i, &adrp_rd, &page_addr) || page_addr != target_page)
			continue;

		for (j = 1; j <= 4 && i + j * 4 + 4 <= k_sz; j++) {
			uint32_t inst1 = arm64_read_u32(buf, k_off + i + j * 4);
			int str_rt = 0, str_rn = 0, str_sz = 0;
			int32_t str_off = 0;
			bool is_signed = false;
			int add_rd = 0, add_rn = 0;
			uint32_t add_imm = 0;
			bool is_sub = false, is_64 = false;

			if (arm64_decode_str_imm(inst1, &str_rt, &str_rn, &str_off, &str_sz) &&
			    str_rn == adrp_rd &&
			    (str_sz == 1 || (allow_u32 && str_sz == 4)) &&
			    str_off >= 0 && (uint32_t)str_off == target_poff) {
				if (zero_store_to_wzr) {
					if (str_rt == 31) {
						already++;
					} else if (apply_patch) {
						arm64_write_u32(buf, k_off + i + j * 4, (inst1 & ~0x1fU) | 31U);
						patched++;
					}
				} else if (nop_store && apply_patch) {
					arm64_write_u32(buf, k_off + i + j * 4, ARM64_NOP_OPCODE);
					fprintf(stderr, "[+] Neutralized runtime setter (STR%s) @ image 0x%08zX (file 0x%08zX) -> NOP\n",
					        (str_sz == 1) ? "B" : "", i + j * 4, k_off + i + j * 4);
					patched++;
				}
			} else if (patch_readers_to_wzr &&
			           arm64_decode_ldr_imm(inst1, &str_rt, &str_rn, &str_off, &str_sz, &is_signed) &&
			           str_rn == adrp_rd && (str_sz == 1 || (allow_u32 && str_sz == 4)) &&
			           str_off >= 0 && (uint32_t)str_off == target_poff && str_rt != 31) {
				if (apply_patch) {
					arm64_write_u32(buf, k_off + i + j * 4, ARM64_MOV_W0_WZR_OPCODE | (uint32_t)str_rt);
					patched++;
				}
			}

			if (arm64_decode_add_sub_imm(inst1, &add_rd, &add_rn, &add_imm, &is_sub, &is_64) &&
			    !is_sub && add_rn == adrp_rd && add_imm == target_poff) {
				for (k = j + 1; k <= j + 3 && i + k * 4 + 4 <= k_sz; k++) {
					uint32_t inst2 = arm64_read_u32(buf, k_off + i + k * 4);
					int s2_rt = 0, s2_rn = 0, s2_sz = 0;
					int32_t s2_off = 0;

					if (arm64_decode_str_imm(inst2, &s2_rt, &s2_rn, &s2_off, &s2_sz) &&
					    s2_rn == add_rd && (s2_sz == 1 || (allow_u32 && s2_sz == 4)) && s2_off == 0) {
						if (zero_store_to_wzr) {
							if (s2_rt == 31) {
								already++;
							} else if (apply_patch) {
								arm64_write_u32(buf, k_off + i + k * 4, (inst2 & ~0x1fU) | 31U);
								patched++;
							}
						} else if (nop_store && apply_patch) {
							arm64_write_u32(buf, k_off + i + k * 4, ARM64_NOP_OPCODE);
							fprintf(stderr, "[+] Neutralized runtime setter (ADD+STR%s) @ image 0x%08zX (file 0x%08zX) -> NOP\n",
							        (s2_sz == 1) ? "B" : "", i + k * 4, k_off + i + k * 4);
							patched++;
						}
					} else if (patch_readers_to_wzr &&
					           arm64_decode_ldr_imm(inst2, &s2_rt, &s2_rn, &s2_off, &s2_sz, &is_signed) &&
					           s2_rn == add_rd && (s2_sz == 1 || (allow_u32 && s2_sz == 4)) &&
					           s2_off == 0 && s2_rt != 31) {
						if (apply_patch) {
							arm64_write_u32(buf, k_off + i + k * 4, ARM64_MOV_W0_WZR_OPCODE | (uint32_t)s2_rt);
							patched++;
						}
					}
				}
			}
		}
	}

	if (out_already) *out_already = already;
	return patched;
}

static bool kimg_analyze_selinux_raw(uint8_t *buf, size_t k_off, size_t k_sz, size_t va_limit,
                                     const struct kimg_kallsyms *ks, bool apply_patch,
                                     bool *out_modified, bool *out_permissive) {
	static const char * const sel_syms[7] = {
		"selinux_is_enforced",
		"enforcing_enabled",
		"selinux_enforcing",
		"selinux_state",
		"sel_write_enforce",
		"selinux_init",
		"avc_denied"
	};
	size_t offs[7] = { 0 };
	bool found[7] = { false }, is_bss[7] = { false };
	size_t sel_write_fn = 0, sel_write_xref = 0;
	size_t sel_init_fn = 0, sel_init_xref = 0;
	size_t state_off = SIZE_MAX, enf_struct_off = SIZE_MAX, enf_global_off = SIZE_MAX;
	bool modified = false, permissive = false;
	size_t f;

	if (ks && ks->initialized)
		kimg_kallsyms_lookup_many(ks, sel_syms, ARRAY_SIZE(sel_syms), offs, found, is_bss);

	/* 1. Helper getters if present out-of-line in kallsyms */
	for (f = 0; f < 2; f++) {
		if (found[f] && !is_bss[f] && offs[f] + 8 <= k_sz) {
			if (arm64_is_ret_zero_fn(buf + k_off, k_sz, offs[f])) {
				permissive = true;
			} else if (apply_patch) {
				bool chg = false;
				if (arm64_patch_ret_zero_fn(buf + k_off, k_sz, offs[f], 0, &chg) && chg) {
					fprintf(stderr, "[+] [kallsyms] Patched '%s' @ image 0x%08zX -> MOV w0, wzr; RET\n",
					        sel_syms[f], offs[f]);
					modified = true;
					permissive = true;
				}
			}
		}
	}

	/* 2. Legacy global `selinux_enforcing` (pre-4.17) */
	if (found[2] && offs[2] < va_limit) {
		int already = 0, pcnt = 0;
		if (!is_bss[2] && offs[2] + 4 <= k_sz) {
			uint32_t v = arm64_read_u32(buf, k_off + offs[2]);
			if (v != 0 && apply_patch) {
				arm64_write_u32(buf, k_off + offs[2], 0);
				fprintf(stderr, "[+] [kallsyms] Cleared 'selinux_enforcing' @ image 0x%08zX\n", offs[2]);
				modified = true;
			} else if (v == 0) {
				permissive = true;
			}
		}
		pcnt = kimg_patch_global_bool_refs(buf, k_off, k_sz, offs[2], true, false, true, true,
		                                   apply_patch, &already);
		if (pcnt > 0) {
			fprintf(stderr, "[+] Neutralized %d selinux_enforcing reference(s)\n", pcnt);
			modified = true;
			permissive = true;
		} else if (already > 0) {
			permissive = true;
		}
	}

	/* 3. Resolve selinux_state + sel_write_enforce + selinux_init */
	if (found[3] && offs[3] < va_limit)
		state_off = offs[3];

	if (found[4] && !is_bss[4] && offs[4] < k_sz)
		sel_write_fn = offs[4];
	if (kimg_find_string_xref_fn(buf + k_off, k_sz, "enforcing=%d old_enforcing=%d",
	                             sel_write_fn ? NULL : &sel_write_fn, &sel_write_xref, NULL)) {
		/* matched 4.17-5.15 */
	} else if (kimg_find_string_xref_fn(buf + k_off, k_sz, "enforce=%d old_enforce=%d",
	                                    sel_write_fn ? NULL : &sel_write_fn, &sel_write_xref, NULL)) {
		/* matched 6.x */
	}

	if (found[5] && !is_bss[5] && offs[5] < k_sz)
		sel_init_fn = offs[5];
	if (kimg_find_string_xref_fn(buf + k_off, k_sz, "SELinux:  Initializing.",
	                             sel_init_fn ? NULL : &sel_init_fn, &sel_init_xref, NULL)) {
		/* matched selinux_init */
	}

	/* 4. Inspect / patch sel_write_enforce (handles fsi->state indirect AND direct &selinux_state stores) */
	if (sel_write_fn > 0 && sel_write_fn + 16 <= k_sz) {
		size_t fn_end = kimg_find_fn_end(buf + k_off, k_sz, sel_write_fn, 1024);
		size_t scan_lo = (sel_write_xref > sel_write_fn && sel_write_xref < fn_end) ? sel_write_xref : sel_write_fn;
		uint64_t adrp_page[32] = { 0 };
		size_t adrp_pc[32] = { 0 };
		uint64_t reg_addr[32] = { 0 };
		bool reg_valid[32] = { false };
		size_t pc, store_pc = SIZE_MAX, wzr_pc = SIZE_MAX;
		int store_off = -1;

		for (pc = sel_write_fn; pc + 4 <= fn_end; pc += 4) {
			uint32_t insn = arm64_read_u32(buf, k_off + pc);
			int rd = 0, rn = 0, rt = 0, sz = 0;
			int32_t soff = 0;
			uint64_t pg = 0;
			uint32_t aimm = 0;
			bool is_sub = false, is_64 = false;

			if (arm64_decode_adrp(insn, (uint64_t)pc, &rd, &pg)) {
				adrp_page[rd] = pg;
				adrp_pc[rd] = pc;
				reg_valid[rd] = false;
				continue;
			}
			if (arm64_decode_add_sub_imm(insn, &rd, &rn, &aimm, &is_sub, &is_64) &&
			    !is_sub && adrp_pc[rn] != 0 && pc > adrp_pc[rn] && (pc - adrp_pc[rn]) <= 64U) {
				uint64_t cand = adrp_page[rn] + aimm;
				reg_addr[rd] = cand;
				reg_valid[rd] = true;
				/* In selinuxfs.c, avc_has_perm(&selinux_state, ...) loads &selinux_state before audit_log */
				if (state_off == SIZE_MAX && pc < scan_lo &&
				    cand >= (uint64_t)k_sz && cand < (uint64_t)va_limit) {
					state_off = (size_t)cand;
				}
				continue;
			}

			if (pc >= scan_lo &&
			    arm64_decode_str_imm(insn, &rt, &rn, &soff, &sz) &&
			    sz == 1 && rn != 31 && (soff == 0 || soff == 1)) {
				if (rt == 31) {
					if (wzr_pc == SIZE_MAX) {
						wzr_pc = pc;
						store_off = (int)soff;
					}
					if (reg_valid[rn])
						enf_global_off = (size_t)reg_addr[rn] + (size_t)soff;
				} else if (store_pc == SIZE_MAX) {
					store_pc = pc;
					store_off = (int)soff;
					if (reg_valid[rn])
						enf_global_off = (size_t)reg_addr[rn] + (size_t)soff;
				}
			}
		}

		if (store_off >= 0)
			enf_struct_off = (size_t)store_off;

		if (store_pc != SIZE_MAX) {
			if (apply_patch) {
				uint32_t orig = arm64_read_u32(buf, k_off + store_pc);
				arm64_write_u32(buf, k_off + store_pc, (orig & ~0x1fU) | 31U);
				fprintf(stderr, "[+] Patched sel_write_enforce STRB @ image 0x%08zX (file 0x%08zX) -> STRB wzr\n",
				        store_pc, k_off + store_pc);
				modified = true;
				permissive = true;
			}
		} else if (wzr_pc != SIZE_MAX) {
			permissive = true;
		}
	}

	/* 5. Inspect / patch selinux_init boot-time selinux_state.enforcing initializer */
	if (sel_init_fn > 0 && sel_init_fn + 16 <= k_sz) {
		size_t fn_end = kimg_find_fn_end(buf + k_off, k_sz, sel_init_fn, 1024);
		uint64_t reg_addr[32] = { 0 };
		bool reg_valid[32] = { false };
		size_t pc;

		for (pc = sel_init_fn; pc + 4 <= fn_end; pc += 4) {
			uint32_t insn = arm64_read_u32(buf, k_off + pc);
			int rd = 0, rn = 0, rt = 0, sz = 0;
			int32_t soff = 0;
			uint64_t pg = 0;
			uint32_t aimm = 0;
			bool is_sub = false, is_64 = false;

			if (arm64_decode_adrp(insn, (uint64_t)pc, &rd, &pg)) {
				reg_addr[rd] = pg;
				reg_valid[rd] = true;
				continue;
			}
			if (arm64_decode_add_sub_imm(insn, &rd, &rn, &aimm, &is_sub, &is_64) &&
			    !is_sub && reg_valid[rn]) {
				reg_addr[rd] = reg_addr[rn] + aimm;
				reg_valid[rd] = true;
				continue;
			}
			if (arm64_decode_str_imm(insn, &rt, &rn, &soff, &sz) &&
			    sz == 1 && reg_valid[rn] && soff >= 0 && soff <= 1) {
				uint64_t cand = reg_addr[rn] + (uint64_t)soff;
				size_t expect_off = (enf_struct_off != SIZE_MAX) ? enf_struct_off : 0;
				bool match_state = (state_off != SIZE_MAX && reg_addr[rn] == (uint64_t)state_off);
				bool plausible_bss = (cand >= (uint64_t)k_sz && cand < (uint64_t)va_limit);
				if ((match_state || plausible_bss) && (size_t)soff == expect_off) {
					if (enf_global_off == SIZE_MAX)
						enf_global_off = (size_t)cand;
					if (rt != 31 && apply_patch) {
						arm64_write_u32(buf, k_off + pc, (insn & ~0x1fU) | 31U);
						fprintf(stderr, "[+] Patched selinux_init STRB @ image 0x%08zX -> STRB wzr\n", pc);
						modified = true;
						permissive = true;
					} else if (rt == 31) {
						permissive = true;
					}
				}
			}
		}
	}

	/* 6. Propagate to all global references of exact `&selinux_state.enforcing` */
	if (enf_global_off == SIZE_MAX && state_off != SIZE_MAX && enf_struct_off != SIZE_MAX)
		enf_global_off = state_off + enf_struct_off;

	if (enf_global_off != SIZE_MAX && enf_global_off < va_limit) {
		int already = 0;
		int hits = kimg_patch_global_bool_refs(buf, k_off, k_sz, enf_global_off,
		                                       true, false, true, false,
		                                       apply_patch, &already);
		if (hits > 0) {
			fprintf(stderr, "[+] Neutralized %d selinux_state.enforcing site(s) (@ 0x%08zX)\n",
			        hits, enf_global_off);
			modified = true;
			permissive = true;
		} else if (already > 0) {
			permissive = true;
		}
	}

	if (out_modified) *out_modified = modified;
	if (out_permissive) *out_permissive = permissive;
	return (modified || permissive);
}

static bool kimg_analyze_cfi_raw(uint8_t *buf, size_t k_off, size_t k_sz, size_t va_limit,
                                 const struct kimg_kallsyms *ks, bool apply_patch,
                                 int *out_kcfi, int *out_legacy) {
	static const char * const cfi_syms[8] = {
		"__cfi_slowpath",
		"__cfi_slowpath_diag",
		"__cfi_check",
		"__cfi_check_fail",
		"__ubsan_handle_cfi_check_fail",
		"__ubsan_handle_cfi_check_fail_abort",
		"cfi_slowpath_handler",
		"report_cfi_failure"
	};
	int kcfi_cnt = 0, leg_cnt = 0;
	size_t offs[8] = { 0 };
	bool found[8] = { false }, is_bss[8] = { false };
	size_t fn_off = 0, xref_pc = 0;
	size_t i;

	if (ks && ks->initialized)
		kimg_kallsyms_lookup_many(ks, cfi_syms, ARRAY_SIZE(cfi_syms), offs, found, is_bss);

	for (i = 0; i < 7; i++) {
		size_t fn = (found[i] && !is_bss[i]) ? offs[i] : 0;
		if (fn == 0 && i < 3) {
			if (kimg_find_ksymtab_symbol(buf + k_off, k_sz, cfi_syms[i], &fn) != 0)
				fn = 0;
		}
		if (fn > 0 && fn + 4 <= k_sz) {
			if (apply_patch) {
				bool changed = false;
				if (arm64_patch_void_ret_fn(buf + k_off, k_sz, fn, 0, &changed)) {
					if (changed) {
						fprintf(stderr, "[+] [%s] Neutralized '%s' @ image 0x%08zX -> RET\n",
						        found[i] ? "kallsyms" : "__ksymtab", cfi_syms[i], fn);
					}
					leg_cnt++;
				}
			} else if (arm64_is_void_ret_fn(buf + k_off, k_sz, fn)) {
				leg_cnt++;
			}
		}
	}

	/* Linux 6.1+ report_cfi_failure via kallsyms or .rodata string XREF */
	{
		size_t rpt_fn = (found[7] && !is_bss[7]) ? offs[7] : 0;
		if (rpt_fn == 0) {
			if (kimg_find_string_xref_fn(buf + k_off, k_sz, "CFI failure at %pS (target:",
			                             &rpt_fn, &xref_pc, NULL) ||
			    kimg_find_string_xref_fn(buf + k_off, k_sz, "CFI failure at %pS (no target",
			                             &rpt_fn, &xref_pc, NULL)) {
				/* resolved via .rodata xref */
			}
		}
		if (rpt_fn > 0 && rpt_fn + 8 <= k_sz) {
			if (apply_patch) {
				bool changed = false;
				if (arm64_patch_ret_one_fn(buf + k_off, k_sz, rpt_fn, 0, &changed)) {
					if (changed)
						fprintf(stderr, "[+] Neutralized 'report_cfi_failure' @ image 0x%08zX -> MOV w0, #1; RET\n", rpt_fn);
					kcfi_cnt++;
				}
			} else if (arm64_is_ret_one_fn(buf + k_off, k_sz, rpt_fn)) {
				kcfi_cnt++;
			}
		}
	}

	/* Legacy 4.19-5.15 kernel/cfi.c string XREF fallback (handles nokallsyms) */
	if (kimg_find_string_xref_fn(buf + k_off, k_sz, "CFI failure (target:", &fn_off, &xref_pc, NULL)) {
		size_t scan_lo = (fn_off > 0x2000U) ? (fn_off - 0x2000U) : 0;
		size_t scan_hi = (fn_off + 0x2000U <= k_sz) ? (fn_off + 0x2000U) : k_sz;
		size_t p, c_str_off = kimg_find_string_lit(buf + k_off, k_sz, "CFI failure (target:", 21);

		/* Patch primary function referencing "CFI failure (target:" */
		if (apply_patch) {
			bool chg = false;
			if (arm64_patch_void_ret_fn(buf + k_off, k_sz, fn_off, 0, &chg)) {
				if (chg)
					fprintf(stderr, "[+] [XREF] Neutralized CFI handler @ image 0x%08zX -> RET\n", fn_off);
				leg_cnt++;
			}
		} else if (arm64_is_void_ret_fn(buf + k_off, k_sz, fn_off)) {
			leg_cnt++;
		}

		/* Locate sibling cfi_slowpath_handler (only one with indirect BLR/BR) if different */
		if (c_str_off != SIZE_MAX) {
			size_t eff_c_off = kimg_effective_str_off(buf + k_off, c_str_off);
			uint64_t str_p1 = (uint64_t)(c_str_off & ~0xfffULL);
			uint64_t str_p2 = (uint64_t)(eff_c_off & ~0xfffULL);
			uint64_t adrp_page[32] = { 0 };
			size_t adrp_pc[32] = { 0 };
			for (p = scan_lo & ~3U; p + 4 <= scan_hi; p += 4) {
				uint32_t insn = arm64_read_u32(buf, k_off + p);
				int rd = 0, rn = 0;
				uint64_t pg = 0, adr_tgt = 0;
				uint32_t imm = 0;
				bool is_sub = false, is_64 = false, hit = false;

				if (arm64_decode_adrp(insn, (uint64_t)p, &rd, &pg)) {
					if (pg == str_p1 || pg == str_p2) { adrp_page[rd] = pg; adrp_pc[rd] = p; }
					else adrp_pc[rd] = 0;
				} else if (arm64_decode_add_sub_imm(insn, &rd, &rn, &imm, &is_sub, &is_64) &&
				           !is_sub && adrp_pc[rn] != 0 && (p - adrp_pc[rn]) <= 64U &&
				           kimg_match_str_addr(adrp_page[rn] + imm, c_str_off, eff_c_off)) {
					hit = true;
				} else if (arm64_decode_adr(insn, (uint64_t)p, &rd, &adr_tgt) &&
				           kimg_match_str_addr(adr_tgt, c_str_off, eff_c_off)) {
					hit = true;
				}

				if (hit) {
					size_t cand = kimg_find_fn_prologue(buf + k_off, k_sz, p, 768);
					if (cand > 0 && cand != fn_off &&
					    kimg_fn_has_indirect_branch(buf + k_off, k_sz, cand)) {
						if (apply_patch) {
							bool chg = false;
							if (arm64_patch_void_ret_fn(buf + k_off, k_sz, cand, 0, &chg)) {
								if (chg)
									fprintf(stderr, "[+] [XREF] Neutralized slowpath CFI handler @ image 0x%08zX -> RET\n", cand);
								leg_cnt++;
							}
						} else if (arm64_is_void_ret_fn(buf + k_off, k_sz, cand)) {
							leg_cnt++;
						}
						break;
					}
				}
			}
		}
	}

	(void)va_limit;
	if (out_kcfi) *out_kcfi = kcfi_cnt;
	if (out_legacy) *out_legacy = leg_cnt;
	return (kcfi_cnt + leg_cnt > 0);
}

static bool arm64_extract_single_bool_addr(const uint8_t *buf, size_t size,
                                           size_t fn_off, size_t *out_var_off) {
	size_t step;
	int adrp_rd = -1;
	uint64_t page_addr = 0;

	if (!buf || !out_var_off || fn_off + 8 > size)
		return false;

	for (step = 0; step < 6 && fn_off + step * 4 + 4 <= size; step++) {
		size_t pc = fn_off + step * 4;
		uint32_t insn = arm64_read_u32(buf, pc);
		int rd = 0, rn = 0, sz = 0;
		int32_t ldr_off = 0;
		uint32_t add_imm = 0;
		bool is_sub = false, is_64 = false, is_signed = false, is_auth = false;
		uint64_t p_addr = 0;

		if (arm64_decode_adrp(insn, (uint64_t)pc, &rd, &p_addr)) {
			adrp_rd = rd;
			page_addr = p_addr;
			continue;
		}
		if (adrp_rd >= 0 &&
		    arm64_decode_add_sub_imm(insn, &rd, &rn, &add_imm, &is_sub, &is_64) &&
		    !is_sub && rn == adrp_rd) {
			adrp_rd = rd;
			page_addr += add_imm;
			continue;
		}
		if (adrp_rd >= 0 &&
		    arm64_decode_ldr_imm(insn, &rd, &rn, &ldr_off, &sz, &is_signed) &&
		    rn == adrp_rd && sz == 1 && ldr_off >= 0) {
			uint64_t addr = page_addr + (uint64_t)(uint32_t)ldr_off;
			if (addr < size) {
				*out_var_off = (size_t)addr;
				return true;
			}
		}
		if (arm64_decode_ret(insn, &rn, &is_auth))
			break;
	}
	return false;
}

static int arm64_neutralize_sig_setters(uint8_t *buf, size_t k_off, size_t k_sz,
                                        size_t sig_enforce_offset) {
	return kimg_patch_global_bool_refs(buf, k_off, k_sz, sig_enforce_offset,
	                                   false, true, false, false, true, NULL);
}

static bool arm64_is_errno_enokey(uint32_t insn) {
	int rd = 0, shift = 0, opc = 0;
	uint16_t imm = 0;

	if (arm64_decode_mov_wide(insn, &rd, &imm, &shift, &opc) &&
	    opc == 0 && shift == 0 && (imm == 125 || imm == 128))
		return true;
	return ((insn & 0x7fffffe0U) == 0x12800fa0U);
}

static int patch_sigenforce_cmdline_strings(uint8_t *buf, size_t size) {
	int count = 0;
	size_t i;

	for (i = 0; i + 20 <= size; i++) {
		if (memcmp(buf + i, "module.sig_enforce=1", 20) == 0) {
			buf[i + 19] = '0';
			fprintf(stderr, "[+] Patched 'module.sig_enforce=1' -> '0' @ 0x%08zX\n", i);
			count++;
		}
	}
	return count;
}

/*
 * Native C ELF64 sig_enforce patcher using elf64_ctx (for vmlinux / ELF kernels).
 * Returns 0 if ELF symbol table was processed, -1 if SHT_SYMTAB is missing/unusable.
 */
static int patch_sigenforce_elf64(uint8_t *buf, size_t size, int *out_checks,
                                  int *out_setters, bool *out_already_disabled) {
	struct elf64_ctx ctx;
	Elf64_Sym sym;
	int patched_checks = 0;
	int neutralized_setters = 0;
	bool already_disabled = false;
	bool is_arm64;
	bool sym_found = false;
	int clr;

	if (out_checks) *out_checks = 0;
	if (out_setters) *out_setters = 0;
	if (out_already_disabled) *out_already_disabled = false;

	if (!elf64_open_symtab_ctx(buf, size, &ctx))
		return -1;

	is_arm64 = (ctx.ehdr->e_machine == EM_AARCH64);

	/* 1. Zero sig_enforce variable directly via ELF64 symbol table */
	clr = elf64_clear_scalar_sym(&ctx, "sig_enforce", 8, &sym_found);
	if (clr > 0) {
		patched_checks++;
	} else if (clr == 0 && sym_found) {
		already_disabled = true;
	}

	/* 2. Neutralize enforcement check / getter / setter functions via ELF64 symbols */
	if (is_arm64) {
		if (elf64_find_symbol(&ctx, "is_module_sig_enforced", &sym, NULL) == 0) {
			size_t fn_off = 0;
			if (elf64_sym_file_offset(&ctx, &sym, 8, false, &fn_off, NULL) == 0) {
				bool changed = false;
				if (arm64_patch_ret_zero_fn(buf, size, fn_off, (size_t)sym.st_size, &changed)) {
					if (changed) {
						fprintf(stderr, "[+] [ELF] Patched 'is_module_sig_enforced' @ file 0x%08zX -> MOV w0, wzr; RET\n", fn_off);
						patched_checks++;
					} else {
						already_disabled = true;
						fprintf(stderr, "[*] [ELF] 'is_module_sig_enforced' @ file 0x%08zX already returns 0\n", fn_off);
					}
				}
			}
		}

		if (elf64_find_symbol(&ctx, "module_sig_check", &sym, NULL) == 0) {
			size_t fn_off = 0;
			if (elf64_sym_file_offset(&ctx, &sym, 8, false, &fn_off, NULL) == 0) {
				bool changed = false;
				if (arm64_patch_ret_zero_fn(buf, size, fn_off, (size_t)sym.st_size, &changed)) {
					if (changed) {
						fprintf(stderr, "[+] [ELF] Patched 'module_sig_check' @ file 0x%08zX -> MOV w0, wzr; RET\n", fn_off);
						patched_checks++;
					} else {
						already_disabled = true;
						fprintf(stderr, "[*] [ELF] 'module_sig_check' @ file 0x%08zX already returns 0\n", fn_off);
					}
				}
			}
		}

		if (elf64_find_symbol(&ctx, "set_module_sig_enforced", &sym, NULL) == 0) {
			size_t fn_off = 0;
			if (elf64_sym_file_offset(&ctx, &sym, 4, false, &fn_off, NULL) == 0) {
				bool changed = false;
				if (arm64_patch_void_ret_fn(buf, size, fn_off, (size_t)sym.st_size, &changed)) {
					if (changed) {
						fprintf(stderr, "[+] [ELF] Neutralized 'set_module_sig_enforced' @ file 0x%08zX -> RET\n", fn_off);
						neutralized_setters++;
					} else {
						already_disabled = true;
					}
				}
			}
		}

		if (elf64_find_symbol(&ctx, "param_set_module_sig_enforce", &sym, NULL) == 0) {
			size_t fn_off = 0;
			if (elf64_sym_file_offset(&ctx, &sym, 8, false, &fn_off, NULL) == 0) {
				bool changed = false;
				if (arm64_patch_ret_zero_fn(buf, size, fn_off, (size_t)sym.st_size, &changed)) {
					if (changed) {
						fprintf(stderr, "[+] [ELF] Neutralized 'param_set_module_sig_enforce' @ file 0x%08zX -> MOV w0, wzr; RET\n", fn_off);
						neutralized_setters++;
					} else {
						already_disabled = true;
					}
				}
			}
		}
	}

	patched_checks += patch_sigenforce_cmdline_strings(buf, size);

	if (out_checks) *out_checks = patched_checks;
	if (out_setters) *out_setters = neutralized_setters;
	if (out_already_disabled) *out_already_disabled = already_disabled;

	elf64_free_ctx(&ctx);
	return (patched_checks > 0 || neutralized_setters > 0 || already_disabled) ? 0 : -1;
}

/*
 * Check a candidate ARM64 ADRP -> [ADD] -> LDRB(1B) -> branch -> -ENOKEY/-EKEYREJECTED sequence
 * starting at image offset `i` inside [k_off, k_off + k_sz).
 */
static bool arm64_match_inlined_sigenforce_at(const uint8_t *buf, size_t k_off, size_t k_sz,
                                              size_t i, size_t *out_ldr_pc, int *out_ldr_rt,
                                              size_t *out_target_addr) {
	uint32_t inst0, inst_ldr;
	int adrp_rd = 0;
	uint64_t page_addr = 0;
	size_t step, ldr_pc = 0;
	int base_reg;
	uint64_t base_addr;
	int ldr_rt = 0, ldr_rn = 0, ldr_sz = 0;
	int32_t ldr_off = 0;
	bool is_signed = false;
	size_t br_pc = 0;
	int br_reg = -1;
	uint64_t br_target = 0;
	bool check_target = false;
	bool found_errno = false;
	uint64_t target_addr = 0;

	if (i + 16 > k_sz)
		return false;

	inst0 = arm64_read_u32(buf, k_off + i);
	if (!arm64_decode_adrp(inst0, (uint64_t)i, &adrp_rd, &page_addr))
		return false;

	base_reg = adrp_rd;
	base_addr = page_addr;

	for (step = 1; step <= 3 && i + (step + 2) * 4 <= k_sz; step++) {
		size_t pc = i + step * 4;
		uint32_t insn = arm64_read_u32(buf, k_off + pc);
		int rd = 0, rn = 0;
		uint32_t imm = 0;
		bool is_sub = false, is_64 = false;

		if (arm64_decode_add_sub_imm(insn, &rd, &rn, &imm, &is_sub, &is_64) &&
		    !is_sub && rn == base_reg) {
			base_reg = rd;
			base_addr += imm;
			continue;
		}
		if (arm64_decode_ldr_imm(insn, &ldr_rt, &ldr_rn, &ldr_off, &ldr_sz, &is_signed) &&
		    ldr_rn == base_reg && ldr_sz == 1 && ldr_off >= 0) {
			ldr_pc = pc;
			target_addr = base_addr + (uint64_t)(uint32_t)ldr_off;
			break;
		}
		break;
	}

	if (ldr_pc == 0 || target_addr >= k_sz)
		return false;
	inst_ldr = arm64_read_u32(buf, k_off + ldr_pc);
	(void)inst_ldr;

	for (step = 1; step <= 3 && ldr_pc + (step + 1) * 4 <= k_sz; step++) {
		size_t pc = ldr_pc + step * 4;
		uint32_t insn = arm64_read_u32(buf, k_off + pc);
		int rt = 0, bit_pos = 0;
		bool is_alt = false, is_64 = false;
		uint64_t tgt = 0;

		if (arm64_decode_cbz(insn, (uint64_t)pc, &rt, &is_alt, &is_64, &tgt) && rt == ldr_rt) {
			br_pc = pc;
			br_reg = rt;
			br_target = tgt;
			check_target = is_alt; /* CBNZ jumps to error path; CBZ falls through */
			break;
		}
		if (arm64_decode_tbz(insn, (uint64_t)pc, &rt, &bit_pos, &is_alt, &tgt) &&
		    rt == ldr_rt && bit_pos == 0) {
			br_pc = pc;
			br_reg = rt;
			br_target = tgt;
			check_target = is_alt; /* TBNZ jumps to error path; TBZ falls through */
			break;
		}
	}

	if (br_pc == 0 || br_reg != ldr_rt)
		return false;

	if (!check_target) {
		for (step = 1; step <= 5 && br_pc + step * 4 + 4 <= k_sz; step++) {
			uint32_t insn = arm64_read_u32(buf, k_off + br_pc + step * 4);
			if (arm64_is_errno_enokey(insn)) {
				found_errno = true;
				break;
			}
		}
	} else if (br_target + 4 <= k_sz) {
		for (step = 0; step < 5 && br_target + step * 4 + 4 <= k_sz; step++) {
			uint32_t insn = arm64_read_u32(buf, k_off + (size_t)br_target + step * 4);
			if (arm64_is_errno_enokey(insn)) {
				found_errno = true;
				break;
			}
		}
	}

	if (!found_errno)
		return false;

	if (out_ldr_pc) *out_ldr_pc = ldr_pc;
	if (out_ldr_rt) *out_ldr_rt = ldr_rt;
	if (out_target_addr) *out_target_addr = (size_t)target_addr;
	return true;
}

static bool patch_sigenforce_buf(uint8_t *buf, size_t size, int *out_checks,
                                 int *out_setters, bool *out_already_disabled) {
	size_t sig_enforce_offset = (size_t)-1;
	int patched_checks = 0;
	int neutralized_setters = 0;
	bool already_disabled = false;
	const uint8_t *k_payload = NULL;
	size_t k_payload_sz = 0;
	size_t k_off = 0;
	size_t k_sz = size;
	size_t ksym_fn_off = 0;
	size_t limit, i;

	if (out_checks) *out_checks = 0;
	if (out_setters) *out_setters = 0;
	if (out_already_disabled) *out_already_disabled = false;

	if (!buf || size < 64) return false;

	/* 1. Native ELF64 path (vmlinux / ELF kernels) using elf64_ctx API */
	if (size >= sizeof(Elf64_Ehdr) && memcmp(buf, ELFMAG, SELFMAG) == 0 && buf[EI_CLASS] == ELFCLASS64) {
		if (patch_sigenforce_elf64(buf, size, &patched_checks, &neutralized_setters, &already_disabled) == 0) {
			if (out_checks) *out_checks = patched_checks;
			if (out_setters) *out_setters = neutralized_setters;
			if (out_already_disabled) *out_already_disabled = already_disabled;
			return (patched_checks > 0 || neutralized_setters > 0 || already_disabled);
		}
	}

	/* 2. Locate raw kernel Image payload (direct ARM64 Image or Android boot.img) */
	if (kroot_elf_locate_kernel_payload(buf, size, &k_payload, &k_payload_sz) == 0 && k_payload) {
		k_off = (size_t)(k_payload - buf);
		k_sz = k_payload_sz;
	}

	/* 2b. Resolve embedded kallsyms symbols if present */
	{
		static const char * const sig_syms[5] = {
			"sig_enforce",
			"is_module_sig_enforced",
			"module_sig_check",
			"set_module_sig_enforced",
			"param_set_module_sig_enforce"
		};
		struct kimg_kallsyms ks;
		size_t soffs[5] = { 0 };
		bool sfound[5] = { false }, sbss[5] = { false };

		if (kimg_kallsyms_init(&ks, buf + k_off, k_sz)) {
			kimg_kallsyms_lookup_many(&ks, sig_syms, ARRAY_SIZE(sig_syms), soffs, sfound, sbss);
			if (sfound[0] && soffs[0] < ks.va_limit) {
				sig_enforce_offset = soffs[0];
				if (!sbss[0] && soffs[0] < k_sz && buf[k_off + soffs[0]] != 0) {
					buf[k_off + soffs[0]] = 0x00;
					fprintf(stderr, "[+] [kallsyms] Cleared sig_enforce @ image 0x%08zX -> 0x00\n", soffs[0]);
					patched_checks++;
				} else {
					already_disabled = true;
				}
				neutralized_setters += arm64_neutralize_sig_setters(buf, k_off, k_sz, soffs[0]);
			}
			if (sfound[1] && !sbss[1] && soffs[1] + 8 <= k_sz) {
				bool chg = false;
				if (arm64_patch_ret_zero_fn(buf + k_off, k_sz, soffs[1], 0, &chg)) {
					if (chg) patched_checks++; else already_disabled = true;
				}
			}
			if (sfound[2] && !sbss[2] && soffs[2] + 8 <= k_sz) {
				bool chg = false;
				if (arm64_patch_ret_zero_fn(buf + k_off, k_sz, soffs[2], 0, &chg)) {
					if (chg) {
						fprintf(stderr, "[+] [kallsyms] Patched module_sig_check @ image 0x%08zX -> MOV w0, wzr; RET\n", soffs[2]);
						patched_checks++;
					} else {
						already_disabled = true;
					}
				}
			}
			if (sfound[3] && !sbss[3] && soffs[3] + 4 <= k_sz) {
				bool chg = false;
				if (arm64_patch_void_ret_fn(buf + k_off, k_sz, soffs[3], 0, &chg)) {
					if (chg) neutralized_setters++; else already_disabled = true;
				}
			}
			if (sfound[4] && !sbss[4] && soffs[4] + 8 <= k_sz) {
				bool chg = false;
				if (arm64_patch_ret_zero_fn(buf + k_off, k_sz, soffs[4], 0, &chg)) {
					if (chg) neutralized_setters++; else already_disabled = true;
				}
			}
		}
	}

	/* 3. Resolve is_module_sig_enforced via kernel __ksymtab (works even with nokallsyms) */
	if (kimg_find_ksymtab_symbol(buf + k_off, k_sz, "is_module_sig_enforced", &ksym_fn_off) == 0) {
		size_t var_off = 0;

		fprintf(stderr, "[+] [__ksymtab] Found is_module_sig_enforced @ image 0x%08zX (file 0x%08zX)\n",
		        ksym_fn_off, k_off + ksym_fn_off);

		if (arm64_extract_single_bool_addr(buf + k_off, k_sz, ksym_fn_off, &var_off)) {
			sig_enforce_offset = var_off;
			if (buf[k_off + var_off] != 0) {
				uint8_t old_val = buf[k_off + var_off];
				buf[k_off + var_off] = 0x00;
				fprintf(stderr, "[+] [__ksymtab] Cleared sig_enforce variable @ image 0x%08zX: 0x%02X -> 0x00\n",
				        var_off, old_val);
				patched_checks++;
			} else {
				already_disabled = true;
			}
			neutralized_setters += arm64_neutralize_sig_setters(buf, k_off, k_sz, var_off);
		}

		if (arm64_is_ret_zero_fn(buf + k_off, k_sz, ksym_fn_off)) {
			already_disabled = true;
			fprintf(stderr, "[*] [__ksymtab] is_module_sig_enforced @ image 0x%08zX already returns 0 (MOV wzr; RET)\n",
			        ksym_fn_off);
		} else {
			bool changed = false;
			if (arm64_patch_ret_zero_fn(buf + k_off, k_sz, ksym_fn_off, 0, &changed) && changed) {
				fprintf(stderr, "[+] [__ksymtab] Patched is_module_sig_enforced @ image 0x%08zX -> MOV w0, wzr; RET\n",
				        ksym_fn_off);
				patched_checks++;
			}
		}
	}

	/* 4. Generalized inlined module_sig_check scan (handles ADRP+[ADD]+LDRB + CBZ/CBNZ/TBZ/TBNZ) */
	limit = (k_sz >= 16) ? (k_sz - 16) : 0;
	for (i = 0; i < limit; i += 4) {
		size_t ldr_pc = 0, target_addr = 0;
		int ldr_rt = 0;

		if (arm64_match_inlined_sigenforce_at(buf, k_off, k_sz, i, &ldr_pc, &ldr_rt, &target_addr)) {
			uint32_t mov_wzr = ARM64_MOV_W0_WZR_OPCODE | (uint32_t)ldr_rt;
			if (sig_enforce_offset == (size_t)-1) {
				sig_enforce_offset = target_addr;
				if (buf[k_off + sig_enforce_offset] != 0) {
					uint8_t old_val = buf[k_off + sig_enforce_offset];
					buf[k_off + sig_enforce_offset] = 0x00;
					fprintf(stderr, "[+] Cleared sig_enforce variable in .data @ image 0x%08zX: 0x%02X -> 0x00\n",
					        sig_enforce_offset, old_val);
				}
				neutralized_setters += arm64_neutralize_sig_setters(buf, k_off, k_sz, sig_enforce_offset);
			} else if (target_addr != sig_enforce_offset) {
				continue;
			}

			arm64_write_u32(buf, k_off + ldr_pc, mov_wzr);
			fprintf(stderr, "[+] Found inlined module_sig_check @ image 0x%08zX (file 0x%08zX)\n", i, k_off + i);
			fprintf(stderr, "[+] Patched check @ image 0x%08zX to MOV w%d, wzr (0x%08X)\n", ldr_pc, ldr_rt, mov_wzr);
			patched_checks++;
		}
	}

	patched_checks += patch_sigenforce_cmdline_strings(buf, size);

	if (out_checks) *out_checks = patched_checks;
	if (out_setters) *out_setters = neutralized_setters;
	if (out_already_disabled) *out_already_disabled = already_disabled;
	return (patched_checks > 0 || neutralized_setters > 0 || already_disabled);
}

static bool patch_cfi_buf(uint8_t *buf, size_t size, int *out_kcfi, int *out_legacy) {
	static const char * const cfi_void_syms[] = {
		"__cfi_check",
		"__cfi_check_fail",
		"__cfi_slowpath",
		"__cfi_slowpath_diag",
		"__ubsan_handle_cfi_check_fail",
		"__ubsan_handle_cfi_check_fail_abort"
	};
	int kcfi_count = 0;
	int legacy_count = 0;
	size_t scan_off = 0;
	size_t scan_sz = size;
	size_t limit;
	size_t i, j, p;

	if (!buf || size < 32) return false;

	/* 1. Native ELF64 path (vmlinux / .ko) using elf64_ctx API */
	{
		struct elf64_ctx ctx;
		if (elf64_open_symtab_ctx(buf, size, &ctx)) {
			if (ctx.ehdr->e_machine == EM_AARCH64) {
				Elf64_Sym sym;
				Elf64_Shdr *text_sh = NULL;
				size_t s;

				for (s = 0; s < ARRAY_SIZE(cfi_void_syms); s++) {
					if (elf64_find_symbol(&ctx, cfi_void_syms[s], &sym, NULL) == 0) {
						size_t fn_off = 0;
						if (elf64_sym_file_offset(&ctx, &sym, 4, false, &fn_off, NULL) == 0) {
							bool changed = false;
							if (arm64_patch_void_ret_fn(buf, size, fn_off, (size_t)sym.st_size, &changed)) {
								if (changed) {
									fprintf(stderr, "[+] [ELF] Neutralized '%s' @ file 0x%08zX -> RET\n",
									        cfi_void_syms[s], fn_off);
								} else {
									fprintf(stderr, "[*] [ELF] '%s' @ file 0x%08zX already neutralized\n",
									        cfi_void_syms[s], fn_off);
								}
								legacy_count++;
							}
						}
					}
				}

				/* Linux 6.1+ KCFI trap evaluator: return BUG_TRAP_TYPE_WARN (1) to skip fault */
				if (elf64_find_symbol(&ctx, "report_cfi_failure", &sym, NULL) == 0) {
					size_t fn_off = 0;
					if (elf64_sym_file_offset(&ctx, &sym, 8, false, &fn_off, NULL) == 0) {
						bool changed = false;
						if (arm64_patch_ret_one_fn(buf, size, fn_off, (size_t)sym.st_size, &changed)) {
							if (changed) {
								fprintf(stderr, "[+] [ELF] Neutralized 'report_cfi_failure' @ file 0x%08zX -> MOV w0, #1; RET\n", fn_off);
							} else {
								fprintf(stderr, "[*] [ELF] 'report_cfi_failure' @ file 0x%08zX already neutralized\n", fn_off);
							}
							kcfi_count++;
						}
					}
				}

				/* Restrict opcode scan strictly to .text when ELF section headers exist */
				if (elf64_find_section(&ctx, ".text", &text_sh, NULL) == 0 &&
				    text_sh->sh_type != SHT_NOBITS &&
				    text_sh->sh_offset <= size &&
				    text_sh->sh_size <= size - text_sh->sh_offset) {
					scan_off = (size_t)text_sh->sh_offset;
					scan_sz = (size_t)text_sh->sh_size;
				}
			}
			elf64_free_ctx(&ctx);
		} else {
			/* 2. Raw ARM64 Image: resolve CFI via embedded kallsyms, __ksymtab & .rodata XREF */
			const uint8_t *k_payload = NULL;
			size_t k_payload_sz = 0;
			size_t k_off = 0;
			size_t k_sz = size;
			struct kimg_kallsyms ks;
			int raw_kcfi = 0, raw_leg = 0;

			if (kroot_elf_locate_kernel_payload(buf, size, &k_payload, &k_payload_sz) == 0 && k_payload) {
				k_off = (size_t)(k_payload - buf);
				k_sz = k_payload_sz;
				scan_off = k_off;
				scan_sz = k_sz;
			}

			memset(&ks, 0, sizeof(ks));
			kimg_kallsyms_init(&ks, buf + k_off, k_sz);
			if (kimg_analyze_cfi_raw(buf, k_off, k_sz, kimg_va_limit(buf + k_off, k_sz),
			                         ks.initialized ? &ks : NULL, true, &raw_kcfi, &raw_leg)) {
				kcfi_count += raw_kcfi;
				legacy_count += raw_leg;
			}
		}
	}

	if (scan_sz < 32) {
		if (out_kcfi) *out_kcfi = kcfi_count;
		if (out_legacy) *out_legacy = legacy_count;
		return (kcfi_count + legacy_count > 0);
	}

	/* Phase 1: KCFI Detection & Neutralization (Linux 6.1, 6.6, Mainline) */
	limit = scan_sz - 16;
	for (i = 0; i < limit; i += 4) {
		uint32_t inst0 = arm64_read_u32(buf, scan_off + i);
		if (inst0 == ARM64_CMP_W0_1) {
			uint32_t inst1 = arm64_read_u32(buf, scan_off + i + 4);
			uint32_t inst2 = arm64_read_u32(buf, scan_off + i + 8);
			uint32_t inst3 = arm64_read_u32(buf, scan_off + i + 12);

			if (inst1 == ARM64_B_EQ_40 && inst2 == ARM64_CMP_W0_2) {
				if (inst3 == ARM64_B_TO_SKIP) {
					fprintf(stderr, "[*] KCFI cfi_handler @ 0x%08zX already neutralized\n", scan_off + i);
					kcfi_count++;
				} else if (inst3 == ARM64_B_EQ_12) {
					arm64_write_u32(buf, scan_off + i + 12, ARM64_B_TO_SKIP);
					fprintf(stderr, "[+] Neutralized KCFI die branch @ 0x%08zX: B.EQ -> B +32 (skip faulting instruction)\n", scan_off + i + 12);
					kcfi_count++;
				}
			}
		}
	}

	/* Phase 2: Legacy Forward-Edge CFI Trap Neutralization (BL + BRK #0x800 near "CFI failure") */
	for (j = 0; j < limit; j += 4) {
		uint32_t inst_brk = arm64_read_u32(buf, scan_off + j + 8);
		if (inst_brk == ARM64_BRK_800 || inst_brk == ARM64_NOP_OPCODE) {
			uint32_t inst_bl = arm64_read_u32(buf, scan_off + j + 4);

			if ((inst_bl & ARM64_BL_MASK) == ARM64_BL_VAL) {
				bool is_cfi_context = false;
				for (p = 0; p < 8; p++) {
					size_t pc_off = p * 4;
					if (j >= pc_off) {
						uint32_t prev = arm64_read_u32(buf, scan_off + j - pc_off);
						int rd;
						uint64_t target_page;
						if (arm64_decode_adrp(prev, (uint64_t)(j - pc_off), &rd, &target_page)) {
							uint64_t file_page = (uint64_t)scan_off + target_page;
							if (file_page < size) {
								size_t chk_end = (file_page + 4096 < size) ? (size_t)(file_page + 4096) : size;
								size_t s;
								for (s = (size_t)file_page; s + 11 <= chk_end; s++) {
									if (memcmp(buf + s, "CFI failure", 11) == 0 ||
									    memcmp(buf + s, "cfi_failure", 11) == 0) {
										is_cfi_context = true;
										break;
									}
								}
								if (is_cfi_context) break;
							}
						}
					}
				}

				if (is_cfi_context) {
					if (inst_brk == ARM64_NOP_OPCODE) {
						/* Only count pre-NOP'd slot if preceded by BL with matching CFI string + MOV X1 */
						if (arm64_read_u32(buf, scan_off + j) == ARM64_MOV_X1_X19)
							legacy_count++;
					} else {
						arm64_write_u32(buf, scan_off + j + 8, ARM64_NOP_OPCODE);
						fprintf(stderr, "[+] Neutralized Legacy Forward-Edge CFI BUG trap @ 0x%08zX: BRK #0x800 -> NOP\n", scan_off + j + 8);
						legacy_count++;
					}
				}
			}
		}
	}

	if (out_kcfi) *out_kcfi = kcfi_count;
	if (out_legacy) *out_legacy = legacy_count;
	return (kcfi_count + legacy_count > 0);
}

static bool patch_selinux_permissive(uint8_t *buf, size_t size) {
	bool modified = false;
	bool is_elf64 = false;
	size_t i;
	struct elf64_ctx ctx;
	static const char p1_from[] = "androidboot.selinux=enforcing";
	static const char p1_to[]   = "androidboot.selinux=permissive";
	static const char p2_from[] = "selinux_enforcing=1";
	static const char p2_to[]   = "selinux_enforcing=0";

	/* 1. Native ELF64 path (vmlinux) using elf64_ctx API */
	if (elf64_open_symtab_ctx(buf, size, &ctx)) {
		bool found = false;
		Elf64_Sym sym;

		is_elf64 = true;
		if (elf64_clear_scalar_sym(&ctx, "selinux_enforcing", 4, &found) > 0)
			modified = true;

		/* Linux 4.17+ struct selinux_state: clear initial enforcing=1 at offset 0 if present */
		if (elf64_find_symbol(&ctx, "selinux_state", &sym, NULL) == 0) {
			size_t st_off = 0;
			bool is_nobits = false;
			if (elf64_sym_file_offset(&ctx, &sym, 1, true, &st_off, &is_nobits) == 0 &&
			    !is_nobits && buf[st_off] == 1) {
				buf[st_off] = 0;
				fprintf(stderr, "[+] [ELF] Cleared 'selinux_state.enforcing' @ file 0x%08zX: 0x01 -> 0x00\n", st_off);
				modified = true;
			}
		}

		if (ctx.ehdr->e_machine == EM_AARCH64) {
			static const char * const enf_fns[2] = {
				"selinux_is_enforced",
				"enforcing_enabled"
			};
			size_t f;
			for (f = 0; f < ARRAY_SIZE(enf_fns); f++) {
				if (elf64_find_symbol(&ctx, enf_fns[f], &sym, NULL) == 0) {
					size_t fn_off = 0;
					if (elf64_sym_file_offset(&ctx, &sym, 8, false, &fn_off, NULL) == 0) {
						bool changed = false;
						if (arm64_patch_ret_zero_fn(buf, size, fn_off, (size_t)sym.st_size, &changed) && changed) {
							fprintf(stderr, "[+] [ELF] Patched '%s' @ file 0x%08zX -> MOV w0, wzr; RET\n",
							        enf_fns[f], fn_off);
							modified = true;
						}
					}
				}
			}
		}
		elf64_free_ctx(&ctx);
	}

	/* 2. Raw ARM64 Image path (embedded kallsyms + sel_write_enforce/selinux_init XREF + silicon trace) */
	if (!is_elf64) {
		const uint8_t *k_payload = NULL;
		size_t k_payload_sz = 0;
		size_t k_off = 0, k_sz = size;
		struct kimg_kallsyms ks;
		bool raw_mod = false, raw_perm = false;

		if (kroot_elf_locate_kernel_payload(buf, size, &k_payload, &k_payload_sz) == 0 && k_payload) {
			k_off = (size_t)(k_payload - buf);
			k_sz = k_payload_sz;
		}
		memset(&ks, 0, sizeof(ks));
		kimg_kallsyms_init(&ks, buf + k_off, k_sz);
		if (kimg_analyze_selinux_raw(buf, k_off, k_sz, kimg_va_limit(buf + k_off, k_sz),
		                             ks.initialized ? &ks : NULL, true, &raw_mod, &raw_perm)) {
			if (raw_mod)
				modified = true;
			else if (raw_perm)
				fprintf(stderr, "[*] SELinux enforcement already neutralized/permissive\n");
		}
	}

	/* 3. Bootargs / string patch fallback (raw Image & ELF .init.data/.rodata) */
	for (i = 0; i + sizeof(p1_from) - 1 <= size; i++) {
		if (memcmp(buf + i, p1_from, sizeof(p1_from) - 1) == 0) {
			memcpy(buf + i, p1_to, sizeof(p1_to) - 1);
			buf[i + sizeof(p1_to) - 1] = '\0';
			fprintf(stderr, "[+] Patched 'androidboot.selinux=enforcing' -> 'permissive' @ 0x%08zX\n", i);
			modified = true;
		}
	}
	for (i = 0; i + sizeof(p2_from) - 1 <= size; i++) {
		if (memcmp(buf + i, p2_from, sizeof(p2_from) - 1) == 0) {
			memcpy(buf + i, p2_to, sizeof(p2_to) - 1);
			fprintf(stderr, "[+] Patched 'selinux_enforcing=1' -> '0' @ 0x%08zX\n", i);
			modified = true;
		}
	}
	return modified;
}

static bool patch_samsung_rkp(uint8_t *buf, size_t size) {
	bool modified = false;
	bool elf_rkp_handled = false;
	size_t i;
	struct elf64_ctx ctx;
	static const char * const rkp_fns[3] = {
		"rkp_init",
		"rkp_deferred_init",
		"rkp_ro_alloc_init"
	};

	/* 1. Native ELF64 path (vmlinux) using elf64_ctx API */
	if (elf64_open_symtab_ctx(buf, size, &ctx)) {
		bool found = false;
		if (elf64_clear_scalar_sym(&ctx, "rkp_started", 4, &found) > 0) {
			modified = true;
			elf_rkp_handled = true;
		} else if (found) {
			elf_rkp_handled = true;
		}

		if (ctx.ehdr->e_machine == EM_AARCH64) {
			Elf64_Sym sym;
			size_t f;
			for (f = 0; f < ARRAY_SIZE(rkp_fns); f++) {
				if (elf64_find_symbol(&ctx, rkp_fns[f], &sym, NULL) == 0) {
					size_t fn_off = 0;
					if (elf64_sym_file_offset(&ctx, &sym, 4, false, &fn_off, NULL) == 0) {
						bool changed = false;
						elf_rkp_handled = true;
						if (arm64_patch_void_ret_fn(buf, size, fn_off, (size_t)sym.st_size, &changed) && changed) {
							fprintf(stderr, "[+] [ELF] Neutralized '%s' @ file 0x%08zX -> RET\n",
							        rkp_fns[f], fn_off);
							modified = true;
						}
					}
				}
			}
		}
		elf64_free_ctx(&ctx);
	} else {
		/* 1b. Raw ARM64 Image embedded kallsyms RKP symbols */
		const uint8_t *k_payload = NULL;
		size_t k_payload_sz = 0;
		size_t k_off = 0, k_sz = size;
		struct kimg_kallsyms ks;
		static const char * const raw_rkp_syms[4] = {
			"rkp_started",
			"rkp_init",
			"rkp_deferred_init",
			"rkp_ro_alloc_init"
		};

		if (kroot_elf_locate_kernel_payload(buf, size, &k_payload, &k_payload_sz) == 0 && k_payload) {
			k_off = (size_t)(k_payload - buf);
			k_sz = k_payload_sz;
		}
		memset(&ks, 0, sizeof(ks));
		if (kimg_kallsyms_init(&ks, buf + k_off, k_sz)) {
			size_t roffs[4] = { 0 };
			bool rfound[4] = { false }, rbss[4] = { false };
			size_t f;

			kimg_kallsyms_lookup_many(&ks, raw_rkp_syms, ARRAY_SIZE(raw_rkp_syms), roffs, rfound, rbss);
			if (rfound[0] && !rbss[0] && roffs[0] + 4 <= k_sz) {
				elf_rkp_handled = true;
				if (arm64_read_u32(buf, k_off + roffs[0]) != 0) {
					arm64_write_u32(buf, k_off + roffs[0], 0);
					modified = true;
				}
			}
			for (f = 1; f < 4; f++) {
				if (rfound[f] && !rbss[f] && roffs[f] + 4 <= k_sz) {
					bool changed = false;
					elf_rkp_handled = true;
					if (arm64_patch_void_ret_fn(buf + k_off, k_sz, roffs[f], 0, &changed) && changed) {
						fprintf(stderr, "[+] [kallsyms] Neutralized '%s' @ image 0x%08zX -> RET\n",
						        raw_rkp_syms[f], roffs[f]);
						modified = true;
					}
				}
			}
		}
	}

	/* 2. String patch fallback (skip when symbols already handled to keep tables intact) */
	if (!elf_rkp_handled) {
		for (i = 0; i + 8 <= size; i++) {
			if (memcmp(buf + i, "rkp_init", 8) == 0) {
				memcpy(buf + i, "rkp_skip", 8);
				fprintf(stderr, "[+] Patched Samsung RKP 'rkp_init' -> 'rkp_skip' @ 0x%08zX\n", i);
				modified = true;
			}
		}
	}
	return modified;
}

static void scan_kcfi_hashes(const uint8_t *buf, size_t size) {
	size_t count = 0;
	size_t i, step;

	if (!buf || size < 16) return;

	printf("====================================================\n");
	printf("  ARM64 KCFI Call Site & Type Hash Inspector\n");
	printf("====================================================\n");

	for (i = 0; i + 4 <= size; i += 4) {
		uint32_t inst = arm64_read_u32(buf, i);
		if ((inst & 0xffe0001fU) == 0xd4200000U) {
			uint32_t imm16 = (inst >> 5) & 0xffffU;
			if ((imm16 & 0x8000U) == 0x8000U) {
				uint8_t target_reg = (uint8_t)(imm16 & 0x1fU);
				uint8_t type_reg = (uint8_t)((imm16 >> 5) & 0x1fU);
				uint16_t low_imm = 0, high_imm = 0;
				bool has_low = false, has_high = false;
				size_t scan_steps = (i / 4 < 16) ? (i / 4) : 16;

				for (step = 1; step <= scan_steps; step++) {
					uint32_t pinst = arm64_read_u32(buf, i - step * 4);
					int mrd, mshift, mopc;
					uint16_t mimm;
					if (arm64_decode_mov_wide(pinst, &mrd, &mimm, &mshift, &mopc)) {
						if ((uint8_t)mrd == type_reg && (mopc == 2 || mopc == 3)) {
							if (mshift == 0) { low_imm = mimm; has_low = true; }
							else if (mshift == 16) { high_imm = mimm; has_high = true; }
						}
					}
					if (has_low && has_high) break;
				}

				if (has_low && has_high) {
					uint32_t hash = ((uint32_t)high_imm << 16) | (uint32_t)low_imm;
					printf("  [+] Call site @ 0x%08zX: KCFI hash 0x%08x (type=w%u, target=x%u)\n",
					       i, hash, type_reg, target_reg);
					count++;
				}
			}
		}
	}
	printf("====================================================\n");
	printf("[+] Total KCFI call sites discovered: %zu\n", count);
}

static void kernel_status_buf(const uint8_t *buf, size_t size, const char *name) {
	const char *banner = NULL;
	size_t i;
	int kcfi_count = 0;
	bool has_sig_check = false;
	bool sig_neutralized = false;
	bool selinux_permissive = false;
	bool rkp_patched = false;

	printf("====================================================\n");
	printf("  Kernel Security & Image Status: %s\n", name);
	printf("====================================================\n");
	printf("Kernel Payload Size: %zu bytes (%.2f MB)\n", size, (double)size / (1024.0 * 1024.0));

	if (size >= sizeof(struct arm64_image_header)) {
		const struct arm64_image_header *hdr = (const struct arm64_image_header *)buf;
		if (hdr->magic == ARM64_IMAGE_MAGIC) {
			printf("Architecture:        ARM64 (magic 'ARM\\x64')\n");
			printf("Text Offset:         0x%lx\n", (unsigned long)hdr->text_offset);
			printf("Image Size:          0x%lx (%lu bytes)\n", (unsigned long)hdr->image_size, (unsigned long)hdr->image_size);
			printf("Flags:               0x%lx\n", (unsigned long)hdr->flags);
		}
	}

	for (i = 0; i + 14 <= size; i++) {
		if (memcmp(buf + i, "Linux version ", 14) == 0) {
			banner = (const char *)(buf + i);
			break;
		}
	}
	if (banner) {
		char bstr[128];
		size_t blen = 0;
		while (blen < sizeof(bstr) - 1 && banner[blen] && banner[blen] != '\n' && banner[blen] != '\r') blen++;
		memcpy(bstr, banner, blen);
		bstr[blen] = '\0';
		printf("Kernel Banner:       %s\n", bstr);
	}

	{
		bool elf_sig_known = false;
		size_t ksym_fn_off = 0;

		if (size >= sizeof(Elf64_Ehdr) && memcmp(buf, ELFMAG, SELFMAG) == 0 && buf[EI_CLASS] == ELFCLASS64) {
			struct elf64_ctx kctx;
			if (elf64_init_ctx(&kctx, (uint8_t *)buf, size, size, false)) {
				Elf64_Sym sym;
				if (elf64_find_symbol(&kctx, "sig_enforce", &sym, NULL) == 0) {
					size_t var_off = 0;
					bool is_nobits = false;
					if (elf64_sym_file_offset(&kctx, &sym, 1, true, &var_off, &is_nobits) == 0) {
						elf_sig_known = true;
						has_sig_check = true;
						if (is_nobits || buf[var_off] == 0)
							sig_neutralized = true;
					}
				}
				if (elf64_find_symbol(&kctx, "is_module_sig_enforced", &sym, NULL) == 0) {
					size_t fn_off = 0;
					if (elf64_sym_file_offset(&kctx, &sym, 8, false, &fn_off, NULL) == 0) {
						elf_sig_known = true;
						has_sig_check = true;
						if (arm64_is_ret_zero_fn(buf, size, fn_off))
							sig_neutralized = true;
						else if (arm64_is_ret_one_fn(buf, size, fn_off))
							sig_neutralized = false;
					}
				}
				if (elf64_find_symbol(&kctx, "module_sig_check", &sym, NULL) == 0) {
					size_t fn_off = 0;
					if (elf64_sym_file_offset(&kctx, &sym, 8, false, &fn_off, NULL) == 0) {
						elf_sig_known = true;
						has_sig_check = true;
						if (arm64_is_ret_zero_fn(buf, size, fn_off))
							sig_neutralized = true;
					}
				}
				elf64_free_ctx(&kctx);
			}
		}

		{
			struct kimg_kallsyms ks;
			memset(&ks, 0, sizeof(ks));
			if (!(size >= sizeof(Elf64_Ehdr) && memcmp(buf, ELFMAG, SELFMAG) == 0 && buf[EI_CLASS] == ELFCLASS64)) {
				if (kimg_kallsyms_init(&ks, buf, size)) {
					static const char * const st_sig[2] = { "sig_enforce", "is_module_sig_enforced" };
					size_t offs[2] = { 0 };
					bool fnd[2] = { false }, bss[2] = { false };

					printf("Embedded Kallsyms:   Present (%zu symbols, %s)\n", ks.num_syms, ks.abi_desc);
					if (!elf_sig_known) {
						kimg_kallsyms_lookup_many(&ks, st_sig, 2, offs, fnd, bss);
						if (fnd[0] && offs[0] < ks.va_limit) {
							has_sig_check = true;
							sig_neutralized = (bss[0] || buf[offs[0]] == 0);
							elf_sig_known = true;
						}
						if (fnd[1] && !bss[1] && offs[1] + 8 <= size) {
							has_sig_check = true;
							if (arm64_is_ret_zero_fn(buf, size, offs[1]))
								sig_neutralized = true;
							else if (arm64_is_ret_one_fn(buf, size, offs[1]))
								sig_neutralized = false;
							elf_sig_known = true;
						}
					}
				} else {
					printf("Embedded Kallsyms:   NOT PRESENT (nokallsyms)\n");
				}
			}

			if (!elf_sig_known && kimg_find_ksymtab_symbol(buf, size, "is_module_sig_enforced", &ksym_fn_off) == 0) {
				size_t var_off = 0;
				if (arm64_is_ret_zero_fn(buf, size, ksym_fn_off)) {
					has_sig_check = true;
					sig_neutralized = true;
					elf_sig_known = true;
				} else if (arm64_extract_single_bool_addr(buf, size, ksym_fn_off, &var_off)) {
					has_sig_check = true;
					sig_neutralized = (buf[var_off] == 0);
					elf_sig_known = true;
				} else if (arm64_is_ret_one_fn(buf, size, ksym_fn_off)) {
					has_sig_check = true;
					sig_neutralized = false;
					elf_sig_known = true;
				}
			}

			if (!elf_sig_known || sig_neutralized) {
				for (i = 0; i + 16 <= size; i += 4) {
					size_t ldr_pc = 0, target_addr = 0;
					int ldr_rt = 0;
					uint32_t inst3 = arm64_read_u32(buf, i + 12);

					if (arm64_match_inlined_sigenforce_at(buf, 0, size, i, &ldr_pc, &ldr_rt, &target_addr)) {
						has_sig_check = true;
						sig_neutralized = false;
						break;
					}
					if ((inst3 & 0x7fffffe0U) == 0x12800fa0U) {
						uint32_t inst2 = arm64_read_u32(buf, i + 8);
						uint32_t inst1 = arm64_read_u32(buf, i + 4);
						uint32_t inst0 = arm64_read_u32(buf, i);
						int cbz_rt = 0, adrp_rd = 0;
						bool is_cbnz = false, is_64 = false;
						uint64_t page_addr = 0;
						if (arm64_decode_cbz(inst2, (uint64_t)(i + 8), &cbz_rt, &is_cbnz, &is_64, NULL) &&
						    !is_cbnz &&
						    arm64_decode_adrp(inst0, (uint64_t)i, &adrp_rd, &page_addr) &&
						    (inst1 & 0xffffffe0U) == ARM64_MOV_W0_WZR_OPCODE) {
							has_sig_check = true;
							sig_neutralized = true;
							break;
						}
					}
				}
			}
			if (has_sig_check) {
				printf("Module Sig Enforce:  %s\n", sig_neutralized ? "NEUTRALIZED (MOV wzr / disabled)" : "ACTIVE (enforcing)");
			} else {
				printf("Module Sig Enforce:  NOT PRESENT / INACTIVE\n");
			}

			{
				struct elf64_ctx kctx;
				if (elf64_open_symtab_ctx(buf, size, &kctx)) {
					Elf64_Sym sym;
					size_t fn_off = 0;
					bool is_nobits = false;

					if (kctx.ehdr->e_machine == EM_AARCH64) {
						if ((elf64_find_symbol(&kctx, "report_cfi_failure", &sym, NULL) == 0 &&
						     elf64_sym_file_offset(&kctx, &sym, 8, false, &fn_off, NULL) == 0 &&
						     arm64_is_ret_one_fn(buf, size, fn_off)) ||
						    (elf64_find_symbol(&kctx, "__cfi_check", &sym, NULL) == 0 &&
						     elf64_sym_file_offset(&kctx, &sym, 4, false, &fn_off, NULL) == 0 &&
						     arm64_is_void_ret_fn(buf, size, fn_off)) ||
						    (elf64_find_symbol(&kctx, "__cfi_slowpath", &sym, NULL) == 0 &&
						     elf64_sym_file_offset(&kctx, &sym, 4, false, &fn_off, NULL) == 0 &&
						     arm64_is_void_ret_fn(buf, size, fn_off))) {
							kcfi_count++;
						}

						if ((elf64_find_symbol(&kctx, "selinux_is_enforced", &sym, NULL) == 0 ||
						     elf64_find_symbol(&kctx, "enforcing_enabled", &sym, NULL) == 0) &&
						    elf64_sym_file_offset(&kctx, &sym, 8, false, &fn_off, NULL) == 0 &&
						    arm64_is_ret_zero_fn(buf, size, fn_off)) {
							selinux_permissive = true;
						}
						if (elf64_find_symbol(&kctx, "rkp_init", &sym, NULL) == 0 &&
						    elf64_sym_file_offset(&kctx, &sym, 4, false, &fn_off, NULL) == 0 &&
						    arm64_is_void_ret_fn(buf, size, fn_off)) {
							rkp_patched = true;
						}
					}

					if (elf64_find_symbol(&kctx, "selinux_enforcing", &sym, NULL) == 0 &&
					    elf64_sym_file_offset(&kctx, &sym, 1, true, &fn_off, &is_nobits) == 0 &&
					    (is_nobits || buf[fn_off] == 0)) {
						selinux_permissive = true;
					}
					elf64_free_ctx(&kctx);
				} else {
					int raw_kcfi = 0, raw_leg = 0;
					bool dummy_mod = false, raw_perm = false;
					if (kimg_analyze_cfi_raw((uint8_t *)buf, 0, size, kimg_va_limit(buf, size),
					                         ks.initialized ? &ks : NULL, false, &raw_kcfi, &raw_leg)) {
						kcfi_count += raw_kcfi + raw_leg;
					}
					if (kimg_analyze_selinux_raw((uint8_t *)buf, 0, size, kimg_va_limit(buf, size),
					                             ks.initialized ? &ks : NULL, false, &dummy_mod, &raw_perm) &&
					    raw_perm) {
						selinux_permissive = true;
					}
					if (ks.initialized) {
						static const char * const rk_s[1] = { "rkp_init" };
						size_t ro[1] = { 0 };
						bool rf[1] = { false }, rb[1] = { false };
						kimg_kallsyms_lookup_many(&ks, rk_s, 1, ro, rf, rb);
						if (rf[0] && !rb[0] && ro[0] + 4 <= size && arm64_is_void_ret_fn(buf, size, ro[0]))
							rkp_patched = true;
					}
				}
			}

			for (i = 0; i + 16 <= size; i += 4) {
				uint32_t inst0 = arm64_read_u32(buf, i);
				if (inst0 == ARM64_CMP_W0_1) {
					uint32_t inst1 = arm64_read_u32(buf, i + 4);
					uint32_t inst2 = arm64_read_u32(buf, i + 8);
					uint32_t inst3 = arm64_read_u32(buf, i + 12);
					if (inst1 == ARM64_B_EQ_40 && inst2 == ARM64_CMP_W0_2) {
						if (inst3 == ARM64_B_TO_SKIP) kcfi_count++;
					}
				}
			}
			printf("KCFI Skip Status:    %s\n", (kcfi_count > 0) ? "NEUTRALIZED (B to skip)" : "STANDARD (or N/A)");

			for (i = 0; i + 30 <= size; i++) {
				if (memcmp(buf + i, "androidboot.selinux=permissive", 30) == 0) {
					selinux_permissive = true;
					break;
				}
			}
			printf("SELinux Default:     %s\n", selinux_permissive ? "PERMISSIVE" : "ENFORCING");

			for (i = 0; i + 8 <= size; i++) {
				if (memcmp(buf + i, "rkp_skip", 8) == 0) {
					rkp_patched = true;
					break;
				}
			}
			if (rkp_patched) {
				printf("Samsung RKP:         NEUTRALIZED (rkp_skip)\n");
			}
		}
	}

	{
		char vermagic[256];
		struct module_layout_probe probe;
		vermagic[0] = '\0';
		extract_vermagic_from_buffer(buf, size, vermagic, sizeof(vermagic));
		if (vermagic[0]) {
			printf("Kernel Vermagic:     %s\n", vermagic);
		}

		memset(&probe, 0, sizeof(probe));
		if (probe_module_layout_from_buffer(buf, size, &probe) == 0 && probe.found) {
			printf("Module ABI Engine:   %s\n", probe.has_btf ? "BTF Introspected" : "Silicon Disassembly / Invariant");
			if (probe.mod_size > 0)
				printf("  • sizeof(struct module) : %zu bytes (0x%zx)\n", probe.mod_size, probe.mod_size);
			if (probe.init_off > 0)
				printf("  • offsetof(init)        : 0x%zx (%zu bytes)\n", probe.init_off, probe.init_off);
			if (probe.exit_off > 0)
				printf("  • offsetof(exit)        : 0x%zx (%zu bytes)\n", probe.exit_off, probe.exit_off);
			if (probe.core_layout_off > 0)
				printf("  • offsetof(%s) : 0x%zx (%zu bytes)\n",
				       probe.has_mod_memory ? "mem (Linux 6.4+)" : "core_layout",
				       probe.core_layout_off, probe.core_layout_off);
		}
	}
	printf("====================================================\n");
}

static int magiskboot_kernel_op(const char *image, const char *action, int argc, char **argv) {
	boot_img_t boot;
	bool is_boot_img = false;
	uint8_t *k_data = NULL;
	size_t k_size = 0;
	uint8_t k_fmt = BOOT_FMT_UNKNOWN;
	char tmp_kdecomp[PATH_MAX];
	int kd_fd = -1;
	struct stat kd_st;
	bool modified = false;
	const char *outfile = NULL;
	char final_target[PATH_MAX];
	char tmp_out_boot[PATH_MAX + 64];

	bool do_sigenforce = false;
	bool do_cfi = false;
	bool do_permissive = false;
	bool do_rkp = false;
	const char *hex_from = NULL;
	const char *hex_to = NULL;
	bool do_hash_scan = false;

	static const char k_acts[] ALIGN1 =
		"status\0"
		"info\0"
		"sigenforce\0"
		"patch-sigenforce\0"
		"nosig\0"
		"cfi\0"
		"patch-cfi\0"
		"de-enforce\0"
		"permissive\0"
		"disable-rkp\0"
		"rkp\0"
		"cfi-hash\0"
		"hexpatch\0"
		"patch\0"
		"patch-all\0";
	enum {
		K_ACT_status = 0,
		K_ACT_info,
		K_ACT_sigenforce,
		K_ACT_patch_sigenforce,
		K_ACT_nosig,
		K_ACT_cfi,
		K_ACT_patch_cfi,
		K_ACT_de_enforce,
		K_ACT_permissive,
		K_ACT_disable_rkp,
		K_ACT_rkp,
		K_ACT_cfi_hash,
		K_ACT_hexpatch,
		K_ACT_patch,
		K_ACT_patch_all,
	};

	if (!image || !action) return 1;

	/* Parse subcommand & options */
	switch (index_in_strings(k_acts, action)) {
	case K_ACT_status:
	case K_ACT_info:
		/* read-only status */
		break;
	case K_ACT_sigenforce:
	case K_ACT_patch_sigenforce:
	case K_ACT_nosig:
		do_sigenforce = true;
		if (argc >= 4 && (strcmp(argv[1], "patch-sigenforce") == 0 || strcmp(argv[1], "--patch-sigenforce") == 0)) {
			if (argv[3][0] != '-') outfile = argv[3];
		} else if (argc >= 5 && argv[4][0] != '-') {
			outfile = argv[4];
		}
		break;
	case K_ACT_cfi:
	case K_ACT_patch_cfi:
		do_cfi = true;
		if (argc >= 4 && (strcmp(argv[1], "patch-cfi") == 0 || strcmp(argv[1], "--patch-cfi") == 0)) {
			if (argv[3][0] != '-') outfile = argv[3];
		} else if (argc >= 5 && argv[4][0] != '-') {
			outfile = argv[4];
		}
		break;
	case K_ACT_de_enforce:
		do_sigenforce = true;
		do_cfi = true;
		if (argc >= 4 && (strcmp(argv[1], "de-enforce") == 0 || strcmp(argv[1], "--de-enforce") == 0)) {
			if (argc >= 4 && argv[3][0] != '-') outfile = argv[3];
		} else if (argc >= 5 && argv[4][0] != '-') {
			outfile = argv[4];
		}
		break;
	case K_ACT_permissive:
		do_permissive = true;
		if (argc >= 4 && (strcmp(argv[1], "permissive") == 0 || strcmp(argv[1], "--permissive") == 0)) {
			if (argc >= 4 && argv[3][0] != '-') outfile = argv[3];
		} else if (argc >= 5 && argv[4][0] != '-') {
			outfile = argv[4];
		}
		break;
	case K_ACT_disable_rkp:
	case K_ACT_rkp:
		do_rkp = true;
		if (argc >= 4 && (strcmp(argv[1], "disable-rkp") == 0 || strcmp(argv[1], "--disable-rkp") == 0)) {
			if (argc >= 4 && argv[3][0] != '-') outfile = argv[3];
		} else if (argc >= 5 && argv[4][0] != '-') {
			outfile = argv[4];
		}
		break;
	case K_ACT_cfi_hash:
		do_hash_scan = true;
		break;
	case K_ACT_hexpatch:
		if (argc < 6) {
			bb_error_msg("usage: magiskboot kernel <image> hexpatch <from_hex> <to_hex> [out]");
			return 1;
		}
		hex_from = argv[4];
		hex_to = argv[5];
		if (argc >= 7 && argv[6][0] != '-') outfile = argv[6];
		break;
	case K_ACT_patch:
	case K_ACT_patch_all: {
		int i;
		for (i = 4; i < argc; i++) {
			if (strcmp(argv[i], "--sigenforce") == 0 || strcmp(argv[i], "--no-module-verify") == 0 ||
			    strcmp(argv[i], "--de-enforce") == 0) {
				do_sigenforce = true;
			} else if (strcmp(argv[i], "--cfi") == 0) {
				do_cfi = true;
			} else if (strcmp(argv[i], "--permissive") == 0) {
				do_permissive = true;
			} else if (strcmp(argv[i], "--disable-rkp") == 0 || strcmp(argv[i], "--rkp") == 0) {
				do_rkp = true;
			} else if (strcmp(argv[i], "--all") == 0) {
				do_sigenforce = true;
				do_cfi = true;
				do_permissive = true;
				do_rkp = true;
			} else if (strcmp(argv[i], "--hex") == 0) {
				if (i + 2 < argc) {
					hex_from = argv[i + 1];
					hex_to = argv[i + 2];
					i += 2;
				} else {
					bb_error_msg("--hex requires <from_hex> <to_hex>");
					return 1;
				}
			} else if (argv[i][0] != '-' && !outfile) {
				outfile = argv[i];
			}
		}
		if (strcmp(action, "patch-all") == 0) {
			do_sigenforce = true;
			do_cfi = true;
			do_permissive = true;
			do_rkp = true;
		}
		break;
	}
	default:
		bb_error_msg("unknown kernel action '%s' (supported: status, patch, sigenforce, cfi, de-enforce, permissive, rkp, hexpatch, cfi-hash)", action);
		return 1;
	}

	/* Try opening image as Android Boot Image */
	if (boot_img_parse(&boot, image)) {
		is_boot_img = true;
		if (!boot.kernel || boot.kernel_size == 0) {
			bb_error_msg("no kernel section found in boot image '%s'", image);
			boot_img_free(&boot);
			return 1;
		}
		k_fmt = boot.k_fmt;
		snprintf(tmp_kdecomp, sizeof(tmp_kdecomp), "%s.kraw.%d", image, (int)getpid());
		kd_fd = open3_or_warn(tmp_kdecomp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (kd_fd < 0) {
			boot_img_free(&boot);
			return 1;
		}
		if (boot_fmt_compressed(k_fmt)) {
			bb_decompress_data(k_fmt, boot.kernel, boot.kernel_size, kd_fd);
		} else {
			full_write(kd_fd, boot.kernel, boot.kernel_size);
		}
	} else {
		int in_fd = open_or_warn(image, O_RDONLY | O_CLOEXEC);
		struct stat st;
		uint8_t *in_map;

		if (in_fd < 0 || fstat(in_fd, &st) < 0 || st.st_size < 16) {
			if (in_fd >= 0) close(in_fd);
			return 1;
		}
		in_map = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, in_fd, 0);
		close(in_fd);
		if (in_map == MAP_FAILED) {
			bb_perror_msg("mmap failed");
			return 1;
		}
		k_fmt = boot_check_fmt(in_map, st.st_size);

		snprintf(tmp_kdecomp, sizeof(tmp_kdecomp), "%s.kraw.%d", image, (int)getpid());
		kd_fd = open3_or_warn(tmp_kdecomp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (kd_fd < 0) {
			munmap(in_map, st.st_size);
			return 1;
		}
		if (boot_fmt_compressed(k_fmt)) {
			bb_decompress_data(k_fmt, in_map, st.st_size, kd_fd);
		} else {
			full_write(kd_fd, in_map, st.st_size);
		}
		munmap(in_map, st.st_size);
	}

	if (fstat(kd_fd, &kd_st) < 0 || kd_st.st_size <= 0) {
		bb_error_msg("failed to obtain kernel payload from '%s'", image);
		close(kd_fd);
		unlink(tmp_kdecomp);
		if (is_boot_img) boot_img_free(&boot);
		return 1;
	}
	k_size = (size_t)kd_st.st_size;

	k_data = mmap(NULL, k_size, PROT_READ | PROT_WRITE, MAP_SHARED, kd_fd, 0);
	if (k_data == MAP_FAILED) {
		bb_perror_msg("mmap failed for kernel payload");
		close(kd_fd);
		unlink(tmp_kdecomp);
		if (is_boot_img) boot_img_free(&boot);
		return 1;
	}

	/* Read-only inspections */
	if (strcmp(action, "status") == 0 || strcmp(action, "info") == 0) {
		kernel_status_buf(k_data, k_size, image);
		munmap(k_data, k_size);
		close(kd_fd);
		unlink(tmp_kdecomp);
		if (is_boot_img) boot_img_free(&boot);
		return 0;
	}

	if (do_hash_scan) {
		scan_kcfi_hashes(k_data, k_size);
		munmap(k_data, k_size);
		close(kd_fd);
		unlink(tmp_kdecomp);
		if (is_boot_img) boot_img_free(&boot);
		return 0;
	}

	/* Apply patches */
	if (do_sigenforce) {
		int chks = 0, sets = 0;
		bool already_disabled = false;
		if (patch_sigenforce_buf(k_data, k_size, &chks, &sets, &already_disabled)) {
			if (chks > 0 || sets > 0) {
				fprintf(stderr, "[+] Signature enforcement neutralized (checks: %d, setters: %d)\n", chks, sets);
			} else if (already_disabled) {
				fprintf(stderr, "[*] Signature enforcement already neutralized/disabled\n");
			}
			if (chks > 0 || sets > 0 || (already_disabled && outfile && outfile[0] != '\0')) {
				modified = true;
			}
		}
	}

	if (do_cfi) {
		int kcfi = 0, leg = 0;
		if (patch_cfi_buf(k_data, k_size, &kcfi, &leg)) {
			fprintf(stderr, "[+] Control Flow Integrity neutralized (KCFI: %d, Legacy: %d)\n", kcfi, leg);
			modified = true;
		}
	}

	if (do_permissive) {
		if (patch_selinux_permissive(k_data, k_size)) {
			modified = true;
		}
	}

	if (do_rkp) {
		if (patch_samsung_rkp(k_data, k_size)) {
			modified = true;
		}
	}

	if (hex_from && hex_to) {
		if (hexpatch_buffer(k_data, k_size, hex_from, hex_to)) {
			modified = true;
		}
	}

	msync(k_data, k_size, MS_SYNC);
	munmap(k_data, k_size);
	close(kd_fd);

	if (!modified) {
		fprintf(stderr, "[!] No kernel modifications were required or matched\n");
		unlink(tmp_kdecomp);
		if (is_boot_img) boot_img_free(&boot);
		return 0;
	}

	/* Determine destination */
	if (outfile && outfile[0] != '\0') {
		safe_strncpy(final_target, outfile, sizeof(final_target));
	} else {
		safe_strncpy(final_target, image, sizeof(final_target));
	}

	snprintf(tmp_out_boot, sizeof(tmp_out_boot), "%s.tmp.XXXXXX", final_target);
	close(xmkstemp(tmp_out_boot));

	if (is_boot_img) {
		char tmp_new_k[PATH_MAX];
		const char *k_payload_path = tmp_kdecomp;
		int out_fd;
		uint32_t page_sz;
		size_t hdr_pad;
		uint32_t kernel_sz = 0;
		uint32_t ramdisk_sz = 0;
		uint32_t second_sz, extra_sz, recov_dtbo_sz, dtb_sz, bootconfig_sz;

		if (boot_fmt_compressed(k_fmt)) {
			aimg_tmp_path(tmp_new_k, sizeof(tmp_new_k), "mb_kcomp");
			close(xmkstemp(tmp_new_k));
			if (compress_file_format(tmp_kdecomp, tmp_new_k, k_fmt) != 0) {
				bb_error_msg("failed to recompress kernel payload");
				unlink(tmp_kdecomp);
				boot_img_free(&boot);
				return 1;
			}
			k_payload_path = tmp_new_k;
		}

		out_fd = open3_or_warn(tmp_out_boot, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		if (out_fd < 0) {
			unlink(tmp_kdecomp);
			if (k_payload_path == tmp_new_k) unlink(tmp_new_k);
			boot_img_free(&boot);
			return 1;
		}

		page_sz = dyn_hdr_page_size(&boot.hdr);
		hdr_pad = align_to(boot.hdr.raw_sz, page_sz);
		lseek(out_fd, hdr_pad, SEEK_SET);

		/* 1. Write kernel section */
		copy_file_section(out_fd, k_payload_path, page_sz, &kernel_sz);
		if (boot.kernel_dtb && boot.kernel_dtb_size > 0) {
			size_t rem;
			full_write(out_fd, boot.kernel_dtb, boot.kernel_dtb_size);
			kernel_sz += (uint32_t)boot.kernel_dtb_size;
			rem = kernel_sz % page_sz;
			if (rem > 0) {
				static const uint8_t zeros[4096] = {0};
				full_write(out_fd, zeros, page_sz - rem);
			}
		}
		*dyn_hdr_kernel_size(&boot.hdr) = kernel_sz;
		unlink(tmp_kdecomp);
		if (k_payload_path == tmp_new_k) unlink(tmp_new_k);

		/* 2. Write ramdisk section */
		ramdisk_sz = (uint32_t)boot.ramdisk_size;
		if (boot.ramdisk && ramdisk_sz > 0) {
			size_t rem;
			full_write(out_fd, boot.ramdisk, ramdisk_sz);
			rem = ramdisk_sz % page_sz;
			if (rem > 0) {
				static const uint8_t zeros[4096] = {0};
				full_write(out_fd, zeros, page_sz - rem);
			}
		}
		*dyn_hdr_ramdisk_size(&boot.hdr) = ramdisk_sz;

		/* 3. Write remaining sections from memory */
		second_sz = (uint32_t)boot.second_size;
		if (boot.second && second_sz > 0) {
			size_t rem;
			full_write(out_fd, boot.second, second_sz);
			rem = second_sz % page_sz;
			if (rem > 0) {
				static const uint8_t zeros[4096] = {0};
				full_write(out_fd, zeros, page_sz - rem);
			}
		}

		extra_sz = (uint32_t)boot.extra_size;
		if (boot.extra && extra_sz > 0) {
			size_t rem;
			full_write(out_fd, boot.extra, extra_sz);
			rem = extra_sz % page_sz;
			if (rem > 0) {
				static const uint8_t zeros[4096] = {0};
				full_write(out_fd, zeros, page_sz - rem);
			}
		}

		recov_dtbo_sz = (uint32_t)boot.recovery_dtbo_size;
		if (boot.recovery_dtbo && recov_dtbo_sz > 0) {
			size_t rem;
			full_write(out_fd, boot.recovery_dtbo, recov_dtbo_sz);
			rem = recov_dtbo_sz % page_sz;
			if (rem > 0) {
				static const uint8_t zeros[4096] = {0};
				full_write(out_fd, zeros, page_sz - rem);
			}
		}

		dtb_sz = (uint32_t)boot.dtb_size;
		if (boot.dtb && dtb_sz > 0) {
			size_t rem;
			full_write(out_fd, boot.dtb, dtb_sz);
			rem = dtb_sz % page_sz;
			if (rem > 0) {
				static const uint8_t zeros[4096] = {0};
				full_write(out_fd, zeros, page_sz - rem);
			}
		}

		bootconfig_sz = (uint32_t)boot.bootconfig_size;
		if (boot.bootconfig && bootconfig_sz > 0) {
			size_t rem;
			full_write(out_fd, boot.bootconfig, bootconfig_sz);
			rem = bootconfig_sz % page_sz;
			if (rem > 0) {
				static const uint8_t zeros[4096] = {0};
				full_write(out_fd, zeros, page_sz - rem);
			}
		}

		/* 4. Recalculate SHA ID */
		dyn_hdr_recalc_id(&boot.hdr, out_fd, hdr_pad, page_sz,
		                  kernel_sz, ramdisk_sz, second_sz, extra_sz,
		                  recov_dtbo_sz, dtb_sz);

		/* 5. Handle AVB footer */
		if ((boot.flags & BOOT_FLAG_AVB) && boot.avb_footer) {
			uint64_t orig_vbmeta_off = SWAP_BE64(boot.avb_footer->vbmeta_offset);
			uint64_t orig_vbmeta_sz = SWAP_BE64(boot.avb_footer->vbmeta_size);
			if (orig_vbmeta_sz > 0 && orig_vbmeta_off + orig_vbmeta_sz <= boot.map_sz) {
				struct avb_footer new_footer;
				size_t rem;
				off_t aosp_img_size = lseek(out_fd, 0, SEEK_CUR);
				off_t new_vbmeta_off;

				rem = (size_t)aosp_img_size % 4096;
				if (rem > 0) {
					static const uint8_t zeros[4096] = {0};
					full_write(out_fd, zeros, 4096 - rem);
				}
				new_vbmeta_off = lseek(out_fd, 0, SEEK_CUR);
				full_write(out_fd, (const uint8_t *)boot.map_ptr + orig_vbmeta_off, orig_vbmeta_sz);
				rem = (size_t)orig_vbmeta_sz % 4096;
				if (rem > 0) {
					static const uint8_t zeros[4096] = {0};
					full_write(out_fd, zeros, 4096 - rem);
				}
				memcpy(&new_footer, boot.avb_footer, sizeof(new_footer));
				new_footer.original_image_size = SWAP_BE64((uint64_t)aosp_img_size);
				new_footer.vbmeta_offset = SWAP_BE64((uint64_t)new_vbmeta_off);
				new_footer.vbmeta_size = boot.avb_footer->vbmeta_size;
				full_write(out_fd, &new_footer, sizeof(new_footer));
			}
		}

		/* 6. Write finalized header at offset 0 */
		lseek(out_fd, 0, SEEK_SET);
		full_write(out_fd, boot.hdr.raw, boot.hdr.raw_sz);
		if (hdr_pad > boot.hdr.raw_sz) {
			static const uint8_t zeros[4096] = {0};
			full_write(out_fd, zeros, hdr_pad - boot.hdr.raw_sz);
		}

		close(out_fd);
		boot_img_free(&boot);

		if (safe_rename_or_copy(tmp_out_boot, final_target) != 0) {
			bb_perror_msg("failed to update '%s'", final_target);
			unlink(tmp_out_boot);
			return 1;
		}

		fprintf(stderr, "[+] Successfully updated boot image kernel -> '%s'\n", final_target);
		return 0;
	} else {
		/* Standalone kernel output */
		if (boot_fmt_compressed(k_fmt)) {
			if (compress_file_format(tmp_kdecomp, tmp_out_boot, k_fmt) != 0) {
				bb_error_msg("failed to recompress kernel payload");
				unlink(tmp_kdecomp);
				return 1;
			}
			unlink(tmp_kdecomp);
		} else {
			if (safe_rename_or_copy(tmp_kdecomp, tmp_out_boot) != 0) {
				bb_perror_msg("failed to create '%s'", tmp_out_boot);
				unlink(tmp_kdecomp);
				return 1;
			}
		}

		if (safe_rename_or_copy(tmp_out_boot, final_target) != 0) {
			bb_perror_msg("failed to update '%s'", final_target);
			unlink(tmp_out_boot);
			return 1;
		}

		fprintf(stderr, "[+] Successfully updated kernel -> '%s'\n", final_target);
		return 0;
	}
}


