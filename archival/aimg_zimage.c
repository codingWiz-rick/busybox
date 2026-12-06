/* vi: set sw=4 ts=4: */
/*
 * aimg_zimage.c — ARM32 Linux zImage Parser, Unpacker, and Relocating Repacker
 *
 * Included directly by archival/aimg.c.
 * Ports the 3-tier piggy boundary detection, LC0/LC1/tag-table relocation,
 * R_ARM_GOTPC literal pool patching, and GOT pointer relocation for ARM32
 * self-extracting zImage kernels.
 */

struct aimg_zimage {
	const uint8_t *head;
	size_t head_len;
	const uint8_t *piggy;
	size_t piggy_len;
	const uint8_t *tail;
	size_t tail_len;
	boot_format_t fmt;
	uint32_t off_inflated_size;
	uint32_t off_lc0;
	uint32_t off_lc1;
	uint32_t off_table;
};

static uint32_t zim_u32(const uint8_t *buf, size_t len, size_t off)
{
	if (off + 4 > len)
		return 0;
	return (uint32_t)buf[off]
		| ((uint32_t)buf[off + 1] << 8)
		| ((uint32_t)buf[off + 2] << 16)
		| ((uint32_t)buf[off + 3] << 24);
}

static void zim_put_u32(uint8_t *buf, size_t len, size_t off, uint32_t val)
{
	if (off + 4 > len)
		return;
	buf[off]     = val & 0xff;
	buf[off + 1] = (val >> 8) & 0xff;
	buf[off + 2] = (val >> 16) & 0xff;
	buf[off + 3] = (val >> 24) & 0xff;
}

static bool zim_valid_piggy_end(size_t total_len, size_t hdr_sz, size_t cand, size_t got_start)
{
	if (cand <= hdr_sz + 4 || cand > total_len)
		return false;
	if (got_start != 0 && ((cand + 3) & ~(size_t)3) != got_start)
		return false;
	return true;
}

static bool aimg_zimage_parse(const uint8_t *zimg, size_t len, struct aimg_zimage *out)
{
	uint32_t magic, start, end, table_magic, table_offset;
	size_t piggy_off = 0, curr;
	boot_format_t fmt = BOOT_FMT_UNKNOWN;
	size_t head_len, got_start = 0, got_end = 0, total_zimage_sz, piggy_end;
	uint32_t off_lc0 = 0, off_lc1 = 0, off_table = 0, off_inflated_size = 0;
	size_t off;

	memset(out, 0, sizeof(*out));
	if (!zimg || len < 0x3C)
		return false;

	magic = zim_u32(zimg, len, 0x24);
	if (magic != 0x016f2818U)
		return false;

	start = zim_u32(zimg, len, 0x28);
	end = zim_u32(zimg, len, 0x2C);
	table_magic = zim_u32(zimg, len, 0x34);
	table_offset = zim_u32(zimg, len, 0x38);

	/* Scan 4-byte aligned offsets first, then unaligned fallback */
	for (curr = 0x28; curr < len; curr += 4) {
		uint8_t f = boot_check_fmt(zimg + curr, len - curr);
		if (boot_fmt_compressed(f)) {
			piggy_off = curr;
			fmt = (boot_format_t)f;
			break;
		}
	}
	if (piggy_off == 0) {
		for (curr = 0x28; curr < len; curr++) {
			uint8_t f = boot_check_fmt(zimg + curr, len - curr);
			if (boot_fmt_compressed(f)) {
				piggy_off = curr;
				fmt = (boot_format_t)f;
				break;
			}
		}
	}
	if (piggy_off == 0)
		return false;

	head_len = piggy_off;

	/* Scan LC0 position table */
	if (head_len >= 32) {
		for (off = 0x20; off + 32 <= head_len; off += 4) {
			uint32_t p0 = zim_u32(zimg, head_len, off);
			if (p0 == (uint32_t)off + start) {
				uint32_t p1 = zim_u32(zimg, head_len, off + 4);
				uint32_t p2 = zim_u32(zimg, head_len, off + 8);
				if (p1 >= head_len && p2 >= p1) {
					uint32_t lc0_4 = zim_u32(zimg, head_len, off + 16);
					uint32_t lc0_5 = zim_u32(zimg, head_len, off + 20);
					uint32_t lc0_6 = zim_u32(zimg, head_len, off + 24);
					off_lc0 = (uint32_t)off;
					if (lc0_5 <= lc0_6 && lc0_6 <= p1 && lc0_5 > start) {
						got_start = (size_t)(lc0_5 - start);
						got_end = (size_t)(lc0_6 - start);
					} else if (lc0_4 <= lc0_5 && lc0_5 <= p1 && lc0_4 > start) {
						got_start = (size_t)(lc0_4 - start);
						got_end = (size_t)(lc0_5 - start);
					}
					break;
				}
			}
		}
	}

	total_zimage_sz = (end > start && (size_t)(end - start) <= len)
			? (size_t)(end - start) : len;
	piggy_end = len;

	/* Strategy 1: .table (_magic_table) TagKernelSize (0x5a534c4b) */
	if ((table_magic == 0x45454545U || table_magic == 0x45455358U || table_magic == 0x20425444U)
	 && table_offset > 0 && table_offset < head_len) {
		size_t tbl_off = table_offset;
		while (tbl_off + 8 <= head_len) {
			uint32_t num_words = zim_u32(zimg, head_len, tbl_off);
			uint32_t tag;
			if (num_words == 0)
				break;
			tag = zim_u32(zimg, head_len, tbl_off + 4);
			if (tag == 0x5a534c4bU && num_words >= 3
			 && (size_t)num_words <= (head_len - tbl_off) / 4) {
				uint32_t piggy_size_addr = zim_u32(zimg, head_len, tbl_off + 8);
				size_t cand = (size_t)(piggy_size_addr - start + 4U);
				if (zim_valid_piggy_end(len, head_len, cand, got_start)) {
					piggy_end = cand;
					off_table = (uint32_t)(tbl_off + 8);
					break;
				}
			}
			if ((size_t)num_words > (head_len - tbl_off) / 4)
				break;
			tbl_off += (size_t)num_words * 4;
		}
	}

	/* Strategy 2: GOT bounds scan */
	if (piggy_end == len) {
		size_t min_piggy_end = (total_zimage_sz > 0x200) ? (total_zimage_sz - 0x200) : head_len;
		if (got_start >= head_len && got_end <= total_zimage_sz && got_start <= got_end) {
			size_t lim = got_end;
			if (lim + 4 > total_zimage_sz)
				lim = total_zimage_sz >= 4 ? total_zimage_sz - 4 : 0;
			for (off = got_start; off <= lim; off += 4) {
				size_t val = (size_t)(zim_u32(zimg, len, off) - start);
				if (val > min_piggy_end && val < total_zimage_sz) {
					piggy_end = val;
					break;
				}
			}
		}
	}

	/* Strategy 3: Last 16 dwords scan */
	if (piggy_end == len && total_zimage_sz > 64) {
		size_t min_tail_end = (total_zimage_sz > 0xFF) ? (total_zimage_sz - 0xFF) : head_len;
		size_t i;
		for (i = 1; i <= 16; i++) {
			size_t pos = total_zimage_sz - i * 4;
			size_t val = (size_t)(zim_u32(zimg, len, pos) - start);
			if (val > min_tail_end && val < total_zimage_sz) {
				piggy_end = val;
				break;
			}
		}
	}

	if (piggy_end != len && head_len >= 4) {
		for (off = 0x20; off + 4 <= head_len; off += 4) {
			uint32_t val = zim_u32(zimg, head_len, off);
			if ((uint32_t)off + val + 4U == (uint32_t)piggy_end) {
				off_inflated_size = (uint32_t)off;
				break;
			}
		}
	}

	if (piggy_end == len || piggy_end <= head_len)
		return false;

	if (head_len >= 8) {
		for (off = 0x20; off + 8 <= head_len; off += 4) {
			uint32_t p1 = zim_u32(zimg, head_len, off + 4);
			if (p1 + (uint32_t)off + start == end) {
				off_lc1 = (uint32_t)off;
				break;
			}
		}
	}

	out->head = zimg;
	out->head_len = head_len;
	out->piggy = zimg + head_len;
	out->piggy_len = piggy_end - head_len;
	out->tail = zimg + piggy_end;
	out->tail_len = len - piggy_end;
	out->fmt = fmt;
	out->off_inflated_size = off_inflated_size;
	out->off_lc0 = off_lc0;
	out->off_lc1 = off_lc1;
	out->off_table = off_table;

	if (out->piggy_len == 0 || (fmt != BOOT_FMT_GZIP && out->piggy_len < 4))
		return false;

	return true;
}

static uint8_t *aimg_zimage_new_head(const struct aimg_zimage *z, size_t payload_sz, size_t *out_len)
{
	uint8_t *h = xmalloc(z->head_len);
	uint32_t start, orig_piggy_end, orig_got_start, new_piggy_end, new_got_start, delta_got;
	uint32_t got_start = 0, got_end = 0;
	size_t off;

	memcpy(h, z->head, z->head_len);
	*out_len = z->head_len;
	if (z->head_len == 0 || payload_sz == 0 || payload_sz == z->piggy_len)
		return h;

	start = zim_u32(z->head, z->head_len, 0x28);
	orig_piggy_end = (uint32_t)z->head_len + (uint32_t)z->piggy_len + start;
	orig_got_start = (orig_piggy_end + 3U) & ~3U;
	new_piggy_end = (uint32_t)z->head_len + (uint32_t)payload_sz + start;
	new_got_start = (new_piggy_end + 3U) & ~3U;
	delta_got = new_got_start - orig_got_start;

	zim_put_u32(h, z->head_len, 0x2C, zim_u32(h, z->head_len, 0x2C) + delta_got);

	if (z->off_inflated_size != 0) {
		uint32_t val = zim_u32(h, z->head_len, z->off_inflated_size);
		zim_put_u32(h, z->head_len, z->off_inflated_size, val + delta_got);
	}

	if (z->off_lc0 != 0) {
		int i;
		for (i = 1; i < 8; i++) {
			size_t eoff = z->off_lc0 + (size_t)i * 4;
			uint32_t val = zim_u32(h, z->head_len, eoff);
			if (val == orig_piggy_end - 4U)
				zim_put_u32(h, z->head_len, eoff, new_piggy_end - 4U);
			else if (val >= (uint32_t)z->head_len + start)
				zim_put_u32(h, z->head_len, eoff, val + delta_got);
		}
	}

	if (z->off_lc1 != 0) {
		uint32_t v0 = zim_u32(h, z->head_len, z->off_lc1);
		uint32_t v1 = zim_u32(h, z->head_len, z->off_lc1 + 4);
		zim_put_u32(h, z->head_len, z->off_lc1, v0 + delta_got);
		zim_put_u32(h, z->head_len, z->off_lc1 + 4, v1 + delta_got);
	}

	if (z->off_table != 0) {
		uint32_t val = zim_u32(h, z->head_len, z->off_table);
		zim_put_u32(h, z->head_len, z->off_table, val + delta_got);
	}

	if (z->off_lc0 != 0) {
		uint32_t lc0_1 = zim_u32(z->head, z->head_len, z->off_lc0 + 4);
		uint32_t lc0_4 = zim_u32(z->head, z->head_len, z->off_lc0 + 16);
		uint32_t lc0_5 = zim_u32(z->head, z->head_len, z->off_lc0 + 20);
		uint32_t lc0_6 = zim_u32(z->head, z->head_len, z->off_lc0 + 24);
		if (lc0_5 <= lc0_6 && lc0_6 <= lc0_1 && lc0_5 > start) {
			got_start = lc0_5;
			got_end = lc0_6;
		} else if (lc0_4 <= lc0_5 && lc0_5 <= lc0_1 && lc0_4 > start) {
			got_start = lc0_4;
			got_end = lc0_5;
		}
	}

	if (got_start != 0 && got_end != 0) {
		for (off = 0; off + 4 <= z->head_len; off += 4) {
			uint32_t insn = zim_u32(h, z->head_len, off);
			if ((insn & 0x0fe00000U) == 0x00800000U && ((insn >> 16) & 0xfU) == 0xfU) {
				uint32_t rm = insn & 0xfU;
				size_t lookback = off >= 128 ? off - 128 : 0;
				size_t prev_off;
				for (prev_off = lookback; prev_off < off; prev_off += 4) {
					uint32_t prev_insn = zim_u32(h, z->head_len, prev_off);
					if ((prev_insn & 0x0f7f0000U) == 0x051f0000U) {
						uint32_t rt = (prev_insn >> 12) & 0xfU;
						if (rt == rm) {
							bool u = ((prev_insn >> 23) & 1U) != 0;
							size_t imm = prev_insn & 0xfffU;
							size_t lit_addr = u ? (prev_off + 8 + imm)
									    : ((prev_off + 8 >= imm) ? (prev_off + 8 - imm) : z->head_len);
							if (lit_addr + 4 <= z->head_len) {
								uint32_t val = zim_u32(h, z->head_len, lit_addr);
								uint32_t target = (uint32_t)off + 8U + val + start;
								uint32_t gs_lo = got_start >= 0x20 ? got_start - 0x20 : 0;
								if (target >= gs_lo && target <= got_end + 0x20)
									zim_put_u32(h, z->head_len, lit_addr, val + delta_got);
							}
						}
					}
				}
			}
		}
	}

	return h;
}

static uint8_t *aimg_zimage_new_tail(const struct aimg_zimage *z, size_t payload_sz, size_t *out_len)
{
	uint32_t start, orig_piggy_end, orig_got_start, new_piggy_end, new_got_start, delta_got;
	size_t orig_pad_sz, new_pad_sz, rest_len, total_len, i;
	uint8_t *res;

	if (z->tail_len == 0 || payload_sz == 0 || payload_sz == z->piggy_len) {
		*out_len = z->tail_len;
		if (z->tail_len == 0)
			return NULL;
		res = xmalloc(z->tail_len);
		memcpy(res, z->tail, z->tail_len);
		return res;
	}

	start = zim_u32(z->head, z->head_len, 0x28);
	orig_piggy_end = (uint32_t)z->head_len + (uint32_t)z->piggy_len + start;
	orig_got_start = (orig_piggy_end + 3U) & ~3U;
	orig_pad_sz = orig_got_start - orig_piggy_end;

	new_piggy_end = (uint32_t)z->head_len + (uint32_t)payload_sz + start;
	new_got_start = (new_piggy_end + 3U) & ~3U;
	new_pad_sz = new_got_start - new_piggy_end;
	delta_got = new_got_start - orig_got_start;

	rest_len = (orig_pad_sz < z->tail_len) ? (z->tail_len - orig_pad_sz) : 0;
	total_len = new_pad_sz + rest_len;
	res = xzalloc(total_len);
	if (rest_len > 0)
		memcpy(res + new_pad_sz, z->tail + orig_pad_sz, rest_len);

	if (z->off_lc0 != 0) {
		for (i = new_pad_sz; i + 4 <= total_len; i += 4) {
			uint32_t val = zim_u32(res, total_len, i);
			if (val == orig_piggy_end)
				zim_put_u32(res, total_len, i, new_piggy_end);
			else if (val >= orig_got_start - 4U)
				zim_put_u32(res, total_len, i, val + delta_got);
		}
	}

	*out_len = total_len;
	return res;
}

static size_t aimg_zimage_find_appended_dtb(const uint8_t *tail, size_t tail_len)
{
	size_t i;
	for (i = 0; i + 8 <= tail_len; i += 4) {
		if (memcmp(tail + i, DTB_MAGIC, 4) == 0)
			return i;
	}
	return (size_t)-1;
}

static int aimg_zimage_cmd(int argc, char **argv)
{
	const char *sub;
	const char *in_path;
	uint8_t *buf = NULL;
	size_t sz = 0;
	struct aimg_zimage z;

	if (argc < 4) {
		bb_error_msg_and_die("usage: aimg --zimage <info|unpack|repack> <zImage> [args...]");
	}
	sub = argv[2];
	in_path = argv[3];

	buf = (uint8_t *)magiskboot_read_file(in_path, &sz);
	if (!buf)
		bb_perror_msg_and_die("cannot open %s", in_path);

	if (!aimg_zimage_parse(buf, sz, &z)) {
		free(buf);
		bb_error_msg_and_die("%s: invalid or unsupported ARM32 zImage", in_path);
	}

	if (strcmp(sub, "info") == 0) {
		size_t dtb_off = aimg_zimage_find_appended_dtb(z.tail, z.tail_len);
		inspect_arm32_zimage(buf, sz, "");
		printf("Head Size:            %zu bytes\n", z.head_len);
		printf("Piggy Format:         %s\n", boot_fmt2name((uint8_t)z.fmt));
		printf("Piggy Offset/Size:    0x%zx / %zu bytes\n", z.head_len, z.piggy_len);
		printf("Tail Size:            %zu bytes\n", z.tail_len);
		printf("Reloc Offsets:        LC0=0x%x LC1=0x%x Table=0x%x Inflated=0x%x\n",
			z.off_lc0, z.off_lc1, z.off_table, z.off_inflated_size);
		if (dtb_off != (size_t)-1)
			printf("Appended DTB Offset:  tail+0x%zx (%zu bytes)\n", dtb_off, z.tail_len - dtb_off);
		free(buf);
		return 0;
	}

	if (strcmp(sub, "unpack") == 0) {
		const char *out_kern = (argc >= 5) ? argv[4] : KERNEL_FILE;
		const char *out_dtb = (argc >= 6) ? argv[5] : NULL;
		int kfd = xopen3(out_kern, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		size_t dtb_off;

		if (bb_decompress_data((uint8_t)z.fmt, z.piggy, z.piggy_len, kfd) < 0) {
			xclose(kfd);
			free(buf);
			bb_error_msg_and_die("failed to decompress %s piggy", boot_fmt2name((uint8_t)z.fmt));
		}
		xclose(kfd);
		printf("Unpacked zImage (%s): %s\n", boot_fmt2name((uint8_t)z.fmt), out_kern);

		dtb_off = aimg_zimage_find_appended_dtb(z.tail, z.tail_len);
		if (dtb_off != (size_t)-1 && out_dtb) {
			int dfd = xopen3(out_dtb, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			xwrite(dfd, z.tail + dtb_off, z.tail_len - dtb_off);
			xclose(dfd);
			printf("Extracted appended DTB: %s (%zu bytes)\n", out_dtb, z.tail_len - dtb_off);
		}
		free(buf);
		return 0;
	}

	if (strcmp(sub, "repack") == 0) {
		const char *new_kern_path;
		const char *out_path;
		char tmp_comp[PATH_MAX];
		uint8_t *comp_buf = NULL, *new_head = NULL, *new_tail = NULL;
		struct stat kst;
		size_t kern_sz = 0, comp_sz = 0, payload_sz = 0, nh_len = 0, nt_len = 0;
		int tmp_fd, out_fd;

		if (argc < 5) {
			free(buf);
			bb_error_msg_and_die("usage: aimg --zimage repack <orig_zImage> <new_kernel> [out_zImage]");
		}
		new_kern_path = argv[4];
		out_path = (argc >= 6) ? argv[5] : "zImage.repacked";

		xstat(new_kern_path, &kst);
		kern_sz = (size_t)kst.st_size;

		aimg_tmp_path(tmp_comp, sizeof(tmp_comp), "aimg_zim");
		tmp_fd = mkstemp(tmp_comp);
		if (tmp_fd < 0) {
			free(buf);
			bb_perror_msg_and_die("mkstemp");
		}
		xclose(tmp_fd);

		if (compress_file_format(new_kern_path, tmp_comp, (uint8_t)z.fmt) < 0) {
			unlink(tmp_comp);
			free(buf);
			bb_error_msg_and_die("failed to recompress kernel as %s", boot_fmt2name((uint8_t)z.fmt));
		}

		comp_buf = (uint8_t *)magiskboot_read_file(tmp_comp, &comp_sz);
		unlink(tmp_comp);
		if (!comp_buf) {
			free(buf);
			bb_perror_msg_and_die("cannot read compressed piggy");
		}

		/* Non-gzip piggy includes 4-byte LE uncompressed size trailer */
		payload_sz = (z.fmt == BOOT_FMT_GZIP || z.fmt == BOOT_FMT_ZOPFLI)
				? comp_sz : (comp_sz + 4);

		new_head = aimg_zimage_new_head(&z, payload_sz, &nh_len);
		new_tail = aimg_zimage_new_tail(&z, payload_sz, &nt_len);

		out_fd = xopen3(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		xwrite(out_fd, new_head, nh_len);
		xwrite(out_fd, comp_buf, comp_sz);
		if (payload_sz != comp_sz) {
			uint8_t sz_le[4];
			zim_put_u32(sz_le, 4, 0, (uint32_t)kern_sz);
			xwrite(out_fd, sz_le, 4);
		}
		if (new_tail && nt_len > 0)
			xwrite(out_fd, new_tail, nt_len);
		xclose(out_fd);

		printf("Repacked zImage (%s): %s (%zu bytes -> %zu bytes)\n",
			boot_fmt2name((uint8_t)z.fmt), out_path, sz, nh_len + payload_sz + nt_len);

		free(new_head);
		free(new_tail);
		free(comp_buf);
		free(buf);
		return 0;
	}

	free(buf);
	bb_error_msg_and_die("unknown zimage subcommand: %s", sub);
}