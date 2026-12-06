/* vi: set sw=4 ts=4: */
/*
 * aimg_lp.c — Android Dynamic Partitions (liblp) lpunpack, lpmake & lpadd
 *
 * Included directly by archival/aimg.c.
 * Implements zero-dependency AOSP liblp super.img parsing, extraction,
 * creation, and partition addition/replacement with SHA-256 metadata checksums
 * and transparent Android sparse input handling.
 */

#define LP_SECTOR_SIZE              512ULL
#define LP_PARTITION_RESERVED_BYTES 4096ULL
#define LP_DEFAULT_ALIGNMENT        (1024ULL * 1024ULL)
#define LP_TARGET_TYPE_LINEAR       0U
#define LP_TARGET_TYPE_ZERO         1U
#define LP_PARTITION_ATTR_READONLY  (1U << 0)
#define LP_PARTITION_ATTR_SLOT_SUFF (1U << 1)
#define LP_METADATA_MAJOR           10U
#define LP_METADATA_MINOR           0U

static void lp_sha256(const void *buf, size_t len, uint8_t out[32])
{
	sha256_ctx_t ctx;
	sha256_begin(&ctx);
	sha256_hash(&ctx, buf, len);
	sha256_end(&ctx, out);
}

static void lp_compute_geom_csum(struct lp_metadata_geometry *g)
{
	memset(g->checksum, 0, 32);
	lp_sha256(g, sizeof(*g), g->checksum);
}

static void lp_compute_hdr_csums(struct lp_metadata_header *h, const uint8_t *tables)
{
	lp_sha256(tables, h->tables_size, h->tables_checksum);
	memset(h->header_checksum, 0, 32);
	lp_sha256(h, h->header_size, h->header_checksum);
}

/*
 * If @path is an Android sparse image (0xed26ff3a), decompress it to a
 * temporary raw file and return its fd (unlinked or path stored in @tmp_out).
 */
static int lp_open_raw_or_sparse(const char *path, char *tmp_path_buf, size_t tmp_sz, bool *is_tmp)
{
	int fd = xopen(path, O_RDONLY);
	uint32_t magic = 0;

	*is_tmp = false;
	if (full_read(fd, &magic, 4) == 4 && magic == SPARSE_HEADER_MAGIC) {
		struct sparse_header sh;
		uint32_t c;
		int out_fd;
		uint8_t *buf = NULL;
		size_t buf_cap = 0;
		bool is_memfd = false;

		xlseek(fd, 0, SEEK_SET);
		xread(fd, &sh, sizeof(sh));
		if (sh.file_hdr_sz > sizeof(sh))
			xlseek(fd, sh.file_hdr_sz - sizeof(sh), SEEK_CUR);

		out_fd = aimg_anon_fd("aimg_lp", &is_memfd);
		if (out_fd < 0) {
			aimg_tmp_path(tmp_path_buf, tmp_sz, "aimg_lp");
			out_fd = mkstemp(tmp_path_buf);
			if (out_fd < 0)
				bb_perror_msg_and_die("mkstemp");
			*is_tmp = true;
		}

		for (c = 0; c < sh.total_chunks; c++) {
			struct chunk_header ch;
			uint64_t out_bytes;
			xread(fd, &ch, sizeof(ch));
			if (sh.chunk_hdr_sz > sizeof(ch))
				xlseek(fd, sh.chunk_hdr_sz - sizeof(ch), SEEK_CUR);
			out_bytes = (uint64_t)ch.chunk_sz * sh.blk_sz;

			if (ch.chunk_type == CHUNK_TYPE_RAW) {
				uint64_t rem = out_bytes;
				if (buf_cap < 65536) {
					buf_cap = 65536;
					buf = xrealloc(buf, buf_cap);
				}
				while (rem > 0) {
					size_t n = rem > buf_cap ? buf_cap : (size_t)rem;
					xread(fd, buf, n);
					xwrite(out_fd, buf, n);
					rem -= n;
				}
			} else if (ch.chunk_type == CHUNK_TYPE_FILL) {
				uint32_t fill = 0;
				uint64_t rem = out_bytes;
				size_t i;
				xread(fd, &fill, 4);
				if (buf_cap < 65536) {
					buf_cap = 65536;
					buf = xrealloc(buf, buf_cap);
				}
				for (i = 0; i < buf_cap; i += 4)
					memcpy(buf + i, &fill, 4);
				while (rem > 0) {
					size_t n = rem > buf_cap ? buf_cap : (size_t)rem;
					xwrite(out_fd, buf, n);
					rem -= n;
				}
			} else if (ch.chunk_type == CHUNK_TYPE_DONT_CARE) {
				xlseek(out_fd, (off_t)out_bytes, SEEK_CUR);
			} else if (ch.chunk_type == CHUNK_TYPE_CRC32) {
				uint32_t crc;
				xread(fd, &crc, 4);
			}
		}
		free(buf);
		xclose(fd);
		xlseek(out_fd, 0, SEEK_SET);
		return out_fd;
	}
	xlseek(fd, 0, SEEK_SET);
	return fd;
}

static bool lp_read_geometry_and_slot(int fd, uint32_t slot,
				      struct lp_metadata_geometry *geom,
				      struct lp_metadata_header *hdr,
				      uint8_t **tables_out)
{
	off_t meta_off;
	uint8_t *tables;

	xlseek(fd, LP_PARTITION_RESERVED_BYTES, SEEK_SET);
	if (full_read(fd, geom, sizeof(*geom)) != sizeof(*geom)
	 || geom->magic != LP_METADATA_GEOMETRY_MAGIC) {
		/* Try backup geometry at 8192 */
		xlseek(fd, LP_PARTITION_RESERVED_BYTES * 2, SEEK_SET);
		if (full_read(fd, geom, sizeof(*geom)) != sizeof(*geom)
		 || geom->magic != LP_METADATA_GEOMETRY_MAGIC)
			return false;
	}

	if (slot >= geom->metadata_slot_count)
		return false;

	meta_off = (off_t)(LP_PARTITION_RESERVED_BYTES * 3
			   + (uint64_t)slot * geom->metadata_max_size);
	xlseek(fd, meta_off, SEEK_SET);
	if (full_read(fd, hdr, sizeof(*hdr)) != sizeof(*hdr)
	 || hdr->magic != LP_METADATA_HEADER_MAGIC)
		return false;

	if (hdr->tables_size > geom->metadata_max_size)
		return false;

	tables = xmalloc(hdr->tables_size);
	xlseek(fd, meta_off + (off_t)hdr->header_size, SEEK_SET);
	if (full_read(fd, tables, hdr->tables_size) != (ssize_t)hdr->tables_size) {
		free(tables);
		return false;
	}
	*tables_out = tables;
	return true;
}

/* =========================================================================
 * lpunpack: Extract logical partitions from super.img
 * ========================================================================= */
static int aimg_lpunpack_cmd(int argc, char **argv)
{
	const char *only_part = NULL;
	const char *super_path = NULL;
	const char *out_dir = ".";
	uint32_t slot = 0;
	char tmp_path[64];
	bool is_tmp = false;
	int fd, i, extracted = 0;
	struct lp_metadata_geometry geom;
	struct lp_metadata_header hdr;
	uint8_t *tables = NULL;
	uint8_t *cpbuf;

	for (i = 2; i < argc; i++) {
		if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--partition") == 0) && i + 1 < argc)
			only_part = argv[++i];
		else if ((strcmp(argv[i], "-S") == 0 || strcmp(argv[i], "--slot") == 0) && i + 1 < argc)
			slot = xatou(argv[++i]);
		else if (!super_path)
			super_path = argv[i];
		else
			out_dir = argv[i];
	}
	if (!super_path)
		bb_error_msg_and_die("usage: aimg --lpunpack [-p PART] [-S SLOT] <super.img> [out_dir]");

	fd = lp_open_raw_or_sparse(super_path, tmp_path, sizeof(tmp_path), &is_tmp);
	if (!lp_read_geometry_and_slot(fd, slot, &geom, &hdr, &tables)) {
		xclose(fd);
		if (is_tmp) unlink(tmp_path);
		bb_error_msg_and_die("%s: invalid liblp super.img or slot %u", super_path, slot);
	}

	mkdir(out_dir, 0755);
	cpbuf = xmalloc(65536);

	for (i = 0; i < (int)hdr.partitions.num_entries; i++) {
		const struct lp_metadata_partition *p =
			(const struct lp_metadata_partition *)(tables + hdr.partitions.offset + (size_t)i * hdr.partitions.entry_size);
		char pname[37];
		char out_file[512];
		int out_fd;
		uint32_t e;
		uint64_t total_bytes = 0;

		memcpy(pname, p->name, 36);
		pname[36] = '\0';
		if (only_part && strcmp(pname, only_part) != 0)
			continue;

		snprintf(out_file, sizeof(out_file), "%s/%s.img", out_dir, pname);
		out_fd = xopen3(out_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);

		for (e = 0; e < p->num_extents; e++) {
			uint32_t eidx = p->first_extent_index + e;
			const struct lp_metadata_extent *ext;
			uint64_t bytes;

			if (eidx >= hdr.extents.num_entries)
				break;
			ext = (const struct lp_metadata_extent *)(tables + hdr.extents.offset + (size_t)eidx * hdr.extents.entry_size);
			bytes = ext->num_sectors * LP_SECTOR_SIZE;
			total_bytes += bytes;

			if (ext->target_type == LP_TARGET_TYPE_ZERO) {
				xlseek(out_fd, (off_t)bytes, SEEK_CUR);
			} else if (ext->target_type == LP_TARGET_TYPE_LINEAR) {
				uint64_t rem = bytes;
				xlseek(fd, (off_t)(ext->target_data * LP_SECTOR_SIZE), SEEK_SET);
				while (rem > 0) {
					size_t n = rem > 65536 ? 65536 : (size_t)rem;
					ssize_t r = full_read(fd, cpbuf, n);
					if (r <= 0) break;
					xwrite(out_fd, cpbuf, (size_t)r);
					rem -= (uint64_t)r;
				}
			}
		}
		if (total_bytes > 0)
			ftruncate(out_fd, (off_t)total_bytes);
		xclose(out_fd);
		printf("Extracted %-20s -> %s (%llu bytes)\n",
			pname, out_file, (unsigned long long)total_bytes);
		extracted++;
	}

	free(cpbuf);
	free(tables);
	xclose(fd);
	if (is_tmp) unlink(tmp_path);
	if (only_part && extracted == 0)
		bb_error_msg_and_die("partition '%s' not found in %s", only_part, super_path);
	return 0;
}

/* =========================================================================
 * lpmake: Build super.img from partition images
 * ========================================================================= */
struct lpmake_part_spec {
	char name[36];
	char group[36];
	uint32_t attrs;
	uint64_t size;
	const char *img_path;
};

static int aimg_lpmake_cmd(int argc, char **argv)
{
	uint64_t dev_size = 0;
	uint32_t meta_size = 65536;
	uint32_t meta_slots = 2;
	uint32_t blk_size = 4096;
	const char *out_path = NULL;
	struct lp_metadata_group groups[16];
	int num_groups = 0;
	struct lpmake_part_spec parts[32];
	int num_parts = 0;
	struct lp_metadata_geometry geom;
	struct lp_metadata_header hdr;
	struct lp_metadata_block_device bdev;
	struct lp_metadata_partition *ptbl;
	struct lp_metadata_extent *etbl;
	uint8_t *tables;
	size_t tables_sz;
	uint64_t cur_sector;
	int i, out_fd;
	uint8_t *cpbuf;

	memset(groups, 0, sizeof(groups));
	memset(parts, 0, sizeof(parts));
	safe_strncpy(groups[0].name, "default", sizeof(groups[0].name));
	num_groups = 1;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--device-size") == 0 && i + 1 < argc) {
			dev_size = strtoull(argv[++i], NULL, 0);
		} else if (strcmp(argv[i], "--metadata-size") == 0 && i + 1 < argc) {
			meta_size = xatou(argv[++i]);
		} else if (strcmp(argv[i], "--metadata-slots") == 0 && i + 1 < argc) {
			meta_slots = xatou(argv[++i]);
		} else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
			out_path = argv[++i];
		} else if (strcmp(argv[i], "--group") == 0 && i + 1 < argc) {
			char *arg = xstrdup(argv[++i]);
			char *col = strchr(arg, ':');
			if (num_groups >= 16) bb_error_msg_and_die("too many groups");
			if (col) {
				*col = '\0';
				groups[num_groups].maximum_size = strtoull(col + 1, NULL, 0);
			}
			safe_strncpy(groups[num_groups].name, arg, 36);
			num_groups++;
			free(arg);
		} else if (strcmp(argv[i], "--partition") == 0 && i + 1 < argc) {
			char *arg = xstrdup(argv[++i]);
			char *c1 = strchr(arg, ':');
			char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
			char *c3 = c2 ? strchr(c2 + 1, ':') : NULL;
			if (num_parts >= 32 || !c1 || !c2)
				bb_error_msg_and_die("invalid --partition syntax (name:attrs:size[:group])");
			*c1++ = '\0';
			*c2++ = '\0';
			if (c3) *c3++ = '\0';
			safe_strncpy(parts[num_parts].name, arg, 36);
			parts[num_parts].attrs = (strstr(c1, "readonly") != NULL) ? LP_PARTITION_ATTR_READONLY : 0;
			parts[num_parts].size = strtoull(c2, NULL, 0);
			safe_strncpy(parts[num_parts].group, c3 ? c3 : "default", 36);
			num_parts++;
			free(arg);
		} else if (strcmp(argv[i], "--image") == 0 && i + 1 < argc) {
			char *arg = argv[++i];
			char *eq = strchr(arg, '=');
			int k;
			if (!eq) bb_error_msg_and_die("invalid --image syntax (name=file)");
			*eq = '\0';
			for (k = 0; k < num_parts; k++) {
				if (strcmp(parts[k].name, arg) == 0) {
					parts[k].img_path = eq + 1;
					break;
				}
			}
			if (k == num_parts)
				bb_error_msg_and_die("--image for unknown partition '%s'", arg);
		} else {
			bb_error_msg_and_die("unknown lpmake option: %s", argv[i]);
		}
	}

	if (!out_path || dev_size == 0 || num_parts == 0)
		bb_error_msg_and_die("usage: aimg --lpmake --device-size BYTES --output super.img [--metadata-size N] [--metadata-slots N] [--group NAME:MAX] --partition NAME:ATTR:SIZE[:GRP] [--image NAME=FILE]");

	memset(&geom, 0, sizeof(geom));
	geom.magic = LP_METADATA_GEOMETRY_MAGIC;
	geom.struct_size = sizeof(geom);
	geom.metadata_max_size = meta_size;
	geom.metadata_slot_count = meta_slots;
	geom.logical_block_size = blk_size;
	lp_compute_geom_csum(&geom);

	memset(&bdev, 0, sizeof(bdev));
	bdev.first_logical_sector = (uint32_t)(LP_DEFAULT_ALIGNMENT / LP_SECTOR_SIZE);
	bdev.alignment = (uint32_t)LP_DEFAULT_ALIGNMENT;
	bdev.size = dev_size;
	safe_strncpy(bdev.partition_name, "super", sizeof(bdev.partition_name));

	ptbl = xzalloc((size_t)num_parts * sizeof(*ptbl));
	etbl = xzalloc((size_t)num_parts * sizeof(*etbl));
	cur_sector = bdev.first_logical_sector;

	for (i = 0; i < num_parts; i++) {
		int gidx = 0, g;
		uint64_t sectors = (parts[i].size + LP_SECTOR_SIZE - 1) / LP_SECTOR_SIZE;
		for (g = 0; g < num_groups; g++) {
			if (strcmp(groups[g].name, parts[i].group) == 0) {
				gidx = g;
				break;
			}
		}
		memcpy(ptbl[i].name, parts[i].name, 36);
		ptbl[i].attributes = parts[i].attrs;
		ptbl[i].first_extent_index = (uint32_t)i;
		ptbl[i].num_extents = 1;
		ptbl[i].group_index = (uint32_t)gidx;

		etbl[i].num_sectors = sectors;
		etbl[i].target_type = LP_TARGET_TYPE_LINEAR;
		etbl[i].target_data = cur_sector;
		etbl[i].target_source = 0;

		cur_sector += ((sectors * LP_SECTOR_SIZE + LP_DEFAULT_ALIGNMENT - 1) & ~(LP_DEFAULT_ALIGNMENT - 1)) / LP_SECTOR_SIZE;
		if (cur_sector * LP_SECTOR_SIZE > dev_size)
			bb_error_msg_and_die("partitions exceed --device-size (%llu bytes)", (unsigned long long)dev_size);
	}

	tables_sz = (size_t)num_parts * sizeof(*ptbl)
		  + (size_t)num_parts * sizeof(*etbl)
		  + (size_t)num_groups * sizeof(struct lp_metadata_group)
		  + sizeof(bdev);
	tables = xzalloc(tables_sz);

	memset(&hdr, 0, sizeof(hdr));
	hdr.magic = LP_METADATA_HEADER_MAGIC;
	hdr.major_version = LP_METADATA_MAJOR;
	hdr.minor_version = LP_METADATA_MINOR;
	hdr.header_size = sizeof(hdr);
	hdr.tables_size = (uint32_t)tables_sz;
	hdr.partitions.offset = 0;
	hdr.partitions.num_entries = (uint32_t)num_parts;
	hdr.partitions.entry_size = sizeof(*ptbl);
	hdr.extents.offset = hdr.partitions.offset + (uint32_t)num_parts * sizeof(*ptbl);
	hdr.extents.num_entries = (uint32_t)num_parts;
	hdr.extents.entry_size = sizeof(*etbl);
	hdr.groups.offset = hdr.extents.offset + (uint32_t)num_parts * sizeof(*etbl);
	hdr.groups.num_entries = (uint32_t)num_groups;
	hdr.groups.entry_size = sizeof(struct lp_metadata_group);
	hdr.block_devices.offset = hdr.groups.offset + (uint32_t)num_groups * sizeof(struct lp_metadata_group);
	hdr.block_devices.num_entries = 1;
	hdr.block_devices.entry_size = sizeof(bdev);

	memcpy(tables + hdr.partitions.offset, ptbl, (size_t)num_parts * sizeof(*ptbl));
	memcpy(tables + hdr.extents.offset, etbl, (size_t)num_parts * sizeof(*etbl));
	memcpy(tables + hdr.groups.offset, groups, (size_t)num_groups * sizeof(struct lp_metadata_group));
	memcpy(tables + hdr.block_devices.offset, &bdev, sizeof(bdev));
	lp_compute_hdr_csums(&hdr, tables);

	out_fd = xopen3(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ftruncate(out_fd, (off_t)dev_size);

	/* Primary & Backup Geometry */
	xlseek(out_fd, LP_PARTITION_RESERVED_BYTES, SEEK_SET);
	xwrite(out_fd, &geom, sizeof(geom));
	xlseek(out_fd, LP_PARTITION_RESERVED_BYTES * 2, SEEK_SET);
	xwrite(out_fd, &geom, sizeof(geom));

	/* Primary & Backup Metadata slots */
	for (i = 0; i < (int)(meta_slots * 2); i++) {
		off_t off = (off_t)(LP_PARTITION_RESERVED_BYTES * 3 + (uint64_t)i * meta_size);
		xlseek(out_fd, off, SEEK_SET);
		xwrite(out_fd, &hdr, sizeof(hdr));
		xwrite(out_fd, tables, tables_sz);
	}

	cpbuf = xmalloc(65536);
	for (i = 0; i < num_parts; i++) {
		char tmp_in[64];
		bool is_tmp = false;
		int in_fd;
		uint64_t rem = parts[i].size;

		if (!parts[i].img_path)
			continue;
		in_fd = lp_open_raw_or_sparse(parts[i].img_path, tmp_in, sizeof(tmp_in), &is_tmp);
		xlseek(out_fd, (off_t)(etbl[i].target_data * LP_SECTOR_SIZE), SEEK_SET);
		while (rem > 0) {
			size_t n = rem > 65536 ? 65536 : (size_t)rem;
			ssize_t r = full_read(in_fd, cpbuf, n);
			if (r <= 0) break;
			xwrite(out_fd, cpbuf, (size_t)r);
			rem -= (uint64_t)r;
		}
		xclose(in_fd);
		if (is_tmp) unlink(tmp_in);
	}

	printf("Built super image %s (%llu bytes, %d partitions, %u metadata slots)\n",
		out_path, (unsigned long long)dev_size, num_parts, meta_slots);

	free(cpbuf);
	free(tables);
	free(ptbl);
	free(etbl);
	xclose(out_fd);
	return 0;
}

/* =========================================================================
 * lpadd: Add or replace a partition in an existing super.img
 * ========================================================================= */
static int aimg_lpadd_cmd(int argc, char **argv)
{
	bool replace = false;
	const char *super_path = NULL, *part_name = NULL, *group_name = NULL, *img_path = NULL;
	int fd, in_fd, i;
	char tmp_in[64];
	bool is_tmp = false;
	struct stat ist;
	uint64_t img_sz, img_sectors, max_end_sector = 0;
	struct lp_metadata_geometry geom;
	struct lp_metadata_header hdr;
	uint8_t *tables = NULL, *new_tables = NULL, *cpbuf;
	int existing_idx = -1, grp_idx = 0;
	size_t new_tables_sz;
	uint32_t new_num_parts, new_num_exts;
	struct lp_metadata_partition *new_ptbl;
	struct lp_metadata_extent *new_etbl;
	const struct lp_metadata_block_device *bdev;
	uint64_t target_sector;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--replace") == 0) replace = true;
		else if (!super_path) super_path = argv[i];
		else if (!part_name) part_name = argv[i];
		else if (!group_name) group_name = argv[i];
		else if (!img_path) img_path = argv[i];
		else bb_error_msg_and_die("unexpected argument: %s", argv[i]);
	}
	if (!super_path || !part_name || !group_name || !img_path)
		bb_error_msg_and_die("usage: aimg --lpadd [--replace] <super.img> <part_name> <group_name> <part_img>");

	fd = xopen(super_path, O_RDWR);
	if (!lp_read_geometry_and_slot(fd, 0, &geom, &hdr, &tables)) {
		xclose(fd);
		bb_error_msg_and_die("%s: invalid super.img", super_path);
	}

	in_fd = lp_open_raw_or_sparse(img_path, tmp_in, sizeof(tmp_in), &is_tmp);
	xfstat(in_fd, &ist, img_path);
	img_sz = (uint64_t)ist.st_size;
	img_sectors = (img_sz + LP_SECTOR_SIZE - 1) / LP_SECTOR_SIZE;

	bdev = (const struct lp_metadata_block_device *)(tables + hdr.block_devices.offset);
	max_end_sector = bdev->first_logical_sector;

	for (i = 0; i < (int)hdr.groups.num_entries; i++) {
		const struct lp_metadata_group *g =
			(const struct lp_metadata_group *)(tables + hdr.groups.offset + (size_t)i * hdr.groups.entry_size);
		if (strncmp(g->name, group_name, 36) == 0) {
			grp_idx = i;
			break;
		}
	}

	for (i = 0; i < (int)hdr.partitions.num_entries; i++) {
		const struct lp_metadata_partition *p =
			(const struct lp_metadata_partition *)(tables + hdr.partitions.offset + (size_t)i * hdr.partitions.entry_size);
		if (strncmp(p->name, part_name, 36) == 0)
			existing_idx = i;
	}
	for (i = 0; i < (int)hdr.extents.num_entries; i++) {
		const struct lp_metadata_extent *e =
			(const struct lp_metadata_extent *)(tables + hdr.extents.offset + (size_t)i * hdr.extents.entry_size);
		if (e->target_type == LP_TARGET_TYPE_LINEAR) {
			uint64_t end_s = e->target_data + e->num_sectors;
			uint64_t aligned_s = ((end_s * LP_SECTOR_SIZE + LP_DEFAULT_ALIGNMENT - 1) & ~(LP_DEFAULT_ALIGNMENT - 1)) / LP_SECTOR_SIZE;
			if (aligned_s > max_end_sector)
				max_end_sector = aligned_s;
		}
	}

	if (existing_idx >= 0 && !replace)
		bb_error_msg_and_die("partition '%s' already exists (pass --replace)", part_name);

	target_sector = max_end_sector;
	if ((target_sector + img_sectors) * LP_SECTOR_SIZE > bdev->size)
		bb_error_msg_and_die("not enough space in super.img (%llu bytes)", (unsigned long long)bdev->size);

	if (existing_idx >= 0) {
		new_num_parts = hdr.partitions.num_entries;
		new_num_exts = hdr.extents.num_entries;
	} else {
		new_num_parts = hdr.partitions.num_entries + 1;
		new_num_exts = hdr.extents.num_entries + 1;
	}

	new_tables_sz = (size_t)new_num_parts * hdr.partitions.entry_size
		      + (size_t)new_num_exts * hdr.extents.entry_size
		      + (size_t)hdr.groups.num_entries * hdr.groups.entry_size
		      + (size_t)hdr.block_devices.num_entries * hdr.block_devices.entry_size;
	if (new_tables_sz > geom.metadata_max_size - hdr.header_size)
		bb_error_msg_and_die("metadata exceeds metadata_max_size (%u)", geom.metadata_max_size);

	new_tables = xzalloc(new_tables_sz);
	new_ptbl = (struct lp_metadata_partition *)new_tables;
	memcpy(new_ptbl, tables + hdr.partitions.offset, (size_t)hdr.partitions.num_entries * hdr.partitions.entry_size);

	new_etbl = (struct lp_metadata_extent *)(new_tables + (size_t)new_num_parts * hdr.partitions.entry_size);
	memcpy(new_etbl, tables + hdr.extents.offset, (size_t)hdr.extents.num_entries * hdr.extents.entry_size);

	{
		uint32_t grp_off = (uint32_t)((size_t)new_num_parts * hdr.partitions.entry_size + (size_t)new_num_exts * hdr.extents.entry_size);
		uint32_t bdev_off = grp_off + hdr.groups.num_entries * hdr.groups.entry_size;
		memcpy(new_tables + grp_off, tables + hdr.groups.offset, (size_t)hdr.groups.num_entries * hdr.groups.entry_size);
		memcpy(new_tables + bdev_off, tables + hdr.block_devices.offset, (size_t)hdr.block_devices.num_entries * hdr.block_devices.entry_size);

		if (existing_idx >= 0) {
			uint32_t eidx = new_ptbl[existing_idx].first_extent_index;
			new_ptbl[existing_idx].num_extents = 1;
			new_ptbl[existing_idx].group_index = (uint32_t)grp_idx;
			new_etbl[eidx].num_sectors = img_sectors;
			new_etbl[eidx].target_type = LP_TARGET_TYPE_LINEAR;
			new_etbl[eidx].target_data = target_sector;
		} else {
			uint32_t pidx = hdr.partitions.num_entries;
			uint32_t eidx = hdr.extents.num_entries;
			safe_strncpy(new_ptbl[pidx].name, part_name, 36);
			new_ptbl[pidx].attributes = LP_PARTITION_ATTR_READONLY;
			new_ptbl[pidx].first_extent_index = eidx;
			new_ptbl[pidx].num_extents = 1;
			new_ptbl[pidx].group_index = (uint32_t)grp_idx;
			new_etbl[eidx].num_sectors = img_sectors;
			new_etbl[eidx].target_type = LP_TARGET_TYPE_LINEAR;
			new_etbl[eidx].target_data = target_sector;
			new_etbl[eidx].target_source = 0;
		}

		hdr.tables_size = (uint32_t)new_tables_sz;
		hdr.partitions.offset = 0;
		hdr.partitions.num_entries = new_num_parts;
		hdr.extents.offset = (uint32_t)((size_t)new_num_parts * hdr.partitions.entry_size);
		hdr.extents.num_entries = new_num_exts;
		hdr.groups.offset = grp_off;
		hdr.block_devices.offset = bdev_off;
		lp_compute_hdr_csums(&hdr, new_tables);
	}

	/* Write payload */
	cpbuf = xmalloc(65536);
	xlseek(fd, (off_t)(target_sector * LP_SECTOR_SIZE), SEEK_SET);
	{
		uint64_t rem = img_sz;
		while (rem > 0) {
			size_t n = rem > 65536 ? 65536 : (size_t)rem;
			ssize_t r = full_read(in_fd, cpbuf, n);
			if (r <= 0) break;
			xwrite(fd, cpbuf, (size_t)r);
			rem -= (uint64_t)r;
		}
	}

	/* Update all primary & backup metadata slots */
	for (i = 0; i < (int)(geom.metadata_slot_count * 2); i++) {
		off_t off = (off_t)(LP_PARTITION_RESERVED_BYTES * 3 + (uint64_t)i * geom.metadata_max_size);
		xlseek(fd, off, SEEK_SET);
		xwrite(fd, &hdr, sizeof(hdr));
		xwrite(fd, new_tables, new_tables_sz);
	}

	printf("%s partition '%s' in %s (%llu bytes at sector %llu)\n",
		(existing_idx >= 0) ? "Replaced" : "Added",
		part_name, super_path, (unsigned long long)img_sz, (unsigned long long)target_sector);

	free(cpbuf);
	free(new_tables);
	free(tables);
	xclose(in_fd);
	if (is_tmp) unlink(tmp_in);
	xclose(fd);
	return 0;
}