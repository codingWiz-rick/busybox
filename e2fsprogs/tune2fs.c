/* vi: set sw=4 ts=4: */
/*
 * tune2fs: utility to inspect and modify ext2/ext3/ext4 filesystems
 *
 * Busybox'ed (2009) by Vladimir Dronnikov <dronnikov@gmail.com>
 * Extended (2026) with ext4 superblock inspection (-l), -U/-m/-e/-O,
 * 64-bit block counts, and metadata_csum CRC32c recalculation.
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config TUNE2FS
//config:	bool "tune2fs (ext2/ext3/ext4 superblock tool)"
//config:	default y
//config:	help
//config:	  tune2fs allows the system administrator to inspect and adjust
//config:	  tunable filesystem parameters on Linux ext2/ext3/ext4 filesystems.

//applet:IF_TUNE2FS(APPLET_NOEXEC(tune2fs, tune2fs, BB_DIR_SBIN, BB_SUID_DROP, tune2fs))

//kbuild:lib-$(CONFIG_TUNE2FS) += tune2fs.o

//usage:#define tune2fs_trivial_usage
//usage:       "[-l] [-f] [-c MAX_MOUNT_COUNT] [-C MOUNT_COUNT] [-i DAYS] "
//usage:       "[-e continue|remount-ro|panic] [-m RESERVED_PCT] "
//usage:       "[-L LABEL] [-U UUID|random|clear] [-O [^]FEATURE[,...]] BLOCKDEV"
//usage:
//usage:#define tune2fs_full_usage "\n\n"
//usage:       "Inspect and adjust filesystem parameters on ext2/ext3/ext4 filesystems\n"
//usage:     "\n	-l		List contents of the filesystem superblock"
//usage:     "\n	-f		Force operation even if risky (e.g. -U with metadata_csum)"
//usage:     "\n	-c COUNT	Max mounts between checks (-1 or 0 to disable)"
//usage:     "\n	-C COUNT	Current mount count"
//usage:     "\n	-i DAYS		Max days between checks (0 to disable)"
//usage:     "\n	-e ACTION	Errors behavior: continue, remount-ro, panic"
//usage:     "\n	-m PCT		Reserved blocks percentage (0-50)"
//usage:     "\n	-L LABEL	Set volume label (up to 16 bytes)"
//usage:     "\n	-U UUID		Set UUID (hex UUID, 'random', or 'clear')"
//usage:     "\n	-O FEAT,...	Set or clear (^feat) filesystem features"

#include "libbb.h"
#include <linux/fs.h>
#include "bb_e2fs_defs.h"

/* Ext4 constants not present in older bb_e2fs_defs.h */
#ifndef EXT4_FEATURE_RO_COMPAT_METADATA_CSUM
# define EXT4_FEATURE_RO_COMPAT_METADATA_CSUM	0x0400
#endif
#ifndef EXT4_FEATURE_RO_COMPAT_READONLY
# define EXT4_FEATURE_RO_COMPAT_READONLY	0x1000
#endif
#ifndef EXT4_FEATURE_INCOMPAT_CSUM_SEED
# define EXT4_FEATURE_INCOMPAT_CSUM_SEED	0x2000
#endif
#ifndef EXT4_FEATURE_INCOMPAT_ENCRYPT
# define EXT4_FEATURE_INCOMPAT_ENCRYPT		0x10000
#endif

#define EXT4_SB_OFF_CHECKSUM_TYPE	0x175
#define EXT4_SB_OFF_CHECKSUM		1020

enum {
	OPT_l = 1 << 0,
	OPT_f = 1 << 1,
	OPT_L = 1 << 2,
	OPT_c = 1 << 3,
	OPT_i = 1 << 4,
	OPT_C = 1 << 5,
	OPT_m = 1 << 6,
	OPT_e = 1 << 7,
	OPT_U = 1 << 8,
	OPT_O = 1 << 9,
};

/*
 * Castagnoli CRC32c (0x82F63B78) without final XOR, matching Linux kernel
 * ext4_chksum() / ext4_superblock_csum() on struct ext4_super_block.
 */
static uint32_t ext4_crc32c(uint32_t crc, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t i;
	int b;

	for (i = 0; i < len; i++) {
		crc ^= p[i];
		for (b = 0; b < 8; b++)
			crc = (crc & 1) ? ((crc >> 1) ^ 0x82f63b78U) : (crc >> 1);
	}
	return crc;
}

static uint32_t t2fs_le32(const void *p)
{
	const uint8_t *b = p;
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8)
		| ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static uint16_t t2fs_le16(const void *p)
{
	const uint8_t *b = p;
	return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}

static void t2fs_put_le32(void *p, uint32_t v)
{
	uint8_t *b = p;
	b[0] = v & 0xff;
	b[1] = (v >> 8) & 0xff;
	b[2] = (v >> 16) & 0xff;
	b[3] = (v >> 24) & 0xff;
}

struct feat_entry {
	uint32_t mask;
	const char *name;
};

static const struct feat_entry compat_feats[] = {
	{ EXT2_FEATURE_COMPAT_DIR_PREALLOC, "dir_prealloc" },
	{ EXT2_FEATURE_COMPAT_IMAGIC_INODES, "imagic_inodes" },
	{ EXT3_FEATURE_COMPAT_HAS_JOURNAL, "has_journal" },
	{ EXT2_FEATURE_COMPAT_EXT_ATTR, "ext_attr" },
	{ EXT2_FEATURE_COMPAT_RESIZE_INO, "resize_inode" },
	{ EXT2_FEATURE_COMPAT_DIR_INDEX, "dir_index" },
	{ 0x0200, "sparse_super2" },
	{ 0, NULL }
};

static const struct feat_entry incompat_feats[] = {
	{ EXT2_FEATURE_INCOMPAT_COMPRESSION, "compression" },
	{ EXT2_FEATURE_INCOMPAT_FILETYPE, "filetype" },
	{ EXT3_FEATURE_INCOMPAT_RECOVER, "needs_recovery" },
	{ EXT3_FEATURE_INCOMPAT_JOURNAL_DEV, "journal_dev" },
	{ EXT2_FEATURE_INCOMPAT_META_BG, "meta_bg" },
	{ EXT4_FEATURE_INCOMPAT_EXTENTS, "extent" },
	{ EXT4_FEATURE_INCOMPAT_64BIT, "64bit" },
	{ EXT4_FEATURE_INCOMPAT_MMP, "mmp" },
	{ EXT4_FEATURE_INCOMPAT_FLEX_BG, "flex_bg" },
	{ EXT4_FEATURE_INCOMPAT_CSUM_SEED, "csum_seed" },
	{ 0x4000, "largedir" },
	{ 0x8000, "inline_data" },
	{ EXT4_FEATURE_INCOMPAT_ENCRYPT, "encrypt" },
	{ 0, NULL }
};

static const struct feat_entry ro_compat_feats[] = {
	{ EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER, "sparse_super" },
	{ EXT2_FEATURE_RO_COMPAT_LARGE_FILE, "large_file" },
	{ EXT2_FEATURE_RO_COMPAT_BTREE_DIR, "btree_dir" },
	{ EXT4_FEATURE_RO_COMPAT_HUGE_FILE, "huge_file" },
	{ EXT4_FEATURE_RO_COMPAT_GDT_CSUM, "uninit_bg" },
	{ EXT4_FEATURE_RO_COMPAT_DIR_NLINK, "dir_nlink" },
	{ EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE, "extra_isize" },
	{ 0x0200, "quota" },
	{ EXT4_FEATURE_RO_COMPAT_METADATA_CSUM, "metadata_csum" },
	{ EXT4_FEATURE_RO_COMPAT_READONLY, "read-only" },
	{ 0x2000, "project" },
	{ 0, NULL }
};

static void print_features(uint32_t compat, uint32_t incompat, uint32_t ro_compat)
{
	int i, any = 0;

	printf("Filesystem features:     ");
	for (i = 0; compat_feats[i].name; i++) {
		if (compat & compat_feats[i].mask) {
			printf(" %s", compat_feats[i].name);
			any = 1;
		}
	}
	for (i = 0; incompat_feats[i].name; i++) {
		if (incompat & incompat_feats[i].mask) {
			printf(" %s", incompat_feats[i].name);
			any = 1;
		}
	}
	for (i = 0; ro_compat_feats[i].name; i++) {
		if (ro_compat & ro_compat_feats[i].mask) {
			printf(" %s", ro_compat_feats[i].name);
			any = 1;
		}
	}
	if (!any)
		printf(" (none)");
	bb_putchar('\n');
}

static void print_time_field(const char *label, uint32_t tval)
{
	if (tval == 0) {
		printf("%-25s n/a\n", label);
	} else {
		time_t t = (time_t)tval;
		char *s = ctime(&t);
		printf("%-25s %s", label, s ? s : "unknown\n");
	}
}

static void dump_superblock(const struct ext2_super_block *sb)
{
	const uint8_t *raw = (const uint8_t *)sb;
	uint32_t compat = t2fs_le32(&sb->s_feature_compat);
	uint32_t incompat = t2fs_le32(&sb->s_feature_incompat);
	uint32_t ro_compat = t2fs_le32(&sb->s_feature_ro_compat);
	uint64_t blocks, r_blocks, free_blocks;
	uint32_t block_size, inodes_count, free_inodes;
	uint16_t state, errors, rev, mnt_cnt;
	int16_t max_mnt;
	char label[17];
	char mounted[65];

	memcpy(label, sb->s_volume_name, 16);
	label[16] = '\0';
	memcpy(mounted, sb->s_last_mounted, 64);
	mounted[64] = '\0';

	blocks = t2fs_le32(&sb->s_blocks_count);
	r_blocks = t2fs_le32(&sb->s_r_blocks_count);
	free_blocks = t2fs_le32(&sb->s_free_blocks_count);
	if (incompat & EXT4_FEATURE_INCOMPAT_64BIT) {
		blocks |= ((uint64_t)t2fs_le32(&sb->s_blocks_count_hi)) << 32;
		r_blocks |= ((uint64_t)t2fs_le32(&sb->s_r_blocks_count_hi)) << 32;
		free_blocks |= ((uint64_t)t2fs_le32(&sb->s_free_blocks_count_hi)) << 32;
	}

	block_size = 1024U << t2fs_le32(&sb->s_log_block_size);
	inodes_count = t2fs_le32(&sb->s_inodes_count);
	free_inodes = t2fs_le32(&sb->s_free_inodes_count);
	state = t2fs_le16(&sb->s_state);
	errors = t2fs_le16(&sb->s_errors);
	rev = (uint16_t)t2fs_le32(&sb->s_rev_level);
	mnt_cnt = t2fs_le16(&sb->s_mnt_count);
	max_mnt = (int16_t)t2fs_le16(&sb->s_max_mnt_count);

	printf("Filesystem volume name:   %s\n", label[0] ? label : "<none>");
	printf("Last mounted on:          %s\n", mounted[0] ? mounted : "<not available>");
	printf("Filesystem UUID:          %02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
		sb->s_uuid[0], sb->s_uuid[1], sb->s_uuid[2], sb->s_uuid[3],
		sb->s_uuid[4], sb->s_uuid[5], sb->s_uuid[6], sb->s_uuid[7],
		sb->s_uuid[8], sb->s_uuid[9], sb->s_uuid[10], sb->s_uuid[11],
		sb->s_uuid[12], sb->s_uuid[13], sb->s_uuid[14], sb->s_uuid[15]);
	printf("Filesystem magic number:  0x%04x\n", t2fs_le16(&sb->s_magic));
	printf("Filesystem revision #:    %u (%s)\n", rev, rev ? "dynamic" : "original");
	print_features(compat, incompat, ro_compat);
	printf("Filesystem state:         %s%s\n",
		(state & EXT2_VALID_FS) ? "clean" : "not clean",
		(state & EXT2_ERROR_FS) ? " with errors" : "");
	printf("Errors behavior:          %s\n",
		errors == EXT2_ERRORS_RO ? "Remount read-only" :
		errors == EXT2_ERRORS_PANIC ? "Panic" : "Continue");
	printf("Inode count:              %u\n", inodes_count);
	printf("Block count:              %llu\n", (unsigned long long)blocks);
	printf("Reserved block count:     %llu\n", (unsigned long long)r_blocks);
	printf("Free blocks:              %llu\n", (unsigned long long)free_blocks);
	printf("Free inodes:              %u\n", free_inodes);
	printf("First block:              %u\n", t2fs_le32(&sb->s_first_data_block));
	printf("Block size:               %u\n", block_size);
	printf("Blocks per group:         %u\n", t2fs_le32(&sb->s_blocks_per_group));
	printf("Inodes per group:         %u\n", t2fs_le32(&sb->s_inodes_per_group));
	if (rev > 0)
		printf("Inode size:               %u\n", t2fs_le16(&sb->s_inode_size));
	print_time_field("Last mount time:", t2fs_le32(&sb->s_mtime));
	print_time_field("Last write time:", t2fs_le32(&sb->s_wtime));
	printf("Mount count:              %u\n", mnt_cnt);
	printf("Maximum mount count:      %d\n", max_mnt);
	print_time_field("Last checked:", t2fs_le32(&sb->s_lastcheck));
	printf("Check interval:           %u (%u days)\n",
		t2fs_le32(&sb->s_checkinterval), t2fs_le32(&sb->s_checkinterval) / 86400U);
	if (compat & EXT3_FEATURE_COMPAT_HAS_JOURNAL)
		printf("Journal inode:            %u\n", t2fs_le32(&sb->s_journal_inum));
	if (ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) {
		uint32_t stored = t2fs_le32(raw + EXT4_SB_OFF_CHECKSUM);
		uint32_t calc = ext4_crc32c(~0U, raw, EXT4_SB_OFF_CHECKSUM);
		printf("Checksum type:            crc32c (%u)\n", raw[EXT4_SB_OFF_CHECKSUM_TYPE]);
		printf("Checksum:                 0x%08x (%s)\n",
			stored, stored == calc ? "valid" : "MISMATCH");
	}
}

static int parse_uuid_str(const char *s, uint8_t out[16])
{
	int i = 0;

	if (strcasecmp(s, "clear") == 0) {
		memset(out, 0, 16);
		return 0;
	}
	if (strcasecmp(s, "random") == 0) {
		open_read_close("/dev/urandom", out, 16);
		out[6] = (out[6] & 0x0f) | 0x40; /* UUID v4 */
		out[8] = (out[8] & 0x3f) | 0x80; /* RFC 4122 variant */
		return 0;
	}
	while (*s && i < 16) {
		unsigned int byte;
		if (*s == '-') {
			s++;
			continue;
		}
		if (!isxdigit((unsigned char)s[0]) || !isxdigit((unsigned char)s[1]))
			return -1;
		sscanf(s, "%2x", &byte);
		out[i++] = (uint8_t)byte;
		s += 2;
	}
	return (*s == '\0' && i == 16) ? 0 : -1;
}

static int apply_feature_list(struct ext2_super_block *sb, const char *list_arg)
{
	char *copy = xstrdup(list_arg);
	char *tok, *save = NULL;
	uint32_t compat = t2fs_le32(&sb->s_feature_compat);
	uint32_t incompat = t2fs_le32(&sb->s_feature_incompat);
	uint32_t ro_compat = t2fs_le32(&sb->s_feature_ro_compat);

	for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		bool clear = false;
		int i, found = 0;

		if (tok[0] == '^') {
			clear = true;
			tok++;
		}
		for (i = 0; compat_feats[i].name; i++) {
			if (strcmp(tok, compat_feats[i].name) == 0) {
				if (clear) compat &= ~compat_feats[i].mask;
				else compat |= compat_feats[i].mask;
				found = 1;
				break;
			}
		}
		for (i = 0; !found && incompat_feats[i].name; i++) {
			if (strcmp(tok, incompat_feats[i].name) == 0) {
				if (clear) incompat &= ~incompat_feats[i].mask;
				else incompat |= incompat_feats[i].mask;
				found = 1;
				break;
			}
		}
		for (i = 0; !found && ro_compat_feats[i].name; i++) {
			if (strcmp(tok, ro_compat_feats[i].name) == 0) {
				if (clear) ro_compat &= ~ro_compat_feats[i].mask;
				else ro_compat |= ro_compat_feats[i].mask;
				found = 1;
				break;
			}
		}
		if (!found) {
			free(copy);
			bb_error_msg_and_die("unknown feature: %s", tok);
		}
	}

	t2fs_put_le32(&sb->s_feature_compat, compat);
	t2fs_put_le32(&sb->s_feature_incompat, incompat);
	t2fs_put_le32(&sb->s_feature_ro_compat, ro_compat);
	free(copy);
	return 0;
}

int tune2fs_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int tune2fs_main(int argc UNUSED_PARAM, char **argv)
{
	unsigned opts;
	const char *label, *str_c, *str_i, *str_C, *str_m, *str_e, *str_U, *str_O;
	struct ext2_super_block *sb;
	int fd, mode;
	bool dirty = false;

	opts = getopt32(argv, "^" "lfL:c:i:C:m:e:U:O:" "\0" "=1",
			&label, &str_c, &str_i, &str_C, &str_m, &str_e, &str_U, &str_O);
	if (!opts)
		bb_show_usage();
	argv += optind;

	dirty = (opts & ~(OPT_l | OPT_f)) != 0;
	mode = dirty ? O_RDWR : O_RDONLY;
	fd = xopen(argv[0], mode);
	xlseek(fd, 1024, SEEK_SET);
	sb = xzalloc(1024);
	xread(fd, sb, 1024);

	if (t2fs_le16(&sb->s_magic) != EXT2_SUPER_MAGIC)
		bb_error_msg_and_die("bad magic number in superblock (not ext2/3/4)");

	if (opts & OPT_C) {
		int n = xatoi_range(str_C, 0, 0xfffe);
		STORE_LE(sb->s_mnt_count, (uint16_t)n);
	}

	if (opts & OPT_L) {
		memset(sb->s_volume_name, 0, sizeof(sb->s_volume_name));
		safe_strncpy((char *)sb->s_volume_name, label, sizeof(sb->s_volume_name));
	}

	if (opts & OPT_c) {
		int n = xatoi_range(str_c, -1, 0xfffe);
		if (n == 0)
			n = -1;
		STORE_LE(sb->s_max_mnt_count, (uint16_t)n);
	}

	if (opts & OPT_i) {
		unsigned n = xatou_range(str_i, 0, (unsigned)0xffffffff / (24*60*60)) * 24*60*60;
		STORE_LE(sb->s_checkinterval, n);
	}

	if (opts & OPT_m) {
		unsigned pct = xatou_range(str_m, 0, 50);
		uint64_t blocks = t2fs_le32(&sb->s_blocks_count);
		uint64_t r_blocks;
		if (t2fs_le32(&sb->s_feature_incompat) & EXT4_FEATURE_INCOMPAT_64BIT)
			blocks |= ((uint64_t)t2fs_le32(&sb->s_blocks_count_hi)) << 32;
		r_blocks = (blocks * pct) / 100ULL;
		t2fs_put_le32(&sb->s_r_blocks_count, (uint32_t)(r_blocks & 0xffffffffU));
		if (t2fs_le32(&sb->s_feature_incompat) & EXT4_FEATURE_INCOMPAT_64BIT)
			t2fs_put_le32(&sb->s_r_blocks_count_hi, (uint32_t)(r_blocks >> 32));
	}

	if (opts & OPT_e) {
		uint16_t err_val;
		if (strcmp(str_e, "continue") == 0)
			err_val = EXT2_ERRORS_CONTINUE;
		else if (strcmp(str_e, "remount-ro") == 0)
			err_val = EXT2_ERRORS_RO;
		else if (strcmp(str_e, "panic") == 0)
			err_val = EXT2_ERRORS_PANIC;
		else
			bb_error_msg_and_die("invalid errors behavior: %s", str_e);
		STORE_LE(sb->s_errors, err_val);
	}

	if (opts & OPT_U) {
		uint32_t ro_compat = t2fs_le32(&sb->s_feature_ro_compat);
		uint32_t incompat = t2fs_le32(&sb->s_feature_incompat);
		if ((ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
		 && !(incompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED)
		 && !(opts & OPT_f)) {
			bb_error_msg_and_die("UUID change with metadata_csum requires csum_seed or -f");
		}
		if (parse_uuid_str(str_U, sb->s_uuid) != 0)
			bb_error_msg_and_die("invalid UUID format: %s", str_U);
	}

	if (opts & OPT_O)
		apply_feature_list(sb, str_O);

	if (dirty) {
		uint8_t *raw = (uint8_t *)sb;
		if (t2fs_le32(&sb->s_feature_ro_compat) & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) {
			raw[EXT4_SB_OFF_CHECKSUM_TYPE] = 1; /* crc32c */
			t2fs_put_le32(raw + EXT4_SB_OFF_CHECKSUM,
				ext4_crc32c(~0U, raw, EXT4_SB_OFF_CHECKSUM));
		}
		xlseek(fd, 1024, SEEK_SET);
		xwrite(fd, sb, 1024);
	}

	if (opts & OPT_l)
		dump_superblock(sb);

	if (ENABLE_FEATURE_CLEAN_UP)
		free(sb);

	xclose(fd);
	return EXIT_SUCCESS;
}
