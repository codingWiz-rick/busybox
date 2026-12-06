/* vi: set sw=4 ts=4: */
/*
 * fsck.f2fs: F2FS superblock & checkpoint inspector and safe metadata repair tool
 *
 * Inspects primary/backup F2FS superblocks (0xF2F52010), validates Checkpoint 1 & 2
 * CRC32 checksums and versions, decodes F2FS features and checkpoint flags, and
 * performs safe metadata repairs (backup superblock recovery, CP_ERROR_FLAG /
 * CP_FSCK_FLAG clearing with CRC32 recalculation).
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config FSCK_F2FS
//config:	bool "fsck.f2fs (F2FS metadata inspector & repair)"
//config:	default y
//config:	help
//config:	  fsck.f2fs (and dump.f2fs) inspects F2FS superblocks and checkpoints,
//config:	  validates CRC32 checksums, and performs safe metadata repair.

//applet:IF_FSCK_F2FS(APPLET_ODDNAME(fsck.f2fs, fsck_f2fs, BB_DIR_SBIN, BB_SUID_DROP, fsck_f2fs))
//applet:IF_FSCK_F2FS(APPLET_ODDNAME(dump.f2fs, fsck_f2fs, BB_DIR_SBIN, BB_SUID_DROP, fsck_f2fs))

//kbuild:lib-$(CONFIG_FSCK_F2FS) += fsck_f2fs.o

//usage:#define fsck_f2fs_trivial_usage
//usage:       "[-f] [-p] [-y] [-n] [-v] BLOCKDEV"
//usage:
//usage:#define fsck_f2fs_full_usage "\n\n"
//usage:       "Inspect and repair F2FS superblock and checkpoint metadata\n"
//usage:     "\n	-n	Read-only check (do not modify filesystem)"
//usage:     "\n	-f	Force repair (restore corrupt SB, clear CP_ERROR/CP_FSCK flags)"
//usage:     "\n	-p	Automatic repair (same as -f for safe metadata fixes)"
//usage:     "\n	-y	Assume yes to all repairs"
//usage:     "\n	-v	Verbose layout and feature dump"

#include "libbb.h"

#define F2FS_SUPER_MAGIC		0xF2F52010U
#define F2FS_BLKSIZE			4096U
#define F2FS_SUPER_OFFSET		1024U
#define F2FS_SB0_OFF			F2FS_SUPER_OFFSET
#define F2FS_SB1_OFF			(F2FS_BLKSIZE + F2FS_SUPER_OFFSET)

/* F2FS feature flags (superblock.feature) */
#define F2FS_FEATURE_ENCRYPT		0x0001
#define F2FS_FEATURE_BLKZONED		0x0002
#define F2FS_FEATURE_ATOMIC_WRITE	0x0004
#define F2FS_FEATURE_EXTRA_ATTR		0x0008
#define F2FS_FEATURE_PRJQUOTA		0x0010
#define F2FS_FEATURE_INODE_CHKSUM	0x0020
#define F2FS_FEATURE_FLEXIBLE_INLINE_XATTR 0x0040
#define F2FS_FEATURE_QUOTA_INO		0x0080
#define F2FS_FEATURE_INODE_CRTIME	0x0100
#define F2FS_FEATURE_LOST_FOUND		0x0200
#define F2FS_FEATURE_VERITY		0x0400
#define F2FS_FEATURE_SB_CHKSUM		0x0800
#define F2FS_FEATURE_CASEFOLD		0x1000
#define F2FS_FEATURE_COMPRESSION	0x2000
#define F2FS_FEATURE_RO			0x4000

/* F2FS checkpoint flags (checkpoint.ckpt_flags) */
#define CP_UMOUNT_FLAG			0x00000001U
#define CP_ORPHAN_PRESENT_FLAG		0x00000002U
#define CP_COMPACT_SUM_FLAG		0x00000004U
#define CP_ERROR_FLAG			0x00000008U
#define CP_FSCK_FLAG			0x00000010U
#define CP_FASTBOOT_FLAG		0x00000020U
#define CP_CRC_RECOVERY_FLAG		0x00000040U
#define CP_NAT_BITS_FLAG		0x00000080U
#define CP_TRIMMED_FLAG			0x00000100U
#define CP_NOCRC_RECOVERY_FLAG		0x00000200U
#define CP_LARGE_NAT_BITMAP_FLAG	0x00000400U
#define CP_QUOTA_NEED_FSCK_FLAG		0x00000800U
#define CP_DISABLED_FLAG		0x00001000U
#define CP_DISABLED_QUICK_FLAG		0x00002000U
#define CP_RESIZEFS_FLAG		0x00004000U

/* Canonical offsets inside struct f2fs_super_block (3072 bytes) */
#define SB_SIZE				3072U
#define SB_OFF_MAGIC			0x000
#define SB_OFF_MAJOR_VER		0x004
#define SB_OFF_MINOR_VER		0x006
#define SB_OFF_LOG_SECTORSIZE		0x008
#define SB_OFF_LOG_SECTORS_PER_BLK	0x00C
#define SB_OFF_LOG_BLOCKSIZE		0x010
#define SB_OFF_LOG_BLOCKS_PER_SEG	0x014
#define SB_OFF_SEGS_PER_SEC		0x018
#define SB_OFF_SECS_PER_ZONE		0x01C
#define SB_OFF_CHECKSUM_OFFSET		0x020
#define SB_OFF_BLOCK_COUNT		0x024
#define SB_OFF_SECTION_COUNT		0x02C
#define SB_OFF_SEGMENT_COUNT		0x030
#define SB_OFF_SEG_COUNT_CKPT		0x034
#define SB_OFF_SEG_COUNT_SIT		0x038
#define SB_OFF_SEG_COUNT_NAT		0x03C
#define SB_OFF_SEG_COUNT_SSA		0x040
#define SB_OFF_SEG_COUNT_MAIN		0x044
#define SB_OFF_SEG0_BLKADDR		0x048
#define SB_OFF_CP_BLKADDR		0x04C
#define SB_OFF_SIT_BLKADDR		0x050
#define SB_OFF_NAT_BLKADDR		0x054
#define SB_OFF_SSA_BLKADDR		0x058
#define SB_OFF_MAIN_BLKADDR		0x05C
#define SB_OFF_ROOT_INO			0x060
#define SB_OFF_NODE_INO			0x064
#define SB_OFF_META_INO			0x068
#define SB_OFF_UUID			0x06C
#define SB_OFF_VOLUME_NAME		0x07C
#define SB_OFF_VERSION			0x680
#define SB_OFF_INIT_VERSION		0x780
#define SB_OFF_FEATURE			0x880
#define SB_OFF_CRC			0xBFC

/* Canonical offsets inside struct f2fs_checkpoint (4096-byte block) */
#define CP_OFF_VER			0x000
#define CP_OFF_USER_BLOCK_COUNT		0x008
#define CP_OFF_VALID_BLOCK_COUNT	0x010
#define CP_OFF_RSVD_SEG_COUNT		0x018
#define CP_OFF_OP_SEG_COUNT		0x01C
#define CP_OFF_FREE_SEG_COUNT		0x020
#define CP_OFF_CKPT_FLAGS		0x084
#define CP_OFF_PACK_TOTAL_BLKS		0x088
#define CP_OFF_PACK_START_SUM		0x08C
#define CP_OFF_VALID_NODE_COUNT		0x090
#define CP_OFF_VALID_INODE_COUNT	0x094
#define CP_OFF_NEXT_FREE_NID		0x098
#define CP_OFF_CHECKSUM_OFFSET		0x0A4
#define CP_DEFAULT_CHKSUM_OFF		4092U

enum {
	OPT_f = 1 << 0,
	OPT_p = 1 << 1,
	OPT_y = 1 << 2,
	OPT_n = 1 << 3,
	OPT_v = 1 << 4,
};

static uint16_t f2fs_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t f2fs_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
		| ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t f2fs_le64(const uint8_t *p)
{
	return (uint64_t)f2fs_le32(p) | ((uint64_t)f2fs_le32(p + 4) << 32);
}

static void f2fs_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = v & 0xff;
	p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff;
	p[3] = (v >> 24) & 0xff;
}

static uint32_t f2fs_crc32(const void *buf, size_t len)
{
	if (!global_crc32_table)
		global_crc32_new_table_le();
	return crc32_block_endian0(F2FS_SUPER_MAGIC, buf, (unsigned)len, global_crc32_table);
}

static bool validate_f2fs_sb(const uint8_t *sb, bool *csum_ok)
{
	uint32_t magic = f2fs_le32(sb + SB_OFF_MAGIC);
	uint32_t log_bs = f2fs_le32(sb + SB_OFF_LOG_BLOCKSIZE);
	uint32_t feat = f2fs_le32(sb + SB_OFF_FEATURE);
	uint32_t csum_off = f2fs_le32(sb + SB_OFF_CHECKSUM_OFFSET);

	*csum_ok = true;
	if (magic != F2FS_SUPER_MAGIC || log_bs != 12)
		return false;

	if ((feat & F2FS_FEATURE_SB_CHKSUM) || csum_off == SB_OFF_CRC) {
		if (csum_off < SB_OFF_FEATURE || csum_off > SB_OFF_CRC)
			return false;
		*csum_ok = (f2fs_crc32(sb, csum_off) == f2fs_le32(sb + csum_off));
		return *csum_ok;
	}
	return true;
}

static bool validate_f2fs_cp(const uint8_t *cp, uint64_t *ver_out, uint32_t *csum_off_out)
{
	uint32_t csum_off = f2fs_le32(cp + CP_OFF_CHECKSUM_OFFSET);
	uint32_t stored, calc;

	if (csum_off < 0x60 || csum_off > CP_DEFAULT_CHKSUM_OFF)
		return false;

	stored = f2fs_le32(cp + csum_off);
	calc = f2fs_crc32(cp, csum_off);
	if (stored != calc)
		return false;

	*ver_out = f2fs_le64(cp + CP_OFF_VER);
	*csum_off_out = csum_off;
	return true;
}

static void print_f2fs_features(uint32_t feat)
{
	static const struct {
		uint32_t bit;
		const char *name;
	} tbl[] = {
		{ F2FS_FEATURE_ENCRYPT, "encrypt" },
		{ F2FS_FEATURE_BLKZONED, "blkzoned" },
		{ F2FS_FEATURE_ATOMIC_WRITE, "atomic_write" },
		{ F2FS_FEATURE_EXTRA_ATTR, "extra_attr" },
		{ F2FS_FEATURE_PRJQUOTA, "project_quota" },
		{ F2FS_FEATURE_INODE_CHKSUM, "inode_checksum" },
		{ F2FS_FEATURE_FLEXIBLE_INLINE_XATTR, "flexible_inline_xattr" },
		{ F2FS_FEATURE_QUOTA_INO, "quota_ino" },
		{ F2FS_FEATURE_INODE_CRTIME, "inode_crtime" },
		{ F2FS_FEATURE_LOST_FOUND, "lost_found" },
		{ F2FS_FEATURE_VERITY, "verity" },
		{ F2FS_FEATURE_SB_CHKSUM, "sb_checksum" },
		{ F2FS_FEATURE_CASEFOLD, "casefold" },
		{ F2FS_FEATURE_COMPRESSION, "compression" },
		{ F2FS_FEATURE_RO, "ro" },
	};
	size_t i;
	int any = 0;

	printf("Features:            ");
	for (i = 0; i < ARRAY_SIZE(tbl); i++) {
		if (feat & tbl[i].bit) {
			printf(" %s", tbl[i].name);
			any = 1;
		}
	}
	if (!any)
		printf(" (none)");
	bb_putchar('\n');
}

static void print_cp_flags(uint32_t flags)
{
	static const struct {
		uint32_t bit;
		const char *name;
	} tbl[] = {
		{ CP_UMOUNT_FLAG, "UMOUNT" },
		{ CP_ORPHAN_PRESENT_FLAG, "ORPHAN_PRESENT" },
		{ CP_COMPACT_SUM_FLAG, "COMPACT_SUM" },
		{ CP_ERROR_FLAG, "ERROR" },
		{ CP_FSCK_FLAG, "FSCK" },
		{ CP_FASTBOOT_FLAG, "FASTBOOT" },
		{ CP_CRC_RECOVERY_FLAG, "CRC_RECOVERY" },
		{ CP_NAT_BITS_FLAG, "NAT_BITS" },
		{ CP_TRIMMED_FLAG, "TRIMMED" },
		{ CP_NOCRC_RECOVERY_FLAG, "NOCRC_RECOVERY" },
		{ CP_LARGE_NAT_BITMAP_FLAG, "LARGE_NAT_BITMAP" },
		{ CP_QUOTA_NEED_FSCK_FLAG, "QUOTA_NEED_FSCK" },
		{ CP_DISABLED_FLAG, "DISABLED" },
		{ CP_DISABLED_QUICK_FLAG, "DISABLED_QUICK" },
		{ CP_RESIZEFS_FLAG, "RESIZEFS" },
	};
	size_t i;
	int any = 0;

	printf("Checkpoint flags:     0x%08x (", flags);
	for (i = 0; i < ARRAY_SIZE(tbl); i++) {
		if (flags & tbl[i].bit) {
			printf("%s%s", any ? ", " : "", tbl[i].name);
			any = 1;
		}
	}
	if (!any)
		printf("none");
	printf(")\n");
}

static void print_f2fs_sb(const uint8_t *sb, bool verbose)
{
	char vol[65];
	int i;
	uint32_t feat = f2fs_le32(sb + SB_OFF_FEATURE);
	uint64_t blks = f2fs_le64(sb + SB_OFF_BLOCK_COUNT);

	for (i = 0; i < 64; i++) {
		uint16_t ch = f2fs_le16(sb + SB_OFF_VOLUME_NAME + i * 2);
		if (ch == 0)
			break;
		vol[i] = (ch < 0x80) ? (char)ch : '?';
	}
	vol[i] = '\0';

	printf("F2FS Superblock v%u.%u\n",
		f2fs_le16(sb + SB_OFF_MAJOR_VER),
		f2fs_le16(sb + SB_OFF_MINOR_VER));
	printf("Volume label:         %s\n", vol[0] ? vol : "<none>");
	printf("UUID:                 %02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
		sb[SB_OFF_UUID+0], sb[SB_OFF_UUID+1], sb[SB_OFF_UUID+2], sb[SB_OFF_UUID+3],
		sb[SB_OFF_UUID+4], sb[SB_OFF_UUID+5], sb[SB_OFF_UUID+6], sb[SB_OFF_UUID+7],
		sb[SB_OFF_UUID+8], sb[SB_OFF_UUID+9], sb[SB_OFF_UUID+10], sb[SB_OFF_UUID+11],
		sb[SB_OFF_UUID+12], sb[SB_OFF_UUID+13], sb[SB_OFF_UUID+14], sb[SB_OFF_UUID+15]);
	printf("Block size:           %u (total blocks: %llu, %llu MiB)\n",
		F2FS_BLKSIZE,
		(unsigned long long)blks,
		(unsigned long long)((blks * F2FS_BLKSIZE) >> 20));
	printf("Segments:             %u (main: %u, ckpt: %u, sit: %u, nat: %u, ssa: %u)\n",
		f2fs_le32(sb + SB_OFF_SEGMENT_COUNT),
		f2fs_le32(sb + SB_OFF_SEG_COUNT_MAIN),
		f2fs_le32(sb + SB_OFF_SEG_COUNT_CKPT),
		f2fs_le32(sb + SB_OFF_SEG_COUNT_SIT),
		f2fs_le32(sb + SB_OFF_SEG_COUNT_NAT),
		f2fs_le32(sb + SB_OFF_SEG_COUNT_SSA));
	print_f2fs_features(feat);
	if (verbose) {
		printf("Layout blkaddr:       seg0=%u cp=%u sit=%u nat=%u ssa=%u main=%u\n",
			f2fs_le32(sb + SB_OFF_SEG0_BLKADDR),
			f2fs_le32(sb + SB_OFF_CP_BLKADDR),
			f2fs_le32(sb + SB_OFF_SIT_BLKADDR),
			f2fs_le32(sb + SB_OFF_NAT_BLKADDR),
			f2fs_le32(sb + SB_OFF_SSA_BLKADDR),
			f2fs_le32(sb + SB_OFF_MAIN_BLKADDR));
		printf("System inodes:        root=%u node=%u meta=%u\n",
			f2fs_le32(sb + SB_OFF_ROOT_INO),
			f2fs_le32(sb + SB_OFF_NODE_INO),
			f2fs_le32(sb + SB_OFF_META_INO));
	}
}

static int pread_exact(int fd, void *buf, size_t len, off_t off)
{
	xlseek(fd, off, SEEK_SET);
	return full_read(fd, buf, len) == (ssize_t)len ? 0 : -1;
}

static int pwrite_exact(int fd, const void *buf, size_t len, off_t off)
{
	xlseek(fd, off, SEEK_SET);
	return full_write(fd, buf, len) == (ssize_t)len ? 0 : -1;
}

int fsck_f2fs_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int fsck_f2fs_main(int argc UNUSED_PARAM, char **argv)
{
	unsigned opts;
	bool do_repair, verbose;
	const char *dev_path;
	uint8_t *sb0, *sb1, *sb;
	uint8_t *cp1, *cp2, *active_cp;
	bool sb0_ok, sb1_ok, sb0_csum, sb1_csum;
	bool cp1_ok, cp2_ok;
	uint64_t ver1 = 0, ver2 = 0;
	uint32_t csum_off1 = 0, csum_off2 = 0, active_csum_off = 0;
	uint32_t blks_per_seg, cp_blkaddr, flags, pack_blks;
	off_t cp1_off, cp2_off, active_cp_off;
	int fd, exit_code = 0;

	opts = getopt32(argv, "^" "fpynv" "\0" "=1");
	argv += optind;
	dev_path = argv[0];

	do_repair = (opts & (OPT_f | OPT_p | OPT_y)) && !(opts & OPT_n);
	verbose = (opts & OPT_v) != 0;

	fd = xopen(dev_path, do_repair ? O_RDWR : O_RDONLY);
	sb0 = xzalloc(SB_SIZE);
	sb1 = xzalloc(SB_SIZE);
	cp1 = xzalloc(F2FS_BLKSIZE);
	cp2 = xzalloc(F2FS_BLKSIZE);

	if (pread_exact(fd, sb0, SB_SIZE, F2FS_SB0_OFF) < 0
	 || pread_exact(fd, sb1, SB_SIZE, F2FS_SB1_OFF) < 0) {
		bb_perror_msg_and_die("failed reading F2FS superblocks on %s", dev_path);
	}

	sb0_ok = validate_f2fs_sb(sb0, &sb0_csum);
	sb1_ok = validate_f2fs_sb(sb1, &sb1_csum);

	if (!sb0_ok && !sb1_ok) {
		bb_error_msg("%s: both primary and backup F2FS superblocks are invalid", dev_path);
		exit_code = 8;
		goto out;
	}

	if (!sb0_ok && sb1_ok) {
		printf("Warning: Primary superblock corrupt; backup superblock is valid.\n");
		if (do_repair) {
			if (pwrite_exact(fd, sb1, SB_SIZE, F2FS_SB0_OFF) < 0)
				bb_perror_msg_and_die("failed restoring primary superblock");
			memcpy(sb0, sb1, SB_SIZE);
			printf("Fixed: Restored primary superblock from backup.\n");
			exit_code |= 1;
		} else {
			exit_code |= 4;
		}
		sb = sb1;
	} else if (sb0_ok && !sb1_ok) {
		printf("Warning: Backup superblock corrupt; primary superblock is valid.\n");
		if (do_repair) {
			if (pwrite_exact(fd, sb0, SB_SIZE, F2FS_SB1_OFF) < 0)
				bb_perror_msg_and_die("failed restoring backup superblock");
			printf("Fixed: Restored backup superblock from primary.\n");
			exit_code |= 1;
		} else {
			exit_code |= 4;
		}
		sb = sb0;
	} else {
		sb = sb0;
	}

	print_f2fs_sb(sb, verbose);

	blks_per_seg = 1U << f2fs_le32(sb + SB_OFF_LOG_BLOCKS_PER_SEG);
	cp_blkaddr = f2fs_le32(sb + SB_OFF_CP_BLKADDR);
	cp1_off = (off_t)cp_blkaddr * F2FS_BLKSIZE;
	cp2_off = (off_t)(cp_blkaddr + blks_per_seg) * F2FS_BLKSIZE;

	if (pread_exact(fd, cp1, F2FS_BLKSIZE, cp1_off) < 0
	 || pread_exact(fd, cp2, F2FS_BLKSIZE, cp2_off) < 0) {
		bb_perror_msg_and_die("failed reading F2FS checkpoints");
	}

	cp1_ok = validate_f2fs_cp(cp1, &ver1, &csum_off1);
	cp2_ok = validate_f2fs_cp(cp2, &ver2, &csum_off2);

	printf("Checkpoint 1:         %s (ver=%llu)\n",
		cp1_ok ? "valid" : "INVALID", (unsigned long long)ver1);
	printf("Checkpoint 2:         %s (ver=%llu)\n",
		cp2_ok ? "valid" : "INVALID", (unsigned long long)ver2);

	if (!cp1_ok && !cp2_ok) {
		bb_error_msg("%s: both F2FS checkpoints are invalid", dev_path);
		exit_code |= 4;
		goto out;
	}

	if (cp1_ok && (!cp2_ok || (int64_t)(ver1 - ver2) >= 0)) {
		active_cp = cp1;
		active_cp_off = cp1_off;
		active_csum_off = csum_off1;
		printf("Active checkpoint:    #1 (ver=%llu)\n", (unsigned long long)ver1);
	} else {
		active_cp = cp2;
		active_cp_off = cp2_off;
		active_csum_off = csum_off2;
		printf("Active checkpoint:    #2 (ver=%llu)\n", (unsigned long long)ver2);
	}

	printf("Valid blocks/inodes:  blocks=%llu, free_segs=%u, nodes=%u, inodes=%u\n",
		(unsigned long long)f2fs_le64(active_cp + CP_OFF_VALID_BLOCK_COUNT),
		f2fs_le32(active_cp + CP_OFF_FREE_SEG_COUNT),
		f2fs_le32(active_cp + CP_OFF_VALID_NODE_COUNT),
		f2fs_le32(active_cp + CP_OFF_VALID_INODE_COUNT));

	flags = f2fs_le32(active_cp + CP_OFF_CKPT_FLAGS);
	print_cp_flags(flags);

	if (flags & (CP_ERROR_FLAG | CP_FSCK_FLAG)) {
		printf("Notice: Active checkpoint has %s%s%s set.\n",
			(flags & CP_ERROR_FLAG) ? "CP_ERROR_FLAG" : "",
			((flags & CP_ERROR_FLAG) && (flags & CP_FSCK_FLAG)) ? " + " : "",
			(flags & CP_FSCK_FLAG) ? "CP_FSCK_FLAG" : "");
		if (do_repair) {
			uint32_t new_flags = flags & ~(CP_ERROR_FLAG | CP_FSCK_FLAG);
			uint32_t new_crc;

			f2fs_put_le32(active_cp + CP_OFF_CKPT_FLAGS, new_flags);
			new_crc = f2fs_crc32(active_cp, active_csum_off);
			f2fs_put_le32(active_cp + active_csum_off, new_crc);

			if (pwrite_exact(fd, active_cp, F2FS_BLKSIZE, active_cp_off) < 0)
				bb_perror_msg_and_die("failed writing repaired checkpoint header");

			pack_blks = f2fs_le32(active_cp + CP_OFF_PACK_TOTAL_BLKS);
			if (pack_blks > 1 && pack_blks <= blks_per_seg) {
				off_t footer_off = active_cp_off + (off_t)(pack_blks - 1) * F2FS_BLKSIZE;
				if (pwrite_exact(fd, active_cp, F2FS_BLKSIZE, footer_off) < 0)
					bb_perror_msg_and_die("failed writing repaired checkpoint footer");
			}
			printf("Fixed: Cleared CP_ERROR_FLAG/CP_FSCK_FLAG and updated CRC32 (0x%08x).\n", new_crc);
			exit_code |= 1;
		} else {
			exit_code |= 4;
		}
	}

out:
	free(sb0);
	free(sb1);
	free(cp1);
	free(cp2);
	xclose(fd);
	return exit_code;
}