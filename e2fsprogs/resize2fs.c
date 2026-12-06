/* vi: set sw=4 ts=4: */
/*
 * resize2fs: online ext2/ext3/ext4 filesystem resizer and capacity inspector
 *
 * Uses the Linux kernel EXT4_IOC_RESIZE_FS ioctl for safe, atomic online
 * expansion of mounted ext4 filesystems (including /data and loop-mounted
 * container images with 64bit, flex_bg, and metadata_csum enabled).
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config RESIZE2FS
//config:	bool "resize2fs (online ext4 resizer)"
//config:	default y
//config:	help
//config:	  resize2fs inspects ext2/ext3/ext4 filesystem capacity and performs
//config:	  online resizing of mounted ext4 filesystems via EXT4_IOC_RESIZE_FS.

//applet:IF_RESIZE2FS(APPLET_NOEXEC(resize2fs, resize2fs, BB_DIR_SBIN, BB_SUID_DROP, resize2fs))

//kbuild:lib-$(CONFIG_RESIZE2FS) += resize2fs.o

//usage:#define resize2fs_trivial_usage
//usage:       "[-f] [-p] [-P] DEVICE [SIZE]"
//usage:
//usage:#define resize2fs_full_usage "\n\n"
//usage:       "Resize a mounted ext2/ext3/ext4 filesystem or inspect capacity\n"
//usage:     "\n	-f	Force resize attempt"
//usage:     "\n	-p	Print progress / resize summary"
//usage:     "\n	-P	Print minimum / current / backing device size and exit"
//usage:     "\n	SIZE	Target size in blocks, or with K/M/G/T/s suffix (default: max)"

#include "libbb.h"
#include <linux/fs.h>
#include <mntent.h>
#include <sys/ioctl.h>
#include "bb_e2fs_defs.h"

#ifndef EXT4_IOC_RESIZE_FS
# define EXT4_IOC_RESIZE_FS	_IOW('f', 16, uint64_t)
#endif

#ifndef BLKGETSIZE64
# define BLKGETSIZE64		_IOR(0x12, 114, size_t)
#endif

enum {
	OPT_f = 1 << 0,
	OPT_p = 1 << 1,
	OPT_P = 1 << 2,
};

static uint32_t r2fs_le32(const void *p)
{
	const uint8_t *b = p;
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8)
		| ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static uint16_t r2fs_le16(const void *p)
{
	const uint8_t *b = p;
	return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}

static uint64_t get_backing_size_bytes(int fd, const struct stat *st)
{
	uint64_t bytes = 0;

	if (S_ISBLK(st->st_mode)) {
		if (ioctl(fd, BLKGETSIZE64, &bytes) < 0)
			bb_perror_msg_and_die("BLKGETSIZE64");
		return bytes;
	}
	return (uint64_t)st->st_size;
}

static uint64_t parse_target_blocks(const char *arg, uint32_t block_size)
{
	char *end = NULL;
	unsigned long long val;
	uint64_t bytes;

	if (!arg || !arg[0])
		bb_error_msg_and_die("empty size argument");

	errno = 0;
	val = strtoull(arg, &end, 10);
	if (errno || end == arg)
		bb_error_msg_and_die("invalid size: %s", arg);

	if (*end == '\0')
		return (uint64_t)val; /* raw filesystem blocks */

	if (end[1] != '\0')
		bb_error_msg_and_die("invalid size suffix: %s", arg);

	switch (*end) {
	case 's': case 'S':
		bytes = (uint64_t)val * 512ULL;
		break;
	case 'k': case 'K':
		bytes = (uint64_t)val * 1024ULL;
		break;
	case 'm': case 'M':
		bytes = (uint64_t)val * 1024ULL * 1024ULL;
		break;
	case 'g': case 'G':
		bytes = (uint64_t)val * 1024ULL * 1024ULL * 1024ULL;
		break;
	case 't': case 'T':
		bytes = (uint64_t)val * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
		break;
	default:
		bb_error_msg_and_die("unknown size suffix '%c'", *end);
	}
	return bytes / block_size;
}

/*
 * Locate the mount point for @dev_path by matching either canonical path
 * or block device major:minor (st_rdev) in /proc/mounts.
 */
static char *find_mountpoint_for_dev(const char *dev_path, const struct stat *dev_st)
{
	FILE *fp;
	struct mntent *me;
	char *real_dev = realpath(dev_path, NULL);
	char *found = NULL;

	fp = setmntent("/proc/mounts", "r");
	if (!fp)
		fp = setmntent("/etc/mtab", "r");
	if (!fp) {
		free(real_dev);
		return NULL;
	}

	while ((me = getmntent(fp)) != NULL) {
		struct stat mst;
		if (strcmp(me->mnt_fsname, dev_path) == 0
		 || (real_dev && strcmp(me->mnt_fsname, real_dev) == 0)) {
			found = xstrdup(me->mnt_dir);
			break;
		}
		if (S_ISBLK(dev_st->st_mode) && stat(me->mnt_fsname, &mst) == 0
		 && S_ISBLK(mst.st_mode) && mst.st_rdev == dev_st->st_rdev) {
			found = xstrdup(me->mnt_dir);
			break;
		}
	}

	endmntent(fp);
	free(real_dev);
	return found;
}

int resize2fs_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int resize2fs_main(int argc UNUSED_PARAM, char **argv)
{
	unsigned opts;
	const char *dev_path;
	const char *size_arg = NULL;
	struct ext2_super_block *sb;
	struct stat st;
	int fd, mnt_fd;
	uint32_t block_size, incompat;
	uint64_t cur_blocks, max_blocks, target_blocks, dev_bytes;
	char *mnt_dir;

	opts = getopt32(argv, "^" "fpP" "\0" "-1:?2");
	argv += optind;
	dev_path = argv[0];
	if (argv[1])
		size_arg = argv[1];

	fd = xopen(dev_path, O_RDONLY);
	xfstat(fd, &st, dev_path);
	dev_bytes = get_backing_size_bytes(fd, &st);

	sb = xzalloc(1024);
	xlseek(fd, 1024, SEEK_SET);
	xread(fd, sb, 1024);
	xclose(fd);

	if (r2fs_le16(&sb->s_magic) != EXT2_SUPER_MAGIC)
		bb_error_msg_and_die("%s: not an ext2/ext3/ext4 filesystem", dev_path);

	block_size = 1024U << r2fs_le32(&sb->s_log_block_size);
	incompat = r2fs_le32(&sb->s_feature_incompat);
	cur_blocks = r2fs_le32(&sb->s_blocks_count);
	if (incompat & EXT4_FEATURE_INCOMPAT_64BIT)
		cur_blocks |= ((uint64_t)r2fs_le32(&sb->s_blocks_count_hi)) << 32;

	max_blocks = dev_bytes / block_size;
	mnt_dir = find_mountpoint_for_dev(dev_path, &st);

	if (opts & OPT_P) {
		printf("Device:           %s\n", dev_path);
		printf("Mount point:      %s\n", mnt_dir ? mnt_dir : "(not mounted)");
		printf("Block size:       %u\n", block_size);
		printf("Current blocks:   %llu (%llu MiB)\n",
			(unsigned long long)cur_blocks,
			(unsigned long long)((cur_blocks * block_size) >> 20));
		printf("Backing capacity: %llu (%llu MiB)\n",
			(unsigned long long)max_blocks,
			(unsigned long long)((max_blocks * block_size) >> 20));
		free(mnt_dir);
		free(sb);
		return EXIT_SUCCESS;
	}

	target_blocks = size_arg ? parse_target_blocks(size_arg, block_size) : max_blocks;

	if (target_blocks == 0)
		bb_error_msg_and_die("invalid target size (0 blocks)");

	if (target_blocks > max_blocks && !(opts & OPT_f)) {
		bb_error_msg_and_die("target %llu blocks exceeds backing device size %llu blocks",
			(unsigned long long)target_blocks, (unsigned long long)max_blocks);
	}

	if (target_blocks == cur_blocks) {
		printf("The filesystem on %s is already %llu (%uk) blocks long. Nothing to do!\n",
			dev_path, (unsigned long long)cur_blocks, block_size / 1024U);
		free(mnt_dir);
		free(sb);
		return EXIT_SUCCESS;
	}

	if (!mnt_dir) {
		bb_error_msg_and_die("%s is not mounted; mount it read-write to perform online EXT4_IOC_RESIZE_FS",
			dev_path);
	}

	mnt_fd = xopen(mnt_dir, O_RDONLY);
	if (ioctl(mnt_fd, EXT4_IOC_RESIZE_FS, &target_blocks) < 0)
		bb_perror_msg_and_die("EXT4_IOC_RESIZE_FS(%s, %llu blocks) failed",
			mnt_dir, (unsigned long long)target_blocks);
	xclose(mnt_fd);

	printf("Filesystem at %s (%s) resized from %llu to %llu (%uk) blocks.\n",
		mnt_dir, dev_path,
		(unsigned long long)cur_blocks,
		(unsigned long long)target_blocks,
		block_size / 1024U);

	free(mnt_dir);
	free(sb);
	return EXIT_SUCCESS;
}