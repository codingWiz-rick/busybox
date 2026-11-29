/* vi: set sw=4 ts=4: */
/*
 * SquashFS tools (mksquashfs / sqfstar / unsquashfs / sqfscat) BusyBox glue
 *
 * Wraps upstream plougher/squashfs-tools 4.7.5 (GPLv2+) into BusyBox applets
 * with clean symbol isolation and shared callback dispatch.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config MKSQUASHFS
//config:	bool "mksquashfs (create squashfs filesystems)"
//config:	default y
//config:	help
//config:	  Create SquashFS compressed read-only filesystem images (upstream
//config:	  squashfs-tools 4.7.5 with gzip, lz4, xz, zstd, and xattr support).
//config:
//config:config FEATURE_SQFSTAR
//config:	bool "sqfstar (convert tar archive to squashfs)"
//config:	default y
//config:	depends on MKSQUASHFS
//config:	help
//config:	  Provide sqfstar applet alias to create SquashFS images from tar
//config:	  archives on stdin.
//config:
//config:config UNSQUASHFS
//config:	bool "unsquashfs (extract/inspect squashfs filesystems)"
//config:	default y
//config:	help
//config:	  List and extract files from SquashFS compressed read-only
//config:	  filesystem images without kernel mounting (upstream 4.7.5).
//config:
//config:config FEATURE_SQFSCAT
//config:	bool "sqfscat (cat files from squashfs to stdout)"
//config:	default y
//config:	depends on UNSQUASHFS
//config:	help
//config:	  Provide sqfscat applet alias to stream files directly from a
//config:	  SquashFS image to standard output.

//applet:IF_MKSQUASHFS(APPLET(mksquashfs, BB_DIR_USR_BIN, BB_SUID_DROP))
//applet:IF_FEATURE_SQFSTAR(APPLET_ODDNAME(sqfstar, mksquashfs, BB_DIR_USR_BIN, BB_SUID_DROP, sqfstar))
//applet:IF_UNSQUASHFS(APPLET(unsquashfs, BB_DIR_USR_BIN, BB_SUID_DROP))
//applet:IF_FEATURE_SQFSCAT(APPLET_ODDNAME(sqfscat, unsquashfs, BB_DIR_USR_BIN, BB_SUID_DROP, sqfscat))

//kbuild:lib-$(CONFIG_MKSQUASHFS) += squashfs_applets.o
//kbuild:lib-$(CONFIG_UNSQUASHFS) += squashfs_applets.o

//usage:#define mksquashfs_trivial_usage
//usage:       "SOURCE1 [SOURCE2 ...] FILESYSTEM [OPTIONS]"
//usage:#define mksquashfs_full_usage "\n\n"
//usage:       "Create a SquashFS compressed read-only filesystem image\n"
//usage:     "\n	-comp COMP	Select compressor (gzip, lz4, xz, zstd, lzo if built)"
//usage:     "\n	-b SIZE		Data block size (default 131072)"
//usage:     "\n	-all-root	Make all files owned by root"
//usage:     "\n	-noappend	Overwrite existing destination instead of appending"
//usage:     "\n	-help		Full upstream option reference"
//usage:
//usage:#define sqfstar_trivial_usage
//usage:       "[OPTIONS] FILESYSTEM [exclude_dirs/files]"
//usage:#define sqfstar_full_usage "\n\n"
//usage:       "Create a SquashFS filesystem image from a tar stream on stdin\n"
//usage:     "\n	-comp COMP	Select compressor (gzip, lz4, xz, zstd, lzo if built)"
//usage:     "\n	-help		Full upstream option reference"
//usage:
//usage:#define unsquashfs_trivial_usage
//usage:       "[OPTIONS] FILESYSTEM [files_to_extract]"
//usage:#define unsquashfs_full_usage "\n\n"
//usage:       "List or extract files from a SquashFS filesystem image\n"
//usage:     "\n	-d, -dest DIR	Extract to DIR (default: squashfs-root)"
//usage:     "\n	-l, -ls		List filesystem contents without extracting"
//usage:     "\n	-ll		Long listing with permissions/uid/gid/size"
//usage:     "\n	-s, -stat	Display superblock and compressor information"
//usage:     "\n	-cat		Write extracted files to stdout"
//usage:     "\n	-f, -force	Overwrite existing files"
//usage:     "\n	-help		Full upstream option reference"
//usage:
//usage:#define sqfscat_trivial_usage
//usage:       "[OPTIONS] FILESYSTEM [files...]"
//usage:#define sqfscat_full_usage "\n\n"
//usage:       "Stream files from a SquashFS filesystem image to stdout\n"
//usage:     "\n	-help		Full upstream option reference"

#include "libbb.h"
#include <stdarg.h>

static int sqfs_active_unsquash;

#if ENABLE_MKSQUASHFS
extern int sqmk_main(int argc, char **argv);
extern void sqmk_pre_exit_squashfs(void);
extern void sqmk_vprogressbar_error(char *fmt, va_list ap);
extern long long sqmk_read_bytes(int fd, void *buff, long long bytes);
extern int sqmk_read_fs_bytes(int fd, long long byte, long long bytes, void *buff);
extern int sqmk_read_block(int fd, long long start, long long *next, int expected, void *block);
#endif

#if ENABLE_UNSQUASHFS
extern int squn_main(int argc, char **argv);
extern void squn_pre_exit_squashfs(void);
extern void squn_vprogressbar_error(char *fmt, va_list ap);
extern long long squn_read_bytes(int fd, void *buff, long long bytes);
extern int squn_read_fs_bytes(int fd, long long byte, long long bytes, void *buff);
extern int squn_read_block(int fd, long long start, long long *next, int expected, void *block);
#endif

/*
 * Shared callbacks invoked by common squashfs-tools helper modules
 * (date.c, memory.c, print_pager.c, limit.c, read_xattrs.c, compressor wrappers).
 */
void pre_exit_squashfs(void);
void pre_exit_squashfs(void)
{
#if ENABLE_UNSQUASHFS && ENABLE_MKSQUASHFS
	if (sqfs_active_unsquash)
		squn_pre_exit_squashfs();
	else
		sqmk_pre_exit_squashfs();
#elif ENABLE_UNSQUASHFS
	squn_pre_exit_squashfs();
#elif ENABLE_MKSQUASHFS
	sqmk_pre_exit_squashfs();
#endif
}

void progressbar_error(char *fmt, ...) __attribute__((format(printf, 1, 2)));
void progressbar_error(char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
#if ENABLE_UNSQUASHFS && ENABLE_MKSQUASHFS
	if (sqfs_active_unsquash)
		squn_vprogressbar_error(fmt, ap);
	else
		sqmk_vprogressbar_error(fmt, ap);
#elif ENABLE_UNSQUASHFS
	squn_vprogressbar_error(fmt, ap);
#elif ENABLE_MKSQUASHFS
	sqmk_vprogressbar_error(fmt, ap);
#endif
	va_end(ap);
}

long long read_bytes(int fd, void *buff, long long bytes);
long long read_bytes(int fd, void *buff, long long bytes)
{
#if ENABLE_UNSQUASHFS && ENABLE_MKSQUASHFS
	if (sqfs_active_unsquash)
		return squn_read_bytes(fd, buff, bytes);
	return sqmk_read_bytes(fd, buff, bytes);
#elif ENABLE_UNSQUASHFS
	return squn_read_bytes(fd, buff, bytes);
#elif ENABLE_MKSQUASHFS
	return sqmk_read_bytes(fd, buff, bytes);
#endif
}

int read_fs_bytes(int fd, long long byte, long long bytes, void *buff);
int read_fs_bytes(int fd, long long byte, long long bytes, void *buff)
{
#if ENABLE_UNSQUASHFS && ENABLE_MKSQUASHFS
	if (sqfs_active_unsquash)
		return squn_read_fs_bytes(fd, byte, bytes, buff);
	return sqmk_read_fs_bytes(fd, byte, bytes, buff);
#elif ENABLE_UNSQUASHFS
	return squn_read_fs_bytes(fd, byte, bytes, buff);
#elif ENABLE_MKSQUASHFS
	return sqmk_read_fs_bytes(fd, byte, bytes, buff);
#endif
}

int read_block(int fd, long long start, long long *next, int expected, void *block);
int read_block(int fd, long long start, long long *next, int expected, void *block)
{
#if ENABLE_UNSQUASHFS && ENABLE_MKSQUASHFS
	if (sqfs_active_unsquash)
		return squn_read_block(fd, start, next, expected, block);
	return sqmk_read_block(fd, start, next, expected, block);
#elif ENABLE_UNSQUASHFS
	return squn_read_block(fd, start, next, expected, block);
#elif ENABLE_MKSQUASHFS
	return sqmk_read_block(fd, start, next, expected, block);
#endif
}

#if ENABLE_MKSQUASHFS
int mksquashfs_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int mksquashfs_main(int argc, char **argv)
{
	sqfs_active_unsquash = 0;
	return sqmk_main(argc, argv);
}
#endif

#if ENABLE_UNSQUASHFS
int unsquashfs_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int unsquashfs_main(int argc, char **argv)
{
	sqfs_active_unsquash = 1;
	return squn_main(argc, argv);
}
#endif
