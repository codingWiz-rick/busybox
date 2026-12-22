/* vi: set sw=4 ts=4: */
/*
 * selfupdate - atomically replace the running busybox binary
 *
 * rename(2) swaps the directory entry while the running image keeps its
 * inode, so already-executing applets are untouched and every new exec
 * picks up the new binary.  The replacement is staged in the target
 * directory (same filesystem) so the final rename is atomic, optionally
 * smoke-tested by executing it, and fsync()ed before the swap so a crash
 * can never leave a truncated binary in place.
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */

//config:config SELFUPDATE
//config:	bool "selfupdate (atomically replace the running busybox binary)"
//config:	default y
//config:	help
//config:	  Installs a new busybox image over the running binary.  The new
//config:	  file is staged next to the target, optionally sanity-checked by
//config:	  executing it, then renamed into place: running processes keep
//config:	  the old inode while new execs get the new image.

//applet:IF_SELFUPDATE(APPLET(selfupdate, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_SELFUPDATE) += selfupdate.o

//usage:#define selfupdate_trivial_usage
//usage:       "[-n] [-d DEST] NEW_BIN"
//usage:#define selfupdate_full_usage "\n\n"
//usage:       "Install NEW_BIN over the running busybox binary"
//usage:     "\n	-d DEST	Target path (default: the running binary)"
//usage:     "\n	-n	Do not execute NEW_BIN as a sanity check"

#include "libbb.h"

#include <sys/stat.h>
#include <sys/wait.h>

/*
 * selfupdate_verify - Execute the staged image as a smoke test
 * @path: Staged binary, not yet installed
 *
 * Runs "<path> true" with argv[0]="busybox": a healthy busybox dispatches
 * the true applet and exits 0.  A corrupt or foreign image fails here
 * instead of after the running binary has been replaced.
 *
 * Return: true when the staged image ran successfully.
 */
static bool selfupdate_verify(const char *path)
{
	pid_t pid;
	int status;

	pid = fork();
	if (pid < 0)
		return false;
	if (pid == 0) {
		/* argv[0] must be "busybox" so multi-call dispatch works even
		 * when the staged file is named differently from the applet
		 * link target; execv() still executes @path. */
		char *argv[] = { (char *)"busybox", (char *)"true", NULL };

		/* Bound the smoke test so a broken image that hangs at
		 * startup cannot wedge selfupdate forever. */
		alarm(10);
		execv(path, argv);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return false;
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/*
 * selfupdate_copy - Copy an open source descriptor into a fresh file
 * @src: Readable descriptor positioned at offset 0
 * @dst: Destination path, must not exist
 * @mode: Permission bits for the staged file
 *
 * bb_copyfd_eof() handles short reads and EINTR; the data is fsync()ed
 * before returning so the caller's atomic rename can never publish a
 * partially written image after a power loss.
 *
 * Return: true on success, false after reporting the error.
 */
static bool selfupdate_copy(int src, const char *dst, mode_t mode)
{
	int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);

	if (out < 0) {
		bb_perror_msg("can't create %s", dst);
		return false;
	}
	/* open() applies the umask; force the exact requested permissions. */
	if (fchmod(out, mode) != 0) {
		bb_perror_msg("can't chmod %s", dst);
		close(out);
		unlink(dst);
		return false;
	}
	if (bb_copyfd_eof(src, out) < 0 || fsync(out) != 0) {
		bb_perror_msg("can't write %s", dst);
		close(out);
		unlink(dst);
		return false;
	}
	if (close(out) != 0) {
		bb_perror_msg("can't close %s", dst);
		unlink(dst);
		return false;
	}
	return true;
}

/*
 * selfupdate_fsync_parent - Persist the rename in the destination directory
 * @path: Installed binary path
 *
 * rename() is atomic for the entry itself, but the directory block must be
 * flushed separately to survive a power loss immediately after installation.
 */
static void selfupdate_fsync_parent(const char *path)
{
	char *dir = xstrdup(path);
	char *slash = strrchr(dir, '/');
	int fd;

	if (slash) {
		if (slash == dir)
			slash[1] = '\0';
		else
			*slash = '\0';
	} else {
		dir[0] = '.';
		dir[1] = '\0';
	}
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	if (fd >= 0) {
		if (fsync(fd) != 0 && errno != EINVAL)
			bb_perror_msg("fsync %s", dir);
		close(fd);
	}
	free(dir);
}

int selfupdate_main(int argc UNUSED_PARAM, char **argv) MAIN_EXTERNALLY_VISIBLE;
int selfupdate_main(int argc UNUSED_PARAM, char **argv)
{
	char *dest_arg = NULL;
	const char *dest;
	const char *src_path;
	char *running = NULL;
	char *tmp_path;
	unsigned opts;
	int src;
	struct stat st, dst_st;
	mode_t install_mode;
	char elf[4];
	size_t len;

	opts = getopt32(argv, "nd:", &dest_arg);
	argv += optind;

	if (!argv[0])
		bb_show_usage();
	src_path = argv[0];

	dest = dest_arg;
	if (!dest) {
		running = xmalloc_readlink("/proc/self/exe");
		if (!running)
			bb_error_msg_and_die("can't resolve the running binary");
		len = strlen(running);
		if (len > 10 && strcmp(running + len - 10, " (deleted)") == 0)
			bb_error_msg_and_die("running binary was deleted; use -d DEST");
		dest = running;
	}

	src = open_or_warn(src_path, O_RDONLY);
	if (src < 0)
		return EXIT_FAILURE;
	if (fstat(src, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4096)
		bb_error_msg_and_die("%s: not a regular kernel image", src_path);
	if (full_read(src, elf, sizeof(elf)) != (ssize_t)sizeof(elf) ||
	    elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F')
		bb_error_msg_and_die("%s: not an ELF image", src_path);
	xlseek(src, 0, SEEK_SET);

	/* Preserve the installed binary's permission bits (setuid included)
	 * when replacing an existing regular file; default to 0755 otherwise. */
	if (stat(dest, &dst_st) == 0 && S_ISREG(dst_st.st_mode))
		install_mode = dst_st.st_mode & 07777;
	else
		install_mode = 0755;

	tmp_path = xasprintf("%s.new.%u", dest, (unsigned)getpid());

	if (!selfupdate_copy(src, tmp_path, install_mode)) {
		close(src);
		free(tmp_path);
		free(running);
		return EXIT_FAILURE;
	}
	close(src);

	if (!(opts & 1) && !selfupdate_verify(tmp_path)) {
		bb_error_msg("%s does not execute, keeping %s", tmp_path, dest);
		unlink(tmp_path);
		free(tmp_path);
		free(running);
		return EXIT_FAILURE;
	}

	if (rename(tmp_path, dest) != 0) {
		bb_perror_msg("can't replace %s", dest);
		unlink(tmp_path);
		free(tmp_path);
		free(running);
		return EXIT_FAILURE;
	}

	selfupdate_fsync_parent(dest);
	printf("installed %s over %s\n", src_path, dest);
	free(tmp_path);
	free(running);
	return EXIT_SUCCESS;
}
