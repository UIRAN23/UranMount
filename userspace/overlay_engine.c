// SPDX-License-Identifier: GPL-2.0
/*
 * overlay_engine.c - Hybrid Image-Backed OverlayFS Backend for UranMount.
 *
 * Stages OverlayFS modules into a journal-less ext4 loop image (/data/adb/uranmount/modules.img)
 * sized dynamically with Android's mke2fs + e2fsck, signature-cached for fast boots,
 * preserving ColorOS/OPLUS my_* partitions, .replace/.wh.* and .remove markers, stock child
 * submounts via pre-mount chdir(), and automatic partition SELinux context labeling.
 * Falls back cleanly to tmpfs staging only if loop/mke2fs is unavailable on a kernel.
 */
#include "um_common.h"

#define MAX_OVL_PARTS     64
#define MAX_OVL_LAYERS    256
#define MAX_FLAT_OVL_LAYERS 58
#define MAX_CHILD_MNTS    64
#define UM_OVL_IMG_REBUILD_MNT "/dev/.uranmount_img_build"
#define UM_OVL_COLLAPSE_ROOT   "/dev/.uranmount_stg"

#define EXT4_MIN_IMG_BYTES    (64ULL * 1024ULL * 1024ULL)
#define EXT4_HEADROOM_BYTES   (16ULL * 1024ULL * 1024ULL)
#define EXT4_ALIGN_BYTES      (4ULL * 1024ULL * 1024ULL)
#define EXT4_BYTES_PER_INODE  4096ULL
#define EXT4_MAX_1K_LIMIT     (256ULL * 1024ULL * 1024ULL)

#ifndef __NR_open_tree
#define __NR_open_tree 428
#endif
#ifndef __NR_move_mount
#define __NR_move_mount 429
#endif
#ifndef __NR_fsopen
#define __NR_fsopen 430
#endif
#ifndef __NR_fsconfig
#define __NR_fsconfig 431
#endif
#ifndef __NR_fsmount
#define __NR_fsmount 432
#endif

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef OPEN_TREE_CLOEXEC
#define OPEN_TREE_CLOEXEC O_CLOEXEC
#endif
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif
#ifndef FSOPEN_CLOEXEC
#define FSOPEN_CLOEXEC 0x00000001
#endif
#ifndef FSCONFIG_SET_STRING
#define FSCONFIG_SET_STRING 1
#endif
#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE 6
#endif
#ifndef FSMOUNT_CLOEXEC
#define FSMOUNT_CLOEXEC 0x00000001
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#endif

struct ovl_target_plan {
	char target[64];
	char part[64];
	char layers[MAX_OVL_LAYERS][PATH_MAX];
	int nlayers;
	int mounted;
};

struct size_stats {
	uint64_t data_bytes;
	uint64_t entries;
	uint64_t sig;
};

static uint64_t fnv1a_upd(uint64_t h, const void *data, size_t len)
{
	const unsigned char *p = data;
	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

int um_mkdir_p(const char *path, mode_t mode)
{
	char tmp[PATH_MAX], *p;
	size_t len;

	len = strlen(path);
	if (!len || len >= sizeof(tmp))
		return -ENAMETOOLONG;
	memcpy(tmp, path, len + 1);
	for (p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(tmp, mode) != 0 && errno != EEXIST)
				return -errno;
			*p = '/';
		}
	}
	if (mkdir(tmp, mode) != 0 && errno != EEXIST)
		return -errno;
	return 0;
}

int um_is_separate_system_partition(const char *name)
{
	char root_p[128], sys_p[128];
	struct stat st_root, st_sys;

	if (!name || !*name || !strcmp(name, "system"))
		return 0;
	snprintf(root_p, sizeof(root_p), "/%s", name);
	snprintf(sys_p, sizeof(sys_p), "/system/%s", name);
	if (stat(root_p, &st_root) == 0 && S_ISDIR(st_root.st_mode)) {
		if (lstat(sys_p, &st_sys) == 0 && S_ISLNK(st_sys.st_mode))
			return 1;
	}
	return 0;
}

static int selinux_ctx_usable(const char *ctx, size_t len)
{
	if (!ctx || len < 11)
		return 0;
	if (strncmp(ctx, "u:object_r:", 11) != 0)
		return 0;
	if (strstr(ctx, ":unlabeled:") ||
	    strstr(ctx, ":adb_data_file:") ||
	    strstr(ctx, ":system_data_file:") ||
	    strstr(ctx, ":apk_data_file:") ||
	    strstr(ctx, ":data_file:") ||
	    strstr(ctx, ":ksu_file:") ||
	    strstr(ctx, ":magisk_file:") ||
	    strstr(ctx, ":sdcardfs:") ||
	    strstr(ctx, ":fuse:") ||
	    strstr(ctx, ":tmpfs:") ||
	    strstr(ctx, ":rootfs:"))
		return 0;
	return 1;
}

static const char *partition_fallback_ctx(const char *vpath)
{
	const char *sub;

	if (!vpath)
		return "u:object_r:system_file:s0";
	if (!strncmp(vpath, "/odm/", 5) || !strcmp(vpath, "/odm") ||
	    !strncmp(vpath, "/vendor/", 8) || !strcmp(vpath, "/vendor")) {
		sub = !strncmp(vpath, "/odm/", 5) ? vpath + 4 :
		      !strncmp(vpath, "/vendor/", 8) ? vpath + 7 : "";
		if (!strncmp(sub, "/etc/", 5) || !strcmp(sub, "/etc") ||
		    !strncmp(sub, "/firmware/", 10) || !strcmp(sub, "/firmware"))
			return "u:object_r:vendor_configs_file:s0";
		if (!strncmp(sub, "/app/", 5) || !strncmp(sub, "/priv-app/", 10))
			return "u:object_r:vendor_app_file:s0";
		if (!strncmp(sub, "/overlay/", 9))
			return "u:object_r:vendor_overlay_file:s0";
		return "u:object_r:vendor_file:s0";
	}
	return "u:object_r:system_file:s0";
}

static int read_usable_selinux_ctx(const char *path, char *out, size_t out_sz)
{
	ssize_t n;
	size_t raw_len;

	if (!path || !*path)
		return -ENODATA;
	n = lgetxattr(path, "security.selinux", out, out_sz - 1);
	if (n <= 0 || n >= (ssize_t)out_sz)
		return -ENODATA;
	raw_len = out[n - 1] ? (size_t)n : (size_t)(n - 1);
	if (!raw_len)
		return -ENODATA;
	out[raw_len] = '\0';
	if (!selinux_ctx_usable(out, raw_len))
		return -ENODATA;
	return (int)(raw_len + 1);
}

void um_overlay_apply_selinux_ctx(const char *dst, const char *src, const char *stock_vpath)
{
	char ctx[256];
	int len;

	len = read_usable_selinux_ctx(src, ctx, sizeof(ctx));
	if (len <= 0 && stock_vpath && *stock_vpath)
		len = read_usable_selinux_ctx(stock_vpath, ctx, sizeof(ctx));
	if (len <= 0 && stock_vpath && *stock_vpath) {
		char parent[PATH_MAX];
		snprintf(parent, sizeof(parent), "%s", stock_vpath);
		char *sl = strrchr(parent, '/');
		if (sl && sl > parent) {
			*sl = '\0';
			len = read_usable_selinux_ctx(parent, ctx, sizeof(ctx));
		}
	}
	if (len <= 0) {
		const char *def = partition_fallback_ctx(stock_vpath);
		lsetxattr(dst, "security.selinux", def, strlen(def) + 1, 0);
	} else {
		lsetxattr(dst, "security.selinux", ctx, (size_t)len, 0);
	}
}

int um_overlay_copy_with_meta(const char *src, const char *dst, const struct stat *st,
			      const char *stock_vpath)
{
	int sfd = open(src, O_RDONLY);
	int dfd;
	char buf[32768];
	ssize_t n;
	mode_t mode = (st->st_mode & 07777) ? (st->st_mode & 07777) : 0644;

	if (sfd < 0)
		return -errno;
	dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (dfd < 0) {
		int e = -errno;
		close(sfd);
		return e;
	}
	while ((n = read(sfd, buf, sizeof(buf))) > 0) {
		ssize_t off = 0;
		while (off < n) {
			ssize_t w = write(dfd, buf + off, (size_t)(n - off));
			if (w < 0) {
				if (errno == EINTR) continue;
				int e = -errno;
				close(sfd);
				close(dfd);
				return e;
			}
			off += w;
		}
	}
	if (n < 0) {
		int e = -errno;
		close(sfd);
		close(dfd);
		return e;
	}
	close(sfd);
	fchown(dfd, 0, 0);
	fchmod(dfd, mode);
	close(dfd);

	um_overlay_apply_selinux_ctx(dst, src, stock_vpath);
	return 0;
}

static void scan_tree_for_plan(const char *dir, const char *vbase,
			       int is_system_root, struct size_stats *st_out)
{
	DIR *d = opendir(dir);
	struct dirent *e;

	if (!d)
		return;
	while ((e = readdir(d))) {
		char sp[PATH_MAX], vp[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (is_system_root && um_is_separate_system_partition(e->d_name))
			continue;
		if (snprintf(sp, sizeof(sp), "%s/%s", dir, e->d_name) >= (int)sizeof(sp) ||
		    snprintf(vp, sizeof(vp), "%s/%s", vbase, e->d_name) >= (int)sizeof(vp))
			continue;
		if (lstat(sp, &st) != 0)
			continue;

		st_out->entries++;
		st_out->sig = fnv1a_upd(st_out->sig, vp, strlen(vp) + 1);
		uint64_t meta[3] = { (uint64_t)st.st_mode, (uint64_t)st.st_size, (uint64_t)st.st_mtime };
		st_out->sig = fnv1a_upd(st_out->sig, meta, sizeof(meta));

		if (S_ISREG(st.st_mode)) {
			uint64_t sz = (uint64_t)st.st_size;
			st_out->data_bytes += ((sz + 1023ULL) / 1024ULL) * 1024ULL;
		} else if (S_ISLNK(st.st_mode)) {
			char tgt[PATH_MAX];
			ssize_t ln = readlink(sp, tgt, sizeof(tgt) - 1);
			if (ln > 0)
				st_out->sig = fnv1a_upd(st_out->sig, tgt, (size_t)ln);
		} else if (S_ISDIR(st.st_mode)) {
			char xval;
			if (lgetxattr(sp, "trusted.overlay.opaque", &xval, 1) == 1 && xval == 'y')
				st_out->sig = fnv1a_upd(st_out->sig, "OPQ", 3);
			scan_tree_for_plan(sp, vp, 0, st_out);
		}
	}
	closedir(d);
}

static int stage_tree_to_dir(const char *src, const char *dst, const char *stock_vbase,
			     int is_system_root)
{
	struct stat src_st;
	DIR *d;
	struct dirent *e;
	int opq = 0;
	mode_t mode;

	if (lstat(src, &src_st) != 0)
		return -errno;
	mode = (src_st.st_mode & 07777) ? (src_st.st_mode & 07777) : 0755;
	if (um_mkdir_p(dst, mode) != 0)
		return -EIO;
	chown(dst, 0, 0);
	chmod(dst, mode);
	um_overlay_apply_selinux_ctx(dst, src, stock_vbase);

	char xval;
	if (lgetxattr(src, "trusted.overlay.opaque", &xval, 1) == 1 && xval == 'y')
		opq = 1;

	d = opendir(src);
	if (!d)
		return -errno;
	while ((e = readdir(d))) {
		char sp[PATH_MAX], dp[PATH_MAX], vp[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (is_system_root && um_is_separate_system_partition(e->d_name))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".wh..wh..opq")) {
			opq = 1;
			continue;
		}
		if (!strcmp(e->d_name, ".remove"))
			continue;
		if (!strncmp(e->d_name, ".wh.", 4) && e->d_name[4]) {
			if (snprintf(dp, sizeof(dp), "%s/%s", dst, e->d_name + 4) < (int)sizeof(dp))
				mknod(dp, S_IFCHR | 0000, makedev(0, 0));
			continue;
		}
		if (snprintf(sp, sizeof(sp), "%s/%s", src, e->d_name) >= (int)sizeof(sp) ||
		    snprintf(dp, sizeof(dp), "%s/%s", dst, e->d_name) >= (int)sizeof(dp) ||
		    snprintf(vp, sizeof(vp), "%s/%s", stock_vbase, e->d_name) >= (int)sizeof(vp))
			continue;
		if (lstat(sp, &st) != 0)
			continue;

		if (S_ISDIR(st.st_mode)) {
			char rem[PATH_MAX];
			snprintf(rem, sizeof(rem), "%s/.remove", sp);
			if (access(rem, F_OK) == 0) {
				mknod(dp, S_IFCHR | 0000, makedev(0, 0));
				continue;
			}
			int rc = stage_tree_to_dir(sp, dp, vp, 0);
			if (rc) { closedir(d); return rc; }
		} else if (S_ISCHR(st.st_mode)) {
			mknod(dp, S_IFCHR | 0000, st.st_rdev);
		} else if (S_ISLNK(st.st_mode)) {
			char tgt[PATH_MAX];
			ssize_t ln = readlink(sp, tgt, sizeof(tgt) - 1);
			if (ln >= 0) {
				tgt[ln] = '\0';
				unlink(dp);
				if (symlink(tgt, dp) == 0) {
					lchown(dp, 0, 0);
					um_overlay_apply_selinux_ctx(dp, sp, vp);
				}
			}
		} else if (S_ISREG(st.st_mode)) {
			int rc = um_overlay_copy_with_meta(sp, dp, &st, vp);
			if (rc) { closedir(d); return rc; }
		}
	}
	closedir(d);

	if (opq)
		lsetxattr(dst, "trusted.overlay.opaque", "y", 1, 0);
	return 0;
}

static int cmp_str_ptr(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void analyze_overlay_modules(const char *mod_ids[], int mod_count,
				    struct size_stats *out)
{
	const char *sorted[128];
	int n = mod_count > 128 ? 128 : mod_count;
	char parts[64][64];
	int nparts;

	memset(out, 0, sizeof(*out));
	out->sig = 14695981039346656037ULL;
	out->sig = fnv1a_upd(out->sig, "UMIMG1", 6);
	if (n <= 0)
		return;

	for (int i = 0; i < n; i++)
		sorted[i] = mod_ids[i];
	qsort(sorted, (size_t)n, sizeof(sorted[0]), cmp_str_ptr);

	nparts = um_collect_partitions(parts, 64, NULL);

	for (int mi = 0; mi < n; mi++) {
		char mod_root[PATH_MAX];
		int used_sep[64];

		out->sig = fnv1a_upd(out->sig, sorted[mi], strlen(sorted[mi]) + 1);
		snprintf(mod_root, sizeof(mod_root), "%s/%s", UM_MODULES_DIR, sorted[mi]);
		memset(used_sep, 0, sizeof(used_sep));
		out->entries++; /* <mod> dir */

		for (int pi = 0; pi < nparts; pi++) {
			char sys_sub[PATH_MAX], vbase[64];
			struct stat st;

			if (!strcmp(parts[pi], "system") || !um_is_separate_system_partition(parts[pi]))
				continue;
			snprintf(sys_sub, sizeof(sys_sub), "%s/system/%s", mod_root, parts[pi]);
			if (stat(sys_sub, &st) == 0 && S_ISDIR(st.st_mode)) {
				snprintf(vbase, sizeof(vbase), "/%s", parts[pi]);
				out->entries++;
				scan_tree_for_plan(sys_sub, vbase, 0, out);
				used_sep[pi] = 1;
			}
		}

		for (int pi = 0; pi < nparts; pi++) {
			char part_dir[PATH_MAX], vbase[64];
			struct stat lst, st;
			int is_sys = !strcmp(parts[pi], "system");

			if (used_sep[pi])
				continue;
			snprintf(part_dir, sizeof(part_dir), "%s/%s", mod_root, parts[pi]);
			if (lstat(part_dir, &lst) != 0)
				continue;
			if (S_ISLNK(lst.st_mode)) {
				if (um_is_separate_system_partition(parts[pi]))
					continue;
				if (stat(part_dir, &st) != 0 || !S_ISDIR(st.st_mode))
					continue;
			} else if (!S_ISDIR(lst.st_mode)) {
				continue;
			}
			snprintf(vbase, sizeof(vbase), "/%s", parts[pi]);
			out->entries++;
			scan_tree_for_plan(part_dir, vbase, is_sys, out);
		}

		um_vfs_conf_stage_to_dir(mod_root, NULL, &out->data_bytes, &out->entries, &out->sig);
	}
}

static int stage_all_modules_to_root(const char *mod_ids[], int mod_count, const char *root_dir)
{
	char parts[64][64];
	int nparts = um_collect_partitions(parts, 64, NULL);

	for (int mi = 0; mi < mod_count; mi++) {
		char mod_root[PATH_MAX], dst_mod[PATH_MAX];
		int used_sep[64];

		snprintf(mod_root, sizeof(mod_root), "%s/%s", UM_MODULES_DIR, mod_ids[mi]);
		snprintf(dst_mod, sizeof(dst_mod), "%s/%s", root_dir, mod_ids[mi]);
		memset(used_sep, 0, sizeof(used_sep));

		if (um_mkdir_p(dst_mod, 0755) != 0)
			return -EIO;
		chown(dst_mod, 0, 0);

		for (int pi = 0; pi < nparts; pi++) {
			char sys_sub[PATH_MAX], dst_part[PATH_MAX], vbase[64];
			struct stat st;

			if (!strcmp(parts[pi], "system") || !um_is_separate_system_partition(parts[pi]))
				continue;
			snprintf(sys_sub, sizeof(sys_sub), "%s/system/%s", mod_root, parts[pi]);
			if (stat(sys_sub, &st) == 0 && S_ISDIR(st.st_mode)) {
				snprintf(dst_part, sizeof(dst_part), "%s/%s", dst_mod, parts[pi]);
				snprintf(vbase, sizeof(vbase), "/%s", parts[pi]);
				int rc = stage_tree_to_dir(sys_sub, dst_part, vbase, 0);
				if (rc) return rc;
				used_sep[pi] = 1;
			}
		}

		for (int pi = 0; pi < nparts; pi++) {
			char part_dir[PATH_MAX], dst_part[PATH_MAX], vbase[64];
			struct stat lst, st;
			int is_sys = !strcmp(parts[pi], "system");

			if (used_sep[pi])
				continue;
			snprintf(part_dir, sizeof(part_dir), "%s/%s", mod_root, parts[pi]);
			if (lstat(part_dir, &lst) != 0)
				continue;
			if (S_ISLNK(lst.st_mode)) {
				if (um_is_separate_system_partition(parts[pi]))
					continue;
				if (stat(part_dir, &st) != 0 || !S_ISDIR(st.st_mode))
					continue;
			} else if (!S_ISDIR(lst.st_mode)) {
				continue;
			}
			snprintf(dst_part, sizeof(dst_part), "%s/%s", dst_mod, parts[pi]);
			snprintf(vbase, sizeof(vbase), "/%s", parts[pi]);
			int rc = stage_tree_to_dir(part_dir, dst_part, vbase, is_sys);
			if (rc) return rc;
		}

		um_vfs_conf_stage_to_dir(mod_root, dst_mod, NULL, NULL, NULL);
	}
	return 0;
}

/* --- Subprocess helper for /system/bin/mke2fs & /system/bin/e2fsck --- */

static const char *find_tool(const char *const cands[])
{
	for (int i = 0; cands[i]; i++) {
		if (cands[i][0] == '/') {
			if (access(cands[i], X_OK) == 0)
				return cands[i];
		} else {
			return cands[i];
		}
	}
	return NULL;
}

static int run_tool_ex(const char *prog, char *const argv[], int quiet_err)
{
	pid_t pid = fork();
	int status = 0;

	if (pid < 0)
		return -errno;
	if (pid == 0) {
		int devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			dup2(devnull, STDIN_FILENO);
			dup2(devnull, STDOUT_FILENO);
			if (quiet_err)
				dup2(devnull, STDERR_FILENO);
			if (devnull > 2) close(devnull);
		}
		execvp(prog, argv);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}
	if (!WIFEXITED(status))
		return -EIO;
	return WEXITSTATUS(status);
}

static void try_nuke_ext4_sysfs(const char *mnt_dir)
{
	static const char *const ksud_cands[] = {
		"/data/adb/ksud", "/data/adb/ksu/bin/ksud", NULL
	};
	for (int i = 0; ksud_cands[i]; i++) {
		if (access(ksud_cands[i], X_OK) != 0)
			continue;
		char *const argv[] = {
			(char *)ksud_cands[i], "kernel", "nuke-ext4-sysfs", (char *)mnt_dir, NULL
		};
		if (run_tool_ex(ksud_cands[i], argv, 1) == 0)
			break;
	}
}

static int run_tool(const char *prog, char *const argv[])
{
	return run_tool_ex(prog, argv, 0);
}

static uint64_t plan_ext4_image_bytes(uint64_t data_bytes, uint64_t entries)
{
	uint64_t data_req = ((data_bytes * 5ULL + 3ULL) / 4ULL) + EXT4_HEADROOM_BYTES;
	uint64_t ino_req = ((entries * 5ULL + 3ULL) / 4ULL) * EXT4_BYTES_PER_INODE;
	uint64_t sz = data_req > ino_req ? data_req : ino_req;

	if (sz < EXT4_MIN_IMG_BYTES)
		sz = EXT4_MIN_IMG_BYTES;
	return ((sz + EXT4_ALIGN_BYTES - 1ULL) / EXT4_ALIGN_BYTES) * EXT4_ALIGN_BYTES;
}

static int format_ext4_image(const char *img_path, uint64_t img_bytes)
{
	static const char *const mke2fs_cands[] = {
		"/system/bin/mke2fs", "/vendor/bin/mke2fs", "mke2fs", "mkfs.ext4", NULL
	};
	const char *prog = find_tool(mke2fs_cands);
	const char *bsize = (img_bytes <= EXT4_MAX_1K_LIMIT) ? "1024" : "4096";
	char *const argv[] = {
		(char *)prog, "-t", "ext4", "-b", (char *)bsize,
		"-i", "4096", "-O", "^has_journal", "-F", (char *)img_path, NULL
	};
	int rc;

	if (!prog)
		return -ENOENT;
	rc = run_tool(prog, argv);
	if (rc == 0)
		return 0;
	fprintf(stderr, "uranmount: mke2fs failed rc=%d\n", rc);
	return -EIO;
}

static int check_ext4_image(const char *img_path)
{
	static const char *const fsck_cands[] = {
		"/system/bin/e2fsck", "/vendor/bin/e2fsck", "e2fsck", NULL
	};
	const char *prog = find_tool(fsck_cands);
	char *const argv[] = {
		(char *)prog, "-p", "-f", (char *)img_path, NULL
	};
	int rc;

	if (!prog)
		return 0;
	rc = run_tool(prog, argv);
	if (rc >= 0 && rc <= 2)
		return 0;
	fprintf(stderr, "uranmount: e2fsck failed rc=%d on %s\n", rc, img_path);
	return -EIO;
}

static int loop_mount_ext4(const char *img_path, const char *target, int readonly)
{
	static const char *const ctl_cands[] = { "/dev/loop-control", "/dev/block/loop-control", NULL };
	int ctl_fd = -1, img_fd = -1, loop_fd = -1;
	int devnr = -1, rc = -1;
	char loop_dev[64] = {0};
	unsigned long mflags = MS_NOATIME | (readonly ? MS_RDONLY : 0);

	for (int i = 0; ctl_cands[i]; i++) {
		ctl_fd = open(ctl_cands[i], O_RDWR | O_CLOEXEC);
		if (ctl_fd >= 0) break;
	}
	if (ctl_fd >= 0) {
		devnr = ioctl(ctl_fd, LOOP_CTL_GET_FREE);
		close(ctl_fd);
	}
	if (devnr < 0)
		goto fallback_mount;

	snprintf(loop_dev, sizeof(loop_dev), "/dev/block/loop%d", devnr);
	loop_fd = open(loop_dev, (readonly ? O_RDONLY : O_RDWR) | O_CLOEXEC);
	if (loop_fd < 0) {
		snprintf(loop_dev, sizeof(loop_dev), "/dev/loop%d", devnr);
		loop_fd = open(loop_dev, (readonly ? O_RDONLY : O_RDWR) | O_CLOEXEC);
	}
	if (loop_fd < 0)
		goto fallback_mount;

	img_fd = open(img_path, (readonly ? O_RDONLY : O_RDWR) | O_CLOEXEC);
	if (img_fd < 0) {
		close(loop_fd);
		return -errno;
	}

	for (int retry = 0; retry <= 3; retry++) {
		if (ioctl(loop_fd, LOOP_SET_FD, img_fd) == 0) {
			rc = 0;
			break;
		}
		rc = -errno;
		if (errno != EBUSY || retry == 3)
			break;
		usleep((useconds_t)(50000U << retry));
	}
	close(img_fd);
	if (rc != 0) {
		close(loop_fd);
		goto fallback_mount;
	}

	struct loop_info64 li;
	memset(&li, 0, sizeof(li));
	snprintf((char *)li.lo_file_name, LO_NAME_SIZE, "%s", img_path);
	li.lo_flags = LO_FLAGS_AUTOCLEAR | (readonly ? LO_FLAGS_READ_ONLY : 0);
	ioctl(loop_fd, LOOP_SET_STATUS64, &li);

	rc = -EIO;
	for (int retry = 0; retry <= 3; retry++) {
		if (mount(loop_dev, target, "ext4", mflags, "") == 0) {
			rc = 0;
			break;
		}
		rc = -errno;
		if (errno != EBUSY || retry == 3)
			break;
		usleep((useconds_t)(50000U << retry));
	}

	if (rc != 0)
		ioctl(loop_fd, LOOP_CLR_FD, 0);
	close(loop_fd);
	return rc;

fallback_mount:
	{
		char opts[64];
		snprintf(opts, sizeof(opts), readonly ? "loop,ro,noatime" : "loop,rw,noatime");
		char *const argv[] = {
			"/system/bin/mount", "-t", "ext4", "-o", opts, (char *)img_path, (char *)target, NULL
		};
		if (access("/system/bin/mount", X_OK) == 0 && run_tool("/system/bin/mount", argv) == 0)
			return 0;
	}
	return -EIO;
}

static int mount_ext4_with_repair(const char *img_path, const char *target, int readonly)
{
	int rc = loop_mount_ext4(img_path, target, readonly);
	if (rc == 0)
		return 0;
	if (check_ext4_image(img_path) == 0)
		return loop_mount_ext4(img_path, target, readonly);
	return rc;
}

static int read_saved_sig(uint64_t *sig_out)
{
	FILE *fp = fopen(UM_OVL_SIG_PATH, "r");
	char buf[64];

	if (!fp)
		return -ENOENT;
	if (!fgets(buf, sizeof(buf), fp)) {
		fclose(fp);
		return -EIO;
	}
	fclose(fp);
	*sig_out = strtoull(buf, NULL, 16);
	return 0;
}

static int write_saved_sig(uint64_t sig)
{
	char tmp[PATH_MAX];
	FILE *fp;

	snprintf(tmp, sizeof(tmp), "%s.tmp", UM_OVL_SIG_PATH);
	fp = fopen(tmp, "w");
	if (!fp)
		return -errno;
	fprintf(fp, "%016llx\n", (unsigned long long)sig);
	fclose(fp);
	return rename(tmp, UM_OVL_SIG_PATH) == 0 ? 0 : -errno;
}

static int build_ext4_image(const char *mod_ids[], int mod_count,
			    const struct size_stats *stats,
			    const char *mnt_dir, uint64_t *out_bytes)
{
	char tmp_img[PATH_MAX];
	uint64_t img_bytes = plan_ext4_image_bytes(stats->data_bytes, stats->entries);
	int fd, rc;

	um_mkdir_p(UM_DATA_DIR, 0755);
	um_mkdir_p(mnt_dir, 0700);
	umount2(mnt_dir, MNT_DETACH);

	snprintf(tmp_img, sizeof(tmp_img), "%s.new", UM_OVL_IMG_PATH);
	unlink(tmp_img);
	fd = open(tmp_img, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return -errno;
	if (ftruncate(fd, (off_t)img_bytes) != 0) {
		int e = -errno;
		close(fd);
		unlink(tmp_img);
		return e;
	}
	close(fd);

	rc = format_ext4_image(tmp_img, img_bytes);
	if (rc != 0) { unlink(tmp_img); return rc; }

	rc = check_ext4_image(tmp_img);
	if (rc != 0) { unlink(tmp_img); return rc; }

	lsetxattr(tmp_img, "security.selinux", "u:object_r:ksu_file:s0", 23, 0);

	rc = mount_ext4_with_repair(tmp_img, mnt_dir, 0);
	if (rc != 0) { unlink(tmp_img); return rc; }

	rc = stage_all_modules_to_root(mod_ids, mod_count, mnt_dir);
	sync();
	umount2(mnt_dir, 0);
	if (rc != 0) {
		unlink(tmp_img);
		return rc;
	}

	lsetxattr(tmp_img, "security.selinux", "u:object_r:ksu_file:s0", 23, 0);
	if (rename(tmp_img, UM_OVL_IMG_PATH) != 0) {
		int e = -errno;
		unlink(tmp_img);
		return e;
	}
	write_saved_sig(stats->sig);
	if (out_bytes)
		*out_bytes = img_bytes;
	return 0;
}

/* --- OverlayFS Mounting & Child Submounts --- */

static void escape_opt_val(const char *src, char *dst, size_t dst_sz)
{
	size_t di = 0;
	for (size_t si = 0; src[si] && di + 2 < dst_sz; si++) {
		if (src[si] == '\\' || src[si] == ',' || src[si] == ':')
			dst[di++] = '\\';
		dst[di++] = src[si];
	}
	dst[di] = '\0';
}

static void decode_mountinfo_path(char *s)
{
	char *r = s, *w = s;
	while (*r) {
		if (r[0] == '\\' && r[1] >= '0' && r[1] <= '3' &&
		    r[2] >= '0' && r[2] <= '7' && r[3] >= '0' && r[3] <= '7') {
			*w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
			r += 4;
		} else {
			*w++ = *r++;
		}
	}
	*w = '\0';
}

static int collect_child_mounts(const char *root, char out[][PATH_MAX], int max_out)
{
	FILE *fp = fopen("/proc/mounts", "r");
	char line[PATH_MAX];
	size_t rlen = strlen(root);
	int count = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp) && count < max_out) {
		char *sp1 = strchr(line, ' ');
		char *sp2;
		if (!sp1) continue;
		sp1++;
		sp2 = strchr(sp1, ' ');
		if (!sp2) continue;
		*sp2 = '\0';
		decode_mountinfo_path(sp1);
		if (strncmp(sp1, root, rlen) == 0 && sp1[rlen] == '/' && strcmp(sp1, root) != 0) {
			int dup = 0;
			for (int i = 0; i < count; i++) {
				if (!strcmp(out[i], sp1)) { dup = 1; break; }
			}
			if (!dup)
				snprintf(out[count++], PATH_MAX, "%s", sp1);
		}
	}
	fclose(fp);

	for (int i = 0; i < count; i++) {
		for (int j = i + 1; j < count; j++) {
			if (strcmp(out[i], out[j]) > 0) {
				char tmp[PATH_MAX];
				memcpy(tmp, out[i], PATH_MAX);
				memcpy(out[i], out[j], PATH_MAX);
				memcpy(out[j], tmp, PATH_MAX);
			}
		}
	}
	return count;
}

static int bind_mount_rec(const char *from, const char *to)
{
	long tfd = syscall(__NR_open_tree, AT_FDCWD, from,
			   (long)(OPEN_TREE_CLOEXEC | OPEN_TREE_CLONE | AT_RECURSIVE));
	if (tfd >= 0) {
		long rc = syscall(__NR_move_mount, (int)tfd, "", AT_FDCWD, to,
				  (long)MOVE_MOUNT_F_EMPTY_PATH);
		close((int)tfd);
		if (rc == 0)
			return 0;
	}
	return mount(from, to, NULL, MS_BIND | MS_REC, NULL) == 0 ? 0 : -errno;
}

static int fsopen_overlay_mount(const char *lowerdir, const char *dest)
{
	long fsfd = syscall(__NR_fsopen, "overlay", FSOPEN_CLOEXEC);
	long mfd;

	if (fsfd < 0)
		return -errno;
	if (syscall(__NR_fsconfig, (int)fsfd, FSCONFIG_SET_STRING, "lowerdir", lowerdir, 0) < 0 ||
	    syscall(__NR_fsconfig, (int)fsfd, FSCONFIG_SET_STRING, "source", "KSU", 0) < 0 ||
	    syscall(__NR_fsconfig, (int)fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0) {
		int e = -errno;
		close((int)fsfd);
		return e;
	}
	mfd = syscall(__NR_fsmount, (int)fsfd, FSMOUNT_CLOEXEC, 0);
	close((int)fsfd);
	if (mfd < 0)
		return -errno;
	if (syscall(__NR_move_mount, (int)mfd, "", AT_FDCWD, dest, MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		int e = -errno;
		close((int)mfd);
		return e;
	}
	close((int)mfd);
	return 0;
}

static int mount_overlay_flat(const char *const layers[], int nlayers, const char *dest)
{
	char lowerdir[16384];
	char esc[PATH_MAX * 2];
	size_t pos = 0;
	int rc;

	if (nlayers <= 0)
		return 0;

	/* First try fsopen() which avoids the 4 KiB mount(2) option page limit */
	for (int i = 0; i < nlayers; i++) {
		size_t l = strlen(layers[i]);
		size_t need = pos + l + (i + 1 < nlayers ? 2U : 1U);
		if (need >= sizeof(lowerdir))
			return -E2BIG;
		memcpy(lowerdir + pos, layers[i], l);
		pos += l;
		if (i + 1 < nlayers)
			lowerdir[pos++] = ':';
	}
	lowerdir[pos] = '\0';

	rc = fsopen_overlay_mount(lowerdir, dest);
	if (rc == 0)
		return 0;

	/* Fallback to legacy mount(2) with escaped options */
	pos = (size_t)snprintf(lowerdir, sizeof(lowerdir), "lowerdir=");
	for (int i = 0; i < nlayers; i++) {
		escape_opt_val(layers[i], esc, sizeof(esc));
		if (pos + strlen(esc) + 4 >= 4096)
			return -E2BIG;
		pos += (size_t)snprintf(lowerdir + pos, sizeof(lowerdir) - pos,
					i + 1 < nlayers ? "%s:" : "%s", esc);
	}

	if (mount("KSU", dest, "overlay", MS_RDONLY, lowerdir) == 0)
		return 0;
	return -errno;
}

static int g_stage_seq;

static int do_overlay_mount(const char layers[][PATH_MAX], int nlayers,
			    const char *lowest, const char *dest)
{
	const char *ptrs[MAX_OVL_LAYERS + 1];
	char stg_dirs[16][PATH_MAX];
	int nstg = 0;
	int total;

	if (!nlayers)
		return 0;

	for (int i = 0; i < nlayers; i++)
		ptrs[i] = layers[i];
	ptrs[nlayers] = lowest;
	total = nlayers + 1;

	/* Collapse tail layers through staging overlays when total exceeds kernel limit */
	while (total > MAX_FLAT_OVL_LAYERS) {
		int take = total - (MAX_FLAT_OVL_LAYERS - 1);
		int start;
		if (take < 2) take = 2;
		if (take > MAX_FLAT_OVL_LAYERS) take = MAX_FLAT_OVL_LAYERS;
		if (nstg >= 16)
			return -E2BIG;
		start = total - take;

		um_mkdir_p(UM_OVL_COLLAPSE_ROOT, 0700);
		snprintf(stg_dirs[nstg], PATH_MAX, "%s/s%d", UM_OVL_COLLAPSE_ROOT, ++g_stage_seq);
		if (um_mkdir_p(stg_dirs[nstg], 0755) != 0)
			return -errno;
		int rc = mount_overlay_flat(&ptrs[start], take, stg_dirs[nstg]);
		if (rc != 0)
			return rc;
		ptrs[start] = stg_dirs[nstg];
		total = start + 1;
		nstg++;
	}

	return mount_overlay_flat(ptrs, total, dest);
}

static int mount_target_overlay(struct ovl_target_plan *plan)
{
	char children[MAX_CHILD_MNTS][PATH_MAX];
	int nchildren;
	int old_cwd;
	int rc;

	if (!plan->nlayers)
		return 0;

	nchildren = collect_child_mounts(plan->target, children, MAX_CHILD_MNTS);
	old_cwd = open("/", O_RDONLY | O_DIRECTORY);
	if (chdir(plan->target) != 0) {
		if (old_cwd >= 0) close(old_cwd);
		return -errno;
	}

	rc = do_overlay_mount(plan->layers, plan->nlayers, plan->target, plan->target);
	if (rc == 0) {
		plan->mounted = 1;
		size_t tlen = strlen(plan->target);
		for (int i = 0; i < nchildren; i++) {
			const char *rel = children[i] + tlen + 1;
			char (*sub_layers)[PATH_MAX];
			int sub_n = 0;
			struct stat st;

			if (stat(rel, &st) != 0 || !S_ISDIR(st.st_mode))
				continue;
			sub_layers = calloc(MAX_OVL_LAYERS, PATH_MAX);
			if (sub_layers) {
				for (int k = 0; k < plan->nlayers && sub_n < MAX_OVL_LAYERS; k++) {
					char cand[PATH_MAX];
					if (snprintf(cand, sizeof(cand), "%s/%s", plan->layers[k], rel) < (int)sizeof(cand)) {
						if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode))
							snprintf(sub_layers[sub_n++], PATH_MAX, "%s", cand);
					}
				}
				if (sub_n > 0 && do_overlay_mount(sub_layers, sub_n, rel, children[i]) == 0) {
					free(sub_layers);
					continue;
				}
				free(sub_layers);
			}
			/* Best-effort restore of native child submount via open_tree/move_mount */
			bind_mount_rec(rel, children[i]);
		}
	}

	if (old_cwd >= 0) {
		fchdir(old_cwd);
		close(old_cwd);
	} else {
		chdir("/");
	}
	return rc;
}

static struct ovl_target_plan *find_or_add_plan(struct ovl_target_plan *plans, int *nplans,
						const char *part)
{
	char target[64];
	struct stat st;

	/* /apex is managed directly by apexd; never mount OverlayFS over /apex */
	if (!strcmp(part, "apex"))
		return NULL;
	if (!strcmp(part, "system")) {
		snprintf(target, sizeof(target), "/system");
	} else {
		snprintf(target, sizeof(target), "/%s", part);
		if (stat(target, &st) != 0 || !S_ISDIR(st.st_mode)) {
			snprintf(target, sizeof(target), "/system/%s", part);
			if (stat(target, &st) != 0 || !S_ISDIR(st.st_mode))
				return NULL;
		}
	}

	for (int i = 0; i < *nplans; i++) {
		if (!strcmp(plans[i].target, target))
			return &plans[i];
	}
	if (*nplans >= MAX_OVL_PARTS)
		return NULL;
	struct ovl_target_plan *p = &plans[(*nplans)++];
	memset(p, 0, sizeof(*p));
	snprintf(p->target, sizeof(p->target), "%s", target);
	snprintf(p->part, sizeof(p->part), "%s", part);
	return p;
}

static void collect_plans_from_staged_root(const char *root_dir, const char *mod_ids[],
					   int mod_count, struct ovl_target_plan *plans,
					   int *nplans)
{
	for (int mi = 0; mi < mod_count; mi++) {
		char mdir[PATH_MAX];
		DIR *d;
		struct dirent *e;

		snprintf(mdir, sizeof(mdir), "%s/%s", root_dir, mod_ids[mi]);
		d = opendir(mdir);
		if (!d)
			continue;
		while ((e = readdir(d))) {
			char pdir[PATH_MAX];
			struct stat st;
			if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") ||
			    !strcmp(e->d_name, "lost+found"))
				continue;
			if (snprintf(pdir, sizeof(pdir), "%s/%s", mdir, e->d_name) >= (int)sizeof(pdir))
				continue;
			if (stat(pdir, &st) != 0 || !S_ISDIR(st.st_mode))
				continue;
			struct ovl_target_plan *p = find_or_add_plan(plans, nplans, e->d_name);
			if (p && p->nlayers < MAX_OVL_LAYERS)
				snprintf(p->layers[p->nlayers++], PATH_MAX, "%s", pdir);
		}
		closedir(d);
	}
}

static void write_runtime_json(const char *vfs_ids[], int vfs_count,
			       const char *ovl_ids[], int ovl_count,
			       const struct ovl_target_plan *plans, int nplans,
			       int vfs_ready, const char *fallback_reason,
			       const char *ovl_storage, uint64_t img_bytes)
{
	char tmp[PATH_MAX];
	FILE *fp;
	int first = 1;

	um_mkdir_p(UM_DATA_DIR, 0755);
	snprintf(tmp, sizeof(tmp), "%s.tmp", UM_RUNTIME_FILE);
	fp = fopen(tmp, "w");
	if (!fp)
		return;

	fprintf(fp, "{\n  \"vfs_ready\": %s,\n  \"fallback_reason\": \"",
		vfs_ready ? "true" : "false");
	if (fallback_reason)
		um_json_escape_fp(fp, fallback_reason, strlen(fallback_reason));
	fprintf(fp, "\",\n  \"overlay_storage\": \"%s\",\n  \"overlay_img_bytes\": %llu,\n",
		ovl_storage ? ovl_storage : "none",
		(unsigned long long)img_bytes);
	fprintf(fp, "  \"vfs_modules\": [");
	for (int i = 0; i < vfs_count; i++) {
		if (i) fprintf(fp, ", ");
		fprintf(fp, "\"");
		um_json_escape_fp(fp, vfs_ids[i], strlen(vfs_ids[i]));
		fprintf(fp, "\"");
	}
	fprintf(fp, "],\n  \"overlay_modules\": [");
	for (int i = 0; i < ovl_count; i++) {
		if (i) fprintf(fp, ", ");
		fprintf(fp, "\"");
		um_json_escape_fp(fp, ovl_ids[i], strlen(ovl_ids[i]));
		fprintf(fp, "\"");
	}
	fprintf(fp, "],\n  \"overlay_mounts\": [");
	for (int i = 0; i < nplans; i++) {
		if (!plans[i].mounted)
			continue;
		if (!first) fprintf(fp, ", ");
		first = 0;
		fprintf(fp, "\"");
		um_json_escape_fp(fp, plans[i].target, strlen(plans[i].target));
		fprintf(fp, "\"");
	}
	fprintf(fp, "]\n}\n");
	fclose(fp);
	rename(tmp, UM_RUNTIME_FILE);
}

void um_read_runtime_info(int *vfs_ready, int *nvfs,
			  char ovl_mods[][256], int *novl,
			  char *ovl_storage, size_t storage_sz,
			  unsigned long long *img_bytes,
			  char *fallback_reason, size_t fb_sz)
{
	FILE *fp = fopen(UM_RUNTIME_FILE, "r");
	char buf[16384];
	size_t n;

	if (vfs_ready) *vfs_ready = 0;
	if (nvfs) *nvfs = 0;
	if (novl) *novl = 0;
	if (ovl_storage && storage_sz) snprintf(ovl_storage, storage_sz, "none");
	if (img_bytes) *img_bytes = 0;
	if (fallback_reason && fb_sz) fallback_reason[0] = '\0';

	if (!fp)
		return;
	n = fread(buf, 1, sizeof(buf) - 1, fp);
	fclose(fp);
	buf[n] = '\0';

	if (vfs_ready && strstr(buf, "\"vfs_ready\": true"))
		*vfs_ready = 1;

	const char *p;
	if (ovl_storage && storage_sz && (p = strstr(buf, "\"overlay_storage\":"))) {
		p = strchr(p + 18, '"');
		const char *q = p ? strchr(p + 1, '"') : NULL;
		if (p && q && (size_t)(q - p - 1) < storage_sz) {
			memcpy(ovl_storage, p + 1, (size_t)(q - p - 1));
			ovl_storage[q - p - 1] = '\0';
		}
	}
	if (img_bytes && (p = strstr(buf, "\"overlay_img_bytes\":"))) {
		*img_bytes = strtoull(p + 20, NULL, 10);
	}
	if (fallback_reason && fb_sz && (p = strstr(buf, "\"fallback_reason\":"))) {
		p = strchr(p + 18, '"');
		const char *q = p ? strchr(p + 1, '"') : NULL;
		if (p && q) {
			size_t l = (size_t)(q - p - 1);
			if (l >= fb_sz) l = fb_sz - 1;
			memcpy(fallback_reason, p + 1, l);
			fallback_reason[l] = '\0';
		}
	}
	if (nvfs && (p = strstr(buf, "\"vfs_modules\":"))) {
		p = strchr(p, '[');
		const char *end = p ? strchr(p, ']') : NULL;
		if (p && end) {
			while (p < end) {
				const char *q1 = memchr(p, '"', (size_t)(end - p));
				if (!q1) break;
				q1++;
				const char *q2 = memchr(q1, '"', (size_t)(end - q1));
				if (!q2) break;
				if (q2 > q1) (*nvfs)++;
				p = q2 + 1;
			}
		}
	}
	if (ovl_mods && novl && (p = strstr(buf, "\"overlay_modules\":"))) {
		p = strchr(p, '[');
		const char *end = p ? strchr(p, ']') : NULL;
		if (p && end) {
			while (p < end && *novl < 128) {
				const char *q1 = memchr(p, '"', (size_t)(end - p));
				if (!q1) break;
				q1++;
				const char *q2 = memchr(q1, '"', (size_t)(end - q1));
				if (!q2) break;
				size_t l = (size_t)(q2 - q1);
				if (l > 0 && l < 256) {
					memcpy(ovl_mods[*novl], q1, l);
					ovl_mods[*novl][l] = '\0';
					(*novl)++;
				}
				p = q2 + 1;
			}
		}
	}
}

int um_overlay_rebuild_img_for_modules(const char *mod_ids[], int mod_count,
				       const char *vfs_ids[], int vfs_count,
				       int vfs_ready, const char *fallback_reason,
				       uint64_t *out_img_bytes)
{
	struct size_stats stats;
	uint64_t bytes = 0;

	if (mod_count <= 0) {
		unlink(UM_OVL_IMG_PATH);
		unlink(UM_OVL_SIG_PATH);
		if (out_img_bytes) *out_img_bytes = 0;
		(void)vfs_ids; (void)vfs_count; (void)vfs_ready; (void)fallback_reason;
		return 0;
	}

	analyze_overlay_modules(mod_ids, mod_count, &stats);
	int rc = build_ext4_image(mod_ids, mod_count, &stats, UM_OVL_IMG_REBUILD_MNT, &bytes);
	rmdir(UM_OVL_IMG_REBUILD_MNT);
	if (out_img_bytes)
		*out_img_bytes = bytes;
	return rc;
}

int um_overlay_mount_modules(const char *mod_ids[], int mod_count,
			     const char *vfs_ids[], int vfs_count,
			     int vfs_ready, const char *fallback_reason)
{
	struct ovl_target_plan *plans = NULL;
	int nplans = 0;
	int err = 0;
	const char *storage = "none";
	uint64_t img_bytes = 0;
	struct size_stats stats;
	struct stat img_st;

	if (mod_count <= 0) {
		write_runtime_json(vfs_ids, vfs_count, mod_ids, 0,
				   plans, 0, vfs_ready, fallback_reason, "none", 0);
		return 0;
	}

	analyze_overlay_modules(mod_ids, mod_count, &stats);
	if (stats.entries <= (uint64_t)mod_count) {
		write_runtime_json(vfs_ids, vfs_count, mod_ids, 0,
				   plans, 0, vfs_ready, fallback_reason, "none", 0);
		return 0;
	}

	plans = calloc(MAX_OVL_PARTS, sizeof(*plans));
	if (!plans)
		return -ENOMEM;

	/* 1. Try cached/fresh ext4 image at /data/adb/uranmount/modules.img */
	int need_rebuild = 1;
	uint64_t saved_sig = 0;
	if (stat(UM_OVL_IMG_PATH, &img_st) == 0 && img_st.st_size >= (off_t)EXT4_MIN_IMG_BYTES &&
	    read_saved_sig(&saved_sig) == 0 && saved_sig == stats.sig) {
		if (check_ext4_image(UM_OVL_IMG_PATH) == 0) {
			need_rebuild = 0;
			img_bytes = (uint64_t)img_st.st_size;
		}
	}

	int img_ready = 0;
	if (!need_rebuild || build_ext4_image(mod_ids, mod_count, &stats, UM_OVL_IMG_MNT, &img_bytes) == 0) {
		um_mkdir_p(UM_OVL_IMG_MNT, 0700);
		umount2(UM_OVL_IMG_MNT, MNT_DETACH);
		if (mount_ext4_with_repair(UM_OVL_IMG_PATH, UM_OVL_IMG_MNT, 1) == 0) {
			try_nuke_ext4_sysfs(UM_OVL_IMG_MNT);
			storage = "ext4-img";
			img_ready = 1;
			if (stat(UM_OVL_IMG_PATH, &img_st) == 0)
				img_bytes = (uint64_t)img_st.st_size;
		}
	}

	const char *stage_root = img_ready ? UM_OVL_IMG_MNT : UM_OVL_STAGE_ROOT;
	if (!img_ready) {
		fprintf(stderr, "uranmount: ext4 image unavailable, falling back to tmpfs staging\n");
		um_mkdir_p(UM_OVL_STAGE_ROOT, 0700);
		mount("tmpfs", UM_OVL_STAGE_ROOT, "tmpfs", 0, "mode=0700");
		if (stage_all_modules_to_root(mod_ids, mod_count, UM_OVL_STAGE_ROOT) == 0)
			storage = "tmpfs";
	}

	collect_plans_from_staged_root(stage_root, mod_ids, mod_count, plans, &nplans);

	for (int i = 0; i < nplans; i++) {
		int mrc = mount_target_overlay(&plans[i]);
		if (mrc != 0) {
			fprintf(stderr, "uranmount: overlay mount failed for %s: %d\n",
				plans[i].target, mrc);
			err = 1;
		}
	}

	if (img_ready)
		umount2(UM_OVL_IMG_MNT, MNT_DETACH);

	write_runtime_json(vfs_ids, vfs_count, mod_ids, mod_count,
			   plans, nplans, vfs_ready, fallback_reason, storage, img_bytes);
	free(plans);
	return err;
}
