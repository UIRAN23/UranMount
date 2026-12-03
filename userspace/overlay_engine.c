// SPDX-License-Identifier: GPL-2.0
/*
 * overlay_engine.c - Hybrid OverlayFS mount backend for UranMount.
 * Handles modules explicitly assigned to OverlayFS OR automatic fallback when VFS LKM
 * is unavailable/disabled, including ColorOS/OPLUS my_* partitions, .replace/.wh.*
 * markers, and stock child submount preservation via pre-mount chdir().
 */
#include "um_common.h"

#define UM_OVL_STAGE_ROOT "/dev/.uranmount_ovl"
#define MAX_OVL_PARTS     64
#define MAX_OVL_LAYERS    60
#define MAX_CHILD_MNTS    64

struct ovl_target_plan {
	char target[64]; /* e.g. "/odm" or "/system" */
	char part[64];   /* e.g. "odm" or "system" */
	char layers[MAX_OVL_LAYERS][PATH_MAX];
	int nlayers;
	int mounted;
};

static int mkdir_p(const char *path, mode_t mode)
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

static int is_separate_system_partition(const char *name)
{
	char root_p[128], sys_p[128];
	struct stat st_root, st_sys;

	if (!strcmp(name, "system"))
		return 0;
	snprintf(root_p, sizeof(root_p), "/%s", name);
	snprintf(sys_p, sizeof(sys_p), "/system/%s", name);
	if (stat(root_p, &st_root) == 0 && S_ISDIR(st_root.st_mode)) {
		if (lstat(sys_p, &st_sys) == 0 && S_ISLNK(st_sys.st_mode))
			return 1;
	}
	return 0;
}

static int copy_file_with_meta(const char *src, const char *dst, const struct stat *st)
{
	int sfd = open(src, O_RDONLY);
	int dfd;
	char buf[16384];
	ssize_t n;
	char sctx[256];
	ssize_t slen;

	if (sfd < 0)
		return -errno;
	dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, st->st_mode & 07777);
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
				int e = -errno;
				close(sfd);
				close(dfd);
				return e;
			}
			off += w;
		}
	}
	close(sfd);
	fchown(dfd, st->st_uid, st->st_gid);
	fchmod(dfd, st->st_mode & 07777);
	close(dfd);

	slen = lgetxattr(src, "security.selinux", sctx, sizeof(sctx));
	if (slen > 0)
		lsetxattr(dst, "security.selinux", sctx, (size_t)slen, 0);
	return 0;
}

static int stage_needs_mirror(const char *src, int is_system_root, int *needs_mirror)
{
	DIR *d = opendir(src);
	struct dirent *e;

	if (!d)
		return 0;
	while ((e = readdir(d))) {
		char p[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (is_system_root && is_separate_system_partition(e->d_name)) {
			*needs_mirror = 1;
			break;
		}
		if (!strncmp(e->d_name, ".wh.", 4) && strcmp(e->d_name, ".wh..wh..opq") != 0) {
			*needs_mirror = 1;
			break;
		}
		if (snprintf(p, sizeof(p), "%s/%s", src, e->d_name) >= (int)sizeof(p))
			continue;
		if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
			if (stage_needs_mirror(p, 0, needs_mirror) || *needs_mirror)
				break;
		}
	}
	closedir(d);
	return 0;
}

static void mark_dir_opaque_inplace(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int opq = 0;

	if (!d)
		return;
	while ((e = readdir(d))) {
		char p[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".wh..wh..opq")) {
			opq = 1;
			continue;
		}
		if (snprintf(p, sizeof(p), "%s/%s", dir, e->d_name) < (int)sizeof(p)) {
			if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode))
				mark_dir_opaque_inplace(p);
		}
	}
	closedir(d);
	if (opq)
		lsetxattr(dir, "trusted.overlay.opaque", "y", 1, 0);
}

static int stage_tmpfs_mounted = 0;

static void ensure_stage_tmpfs(void)
{
	if (stage_tmpfs_mounted)
		return;
	if (mkdir_p(UM_OVL_STAGE_ROOT, 0700) == 0) {
		mount("tmpfs", UM_OVL_STAGE_ROOT, "tmpfs", 0, "mode=0700");
		stage_tmpfs_mounted = 1;
	}
}

static int stage_mirror_tree(const char *src, const char *dst, int is_system_root)
{
	struct stat dst_st;
	DIR *d;
	struct dirent *e;
	int opq = 0;

	ensure_stage_tmpfs();
	if (lstat(src, &dst_st) != 0)
		return -errno;
	if (mkdir_p(dst, dst_st.st_mode & 07777 ? (dst_st.st_mode & 07777) : 0755) != 0)
		return -EIO;
	chown(dst, dst_st.st_uid, dst_st.st_gid);
	chmod(dst, (dst_st.st_mode & 07777) ? (dst_st.st_mode & 07777) : 0755);

	char sctx[256];
	ssize_t slen = lgetxattr(src, "security.selinux", sctx, sizeof(sctx));
	if (slen > 0)
		lsetxattr(dst, "security.selinux", sctx, (size_t)slen, 0);
	char xval;
	if (lgetxattr(src, "trusted.overlay.opaque", &xval, 1) == 1 && xval == 'y')
		opq = 1;

	d = opendir(src);
	if (!d)
		return -errno;
	while ((e = readdir(d))) {
		char sp[PATH_MAX], dp[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (is_system_root && is_separate_system_partition(e->d_name))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".wh..wh..opq")) {
			opq = 1;
			continue;
		}
		if (!strncmp(e->d_name, ".wh.", 4) && e->d_name[4]) {
			if (snprintf(dp, sizeof(dp), "%s/%s", dst, e->d_name + 4) < (int)sizeof(dp))
				mknod(dp, S_IFCHR | 0000, makedev(0, 0));
			continue;
		}
		if (snprintf(sp, sizeof(sp), "%s/%s", src, e->d_name) >= (int)sizeof(sp) ||
		    snprintf(dp, sizeof(dp), "%s/%s", dst, e->d_name) >= (int)sizeof(dp))
			continue;
		if (lstat(sp, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			stage_mirror_tree(sp, dp, 0);
		} else if (S_ISCHR(st.st_mode)) {
			mknod(dp, S_IFCHR | 0000, st.st_rdev);
		} else if (S_ISLNK(st.st_mode)) {
			char tgt[PATH_MAX];
			ssize_t ln = readlink(sp, tgt, sizeof(tgt) - 1);
			if (ln >= 0) {
				tgt[ln] = '\0';
				symlink(tgt, dp);
			}
		} else if (S_ISREG(st.st_mode)) {
			copy_file_with_meta(sp, dp, &st);
		}
	}
	closedir(d);

	if (opq)
		lsetxattr(dst, "trusted.overlay.opaque", "y", 1, 0);
	return 0;
}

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

	/* Sort lexicographically so parent child-mounts come before grandchildren */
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

static int do_overlay_mount(const char layers[][PATH_MAX], int nlayers,
			    const char *lowest, const char *dest)
{
	char data[16384];
	char esc[PATH_MAX * 2];
	size_t pos = 0;

	if (!nlayers)
		return 0;

	pos += (size_t)snprintf(data + pos, sizeof(data) - pos, "lowerdir=");
	for (int i = 0; i < nlayers; i++) {
		escape_opt_val(layers[i], esc, sizeof(esc));
		if (pos + strlen(esc) + 4 >= sizeof(data))
			return -E2BIG;
		pos += (size_t)snprintf(data + pos, sizeof(data) - pos, "%s:", esc);
	}
	escape_opt_val(lowest, esc, sizeof(esc));
	if (pos + strlen(esc) + 4 >= sizeof(data))
		return -E2BIG;
	snprintf(data + pos, sizeof(data) - pos, "%s", esc);

	if (mount("uranmount", dest, "overlay", MS_RDONLY, data) == 0)
		return 0;
	return -errno;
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
			const char *rel = children[i] + tlen + 1; /* relative to pre-mount cwd */
			char sub_layers[MAX_OVL_LAYERS][PATH_MAX];
			int sub_n = 0;
			struct stat st;

			if (stat(rel, &st) != 0 || !S_ISDIR(st.st_mode))
				continue;
			for (int k = 0; k < plan->nlayers && sub_n < MAX_OVL_LAYERS; k++) {
				char cand[PATH_MAX];
				if (snprintf(cand, sizeof(cand), "%s/%s", plan->layers[k], rel) < (int)sizeof(cand)) {
					if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode))
						snprintf(sub_layers[sub_n++], PATH_MAX, "%s", cand);
				}
			}
			if (sub_n > 0) {
				if (do_overlay_mount(sub_layers, sub_n, rel, children[i]) == 0)
					continue;
			}
			mount(rel, children[i], NULL, MS_BIND | MS_REC, NULL);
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

static void write_runtime_json(const char *vfs_ids[], int vfs_count,
			       const char *ovl_ids[], int ovl_count,
			       const struct ovl_target_plan *plans, int nplans,
			       int vfs_ready, const char *fallback_reason)
{
	char tmp[PATH_MAX];
	FILE *fp;
	int first = 1;

	mkdir_p(UM_DATA_DIR, 0755);
	snprintf(tmp, sizeof(tmp), "%s.tmp", UM_RUNTIME_FILE);
	fp = fopen(tmp, "w");
	if (!fp)
		return;

	fprintf(fp, "{\n  \"vfs_ready\": %s,\n  \"fallback_reason\": \"",
		vfs_ready ? "true" : "false");
	if (fallback_reason)
		um_json_escape_fp(fp, fallback_reason, strlen(fallback_reason));
	fprintf(fp, "\",\n  \"vfs_modules\": [");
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

int um_overlay_mount_modules(const char *mod_ids[], int mod_count,
			     const char *vfs_ids[], int vfs_count,
			     int vfs_ready, const char *fallback_reason)
{
	static struct ovl_target_plan plans[MAX_OVL_PARTS];
	int nplans = 0;
	char parts[64][64];
	int nparts;
	int err = 0;

	if (mod_count == 0) {
		write_runtime_json(vfs_ids, vfs_count, mod_ids, mod_count,
				   plans, 0, vfs_ready, fallback_reason);
		return 0;
	}

	nparts = um_collect_partitions(parts, 64, NULL);

	for (int mi = 0; mi < mod_count; mi++) {
		const char *mod_id = mod_ids[mi];
		char mod_root[PATH_MAX];
		int used_sep[64];

		snprintf(mod_root, sizeof(mod_root), "%s/%s", UM_MODULES_DIR, mod_id);
		memset(used_sep, 0, sizeof(used_sep));

		/* 1. Promote <mod>/system/<part> for separate partitions */
		for (int pi = 0; pi < nparts; pi++) {
			char sys_sub[PATH_MAX];
			struct stat st;

			if (!strcmp(parts[pi], "system"))
				continue;
			if (!is_separate_system_partition(parts[pi]))
				continue;
			snprintf(sys_sub, sizeof(sys_sub), "%s/system/%s", mod_root, parts[pi]);
			if (stat(sys_sub, &st) == 0 && S_ISDIR(st.st_mode)) {
				struct ovl_target_plan *p = find_or_add_plan(plans, &nplans, parts[pi]);
				if (p && p->nlayers < MAX_OVL_LAYERS) {
					int need = 0;
					stage_needs_mirror(sys_sub, 0, &need);
					if (need) {
						char stg[PATH_MAX];
						snprintf(stg, sizeof(stg), "%s/layers/%s/%s",
							 UM_OVL_STAGE_ROOT, mod_id, parts[pi]);
						if (stage_mirror_tree(sys_sub, stg, 0) == 0)
							snprintf(p->layers[p->nlayers++], PATH_MAX, "%s", stg);
					} else {
						mark_dir_opaque_inplace(sys_sub);
						snprintf(p->layers[p->nlayers++], PATH_MAX, "%s", sys_sub);
					}
					used_sep[pi] = 1;
				}
			}
		}

		/* 2. Walk standard top-level partitions (<mod>/<part>) */
		for (int pi = 0; pi < nparts; pi++) {
			char part_dir[PATH_MAX];
			struct stat lst, st;
			int is_sys = !strcmp(parts[pi], "system");

			if (used_sep[pi])
				continue;
			snprintf(part_dir, sizeof(part_dir), "%s/%s", mod_root, parts[pi]);
			if (lstat(part_dir, &lst) != 0)
				continue;
			if (S_ISLNK(lst.st_mode)) {
				/* Skip symlink if it points into /system/<part> already handled above */
				if (stat(part_dir, &st) != 0 || !S_ISDIR(st.st_mode))
					continue;
			} else if (!S_ISDIR(lst.st_mode)) {
				continue;
			}

			struct ovl_target_plan *p = find_or_add_plan(plans, &nplans, parts[pi]);
			if (!p || p->nlayers >= MAX_OVL_LAYERS)
				continue;

			int need = 0;
			stage_needs_mirror(part_dir, is_sys, &need);
			if (need) {
				char stg[PATH_MAX];
				snprintf(stg, sizeof(stg), "%s/layers/%s/%s",
					 UM_OVL_STAGE_ROOT, mod_id, parts[pi]);
				if (stage_mirror_tree(part_dir, stg, is_sys) == 0)
					snprintf(p->layers[p->nlayers++], PATH_MAX, "%s", stg);
			} else {
				mark_dir_opaque_inplace(part_dir);
				snprintf(p->layers[p->nlayers++], PATH_MAX, "%s", part_dir);
			}
		}
	}

	for (int i = 0; i < nplans; i++) {
		int mrc = mount_target_overlay(&plans[i]);
		if (mrc != 0) {
			fprintf(stderr, "uranmount: overlay mount failed for %s: %d\n",
				plans[i].target, mrc);
			err = 1;
		}
	}

	write_runtime_json(vfs_ids, vfs_count, mod_ids, mod_count,
			   plans, nplans, vfs_ready, fallback_reason);
	return err;
}
