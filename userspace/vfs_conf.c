// SPDX-License-Identifier: GPL-2.0
/*
 * vfs_conf.c - Custom [mount] / [redirect] / [opaque] rule parser for UranMount.
 * Reads <mod>/uranmount.conf or <mod>/vfs.conf, checks module injectability,
 * maps entries via VFS IPC, and stages entries into image-backed OverlayFS trees.
 */
#include "um_common.h"

#define MAX_REDIRECT_RULES 64
#define MAX_OPAQUE_RULES   128

struct redirect_map {
	char rel[PATH_MAX];
	char dst[PATH_MAX];
	int is_wildcard;
};

struct vfs_conf_data {
	char mount_src[PATH_MAX];
	char default_target[PATH_MAX];
	struct redirect_map maps[MAX_REDIRECT_RULES];
	int nmaps;
	char opaques[MAX_OPAQUE_RULES][PATH_MAX];
	int nopaques;
};

static uint64_t fnv1a_step(uint64_t h, const void *data, size_t len)
{
	const unsigned char *p = data;
	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static char *trim_ws(char *s)
{
	size_t len;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
		s++;
	len = strlen(s);
	while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
			   s[len - 1] == '\r' || s[len - 1] == '\n'))
		s[--len] = '\0';
	return s;
}

static void strip_slashes(char *s)
{
	size_t len = strlen(s);
	while (len > 1 && s[len - 1] == '/')
		s[--len] = '\0';
}

static int parse_vfs_conf(const char *conf_path, const char *mod_path,
			  struct vfs_conf_data *cfg)
{
	FILE *fp = fopen(conf_path, "r");
	char line[PATH_MAX];
	int sec = 0; /* 1=mount, 2=redirect, 3=opaque */

	if (!fp)
		return -ENOENT;

	memset(cfg, 0, sizeof(*cfg));
	snprintf(cfg->default_target, sizeof(cfg->default_target), "/odm");

	while (fgets(line, sizeof(line), fp)) {
		char *p = trim_ws(line);
		size_t plen = strlen(p);

		if (!plen || p[0] == '#' || p[0] == ';')
			continue;
		if (p[0] == '[' && p[plen - 1] == ']') {
			if (!strcmp(p, "[mount]")) sec = 1;
			else if (!strcmp(p, "[redirect]")) sec = 2;
			else if (!strcmp(p, "[opaque]")) sec = 3;
			else sec = 0;
			continue;
		}
		if (sec == 1) {
			char *eq = strchr(p, '=');
			if (!eq) continue;
			*eq = '\0';
			char *k = trim_ws(p);
			char *v = trim_ws(eq + 1);
			if (!strcmp(k, "default_target") && v[0] == '/') {
				snprintf(cfg->default_target, sizeof(cfg->default_target), "%s", v);
				strip_slashes(cfg->default_target);
			} else if (!strcmp(k, "source_dir") && v[0]) {
				while (*v == '/') v++;
				snprintf(cfg->mount_src, sizeof(cfg->mount_src), "%s/%s", mod_path, v);
				strip_slashes(cfg->mount_src);
			}
		} else if (sec == 2) {
			char *eq = strchr(p, '=');
			if (!eq || cfg->nmaps >= MAX_REDIRECT_RULES) continue;
			*eq = '\0';
			char *k = trim_ws(p);
			char *v = trim_ws(eq + 1);
			if (!k[0] || v[0] != '/') continue;
			struct redirect_map *m = &cfg->maps[cfg->nmaps++];
			if (!strcmp(k, "*")) {
				m->is_wildcard = 1;
				m->rel[0] = '\0';
			} else {
				while (*k == '/') k++;
				snprintf(m->rel, sizeof(m->rel), "%s", k);
				strip_slashes(m->rel);
			}
			snprintf(m->dst, sizeof(m->dst), "%s", v);
			strip_slashes(m->dst);
		} else if (sec == 3) {
			if (cfg->nopaques >= MAX_OPAQUE_RULES) continue;
			while (*p == '/') p++;
			if (!p[0]) continue;
			snprintf(cfg->opaques[cfg->nopaques], PATH_MAX, "%s", p);
			strip_slashes(cfg->opaques[cfg->nopaques]);
			cfg->nopaques++;
		}
	}
	fclose(fp);

	if (!cfg->mount_src[0]) {
		char cand[PATH_MAX];
		struct stat st;
		snprintf(cand, sizeof(cand), "%s/vfs", mod_path);
		if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode)) {
			snprintf(cfg->mount_src, sizeof(cfg->mount_src), "%s", cand);
		} else {
			const char *base = strrchr(cfg->default_target, '/');
			base = base ? base + 1 : cfg->default_target;
			snprintf(cand, sizeof(cand), "%s/%s", mod_path, base);
			if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode))
				snprintf(cfg->mount_src, sizeof(cfg->mount_src), "%s", cand);
			else
				snprintf(cfg->mount_src, sizeof(cfg->mount_src), "%s", mod_path);
		}
	}
	return (cfg->nmaps > 0 || cfg->nopaques > 0) ? 0 : -ENODATA;
}

static int load_mod_vfs_conf(const char *mod_path, struct vfs_conf_data *cfg)
{
	char conf_path[PATH_MAX];

	snprintf(conf_path, sizeof(conf_path), "%s/uranmount.conf", mod_path);
	if (access(conf_path, R_OK) != 0) {
		snprintf(conf_path, sizeof(conf_path), "%s/vfs.conf", mod_path);
		if (access(conf_path, R_OK) != 0)
			return -ENOENT;
	}
	return parse_vfs_conf(conf_path, mod_path, cfg);
}

static int map_rel_to_virtual(const struct vfs_conf_data *cfg, const char *rel,
			      char *out, size_t out_sz)
{
	int best = -1;
	size_t best_len = 0;
	const char *wildcard_dst = NULL;

	for (int i = 0; i < cfg->nmaps; i++) {
		if (cfg->maps[i].is_wildcard) {
			wildcard_dst = cfg->maps[i].dst;
			continue;
		}
		size_t rlen = strlen(cfg->maps[i].rel);
		if (!strcmp(rel, cfg->maps[i].rel) ||
		    (!strncmp(rel, cfg->maps[i].rel, rlen) && rel[rlen] == '/')) {
			if (rlen > best_len) {
				best_len = rlen;
				best = i;
			}
		}
	}

	if (best >= 0) {
		const char *tail = rel + best_len;
		if (!tail[0])
			snprintf(out, out_sz, "%s", cfg->maps[best].dst);
		else
			snprintf(out, out_sz, "%s%s", cfg->maps[best].dst, tail);
		return 0;
	}
	if (wildcard_dst) {
		snprintf(out, out_sz, "%s/%s", wildcard_dst, rel);
		return 0;
	}
	return -ENOENT;
}

/* Map virtual path (e.g. "/system/vendor/etc/foo" or "/odm/etc/foo") to staged path under img_mod_root */
static int virtual_to_staged_path(const char *img_mod_root, const char *vpath,
				  char *dst, size_t dst_sz, char *part_vpath, size_t pv_sz)
{
	const char *p = vpath;
	if (!p || p[0] != '/' || !p[1])
		return -EINVAL;

	if (!strncmp(p, "/system/", 8)) {
		const char *sub = p + 8;
		const char *slash = strchr(sub, '/');
		size_t plen = slash ? (size_t)(slash - sub) : strlen(sub);
		char part[64];
		if (plen > 0 && plen < sizeof(part)) {
			memcpy(part, sub, plen);
			part[plen] = '\0';
			if (um_is_separate_system_partition(part)) {
				snprintf(part_vpath, pv_sz, "%s", p + 7);
				snprintf(dst, dst_sz, "%s%s", img_mod_root, part_vpath);
				return 0;
			}
		}
	}
	snprintf(part_vpath, pv_sz, "%s", p);
	snprintf(dst, dst_sz, "%s%s", img_mod_root, p);
	return 0;
}

static void add_entry_size_and_sig(uint64_t *bytes_out, uint64_t *entries_out,
				   uint64_t *sig_hash, const char *vpath,
				   const struct stat *st, const char *sym_tgt)
{
	if (entries_out)
		*entries_out += 1;
	if (bytes_out && S_ISREG(st->st_mode)) {
		uint64_t sz = (uint64_t)st->st_size;
		*bytes_out += ((sz + 1023ULL) / 1024ULL) * 1024ULL;
	}
	if (sig_hash) {
		*sig_hash = fnv1a_step(*sig_hash, vpath, strlen(vpath) + 1);
		uint64_t meta[4] = {
			(uint64_t)st->st_mode,
			(uint64_t)st->st_size,
			(uint64_t)st->st_mtime,
			0
		};
		*sig_hash = fnv1a_step(*sig_hash, meta, sizeof(meta));
		if (sym_tgt)
			*sig_hash = fnv1a_step(*sig_hash, sym_tgt, strlen(sym_tgt) + 1);
	}
}

static int stage_conf_tree(const struct vfs_conf_data *cfg, const char *dir_path,
			   size_t root_len, const char *img_mod_root,
			   uint64_t *bytes_out, uint64_t *entries_out,
			   uint64_t *sig_hash)
{
	DIR *d = opendir(dir_path);
	struct dirent *e;
	int err = 0;

	if (!d)
		return 0;

	while ((e = readdir(d))) {
		char full[PATH_MAX], vpath[PATH_MAX], dst[PATH_MAX], stock_vp[PATH_MAX];
		char target[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".remove") ||
		    !strcmp(e->d_name, ".wh..wh..opq"))
			continue;
		if (snprintf(full, sizeof(full), "%s/%s", dir_path, e->d_name) >= (int)sizeof(full))
			continue;
		if (lstat(full, &st) != 0)
			continue;

		const char *parent_rel = (strlen(dir_path) > root_len) ? dir_path + root_len + 1 : "";
		char rel[PATH_MAX];
		if (!strncmp(e->d_name, ".wh.", 4) && e->d_name[4]) {
			if (parent_rel[0])
				snprintf(rel, sizeof(rel), "%s/%s", parent_rel, e->d_name + 4);
			else
				snprintf(rel, sizeof(rel), "%s", e->d_name + 4);
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				add_entry_size_and_sig(bytes_out, entries_out, sig_hash, vpath, &st, NULL);
				if (img_mod_root &&
				    virtual_to_staged_path(img_mod_root, vpath, dst, sizeof(dst),
							   stock_vp, sizeof(stock_vp)) == 0) {
					char *sl = strrchr(dst, '/');
					if (sl) {
						*sl = '\0';
						um_mkdir_p(dst, 0755);
						*sl = '/';
					}
					if (mknod(dst, S_IFCHR | 0000, makedev(0, 0)) != 0 && errno != EEXIST)
						err = -errno;
				}
			}
			continue;
		}

		if (parent_rel[0])
			snprintf(rel, sizeof(rel), "%s/%s", parent_rel, e->d_name);
		else
			snprintf(rel, sizeof(rel), "%s", e->d_name);

		if (S_ISDIR(st.st_mode)) {
			int opq = 0;
			char marker[PATH_MAX], xval;

			snprintf(marker, sizeof(marker), "%s/.remove", full);
			if (access(marker, F_OK) == 0) {
				if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
					add_entry_size_and_sig(bytes_out, entries_out, sig_hash, vpath, &st, NULL);
					if (img_mod_root &&
					    virtual_to_staged_path(img_mod_root, vpath, dst, sizeof(dst),
								   stock_vp, sizeof(stock_vp)) == 0) {
						char *sl = strrchr(dst, '/');
						if (sl) {
							*sl = '\0';
							um_mkdir_p(dst, 0755);
							*sl = '/';
						}
						mknod(dst, S_IFCHR | 0000, makedev(0, 0));
					}
				}
				continue;
			}
			snprintf(marker, sizeof(marker), "%s/.replace", full);
			if (access(marker, F_OK) == 0) opq = 1;
			if (!opq) {
				snprintf(marker, sizeof(marker), "%s/.wh..wh..opq", full);
				if (access(marker, F_OK) == 0) opq = 1;
			}
			if (!opq && lgetxattr(full, "trusted.overlay.opaque", &xval, 1) == 1 && xval == 'y')
				opq = 1;
			for (int i = 0; i < cfg->nopaques && !opq; i++) {
				if (!strcmp(rel, cfg->opaques[i]))
					opq = 1;
			}
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				add_entry_size_and_sig(bytes_out, entries_out, sig_hash, vpath, &st,
						       opq ? "OPAQUE" : NULL);
				if (img_mod_root &&
				    virtual_to_staged_path(img_mod_root, vpath, dst, sizeof(dst),
							   stock_vp, sizeof(stock_vp)) == 0) {
					um_mkdir_p(dst, (st.st_mode & 07777) ? (st.st_mode & 07777) : 0755);
					chown(dst, 0, 0);
					chmod(dst, (st.st_mode & 07777) ? (st.st_mode & 07777) : 0755);
					um_overlay_apply_selinux_ctx(dst, full, stock_vp);
					if (opq)
						lsetxattr(dst, "trusted.overlay.opaque", "y", 1, 0);
				}
			}
			int sub_rc = stage_conf_tree(cfg, full, root_len, img_mod_root,
						     bytes_out, entries_out, sig_hash);
			if (sub_rc && !err) err = sub_rc;
		} else if (S_ISCHR(st.st_mode)) {
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				add_entry_size_and_sig(bytes_out, entries_out, sig_hash, vpath, &st, NULL);
				if (img_mod_root &&
				    virtual_to_staged_path(img_mod_root, vpath, dst, sizeof(dst),
							   stock_vp, sizeof(stock_vp)) == 0) {
					char *sl = strrchr(dst, '/');
					if (sl) { *sl = '\0'; um_mkdir_p(dst, 0755); *sl = '/'; }
					mknod(dst, S_IFCHR | 0000, st.st_rdev);
				}
			}
		} else if (S_ISLNK(st.st_mode)) {
			ssize_t ln = readlink(full, target, sizeof(target) - 1);
			if (ln > 0) {
				target[ln] = '\0';
				if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
					add_entry_size_and_sig(bytes_out, entries_out, sig_hash, vpath, &st, target);
					if (img_mod_root &&
					    virtual_to_staged_path(img_mod_root, vpath, dst, sizeof(dst),
								   stock_vp, sizeof(stock_vp)) == 0) {
						char *sl = strrchr(dst, '/');
						if (sl) { *sl = '\0'; um_mkdir_p(dst, 0755); *sl = '/'; }
						unlink(dst);
						symlink(target, dst);
					}
				}
			}
		} else if (S_ISREG(st.st_mode)) {
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				add_entry_size_and_sig(bytes_out, entries_out, sig_hash, vpath, &st, NULL);
				if (img_mod_root &&
				    virtual_to_staged_path(img_mod_root, vpath, dst, sizeof(dst),
							   stock_vp, sizeof(stock_vp)) == 0) {
					char *sl = strrchr(dst, '/');
					if (sl) { *sl = '\0'; um_mkdir_p(dst, 0755); *sl = '/'; }
					int crc = um_overlay_copy_with_meta(full, dst, &st, stock_vp);
					if (crc && !err) err = crc;
				}
			}
		}
	}

	closedir(d);
	return err;
}

static int walk_conf_tree(struct um_payload *payload, const struct um_args *base_args,
			  const struct vfs_conf_data *cfg, const char *dir_path,
			  size_t root_len, int is_load, int *count_out)
{
	DIR *d = opendir(dir_path);
	struct dirent *e;
	int err = 0;

	if (!d)
		return 0;

	while ((e = readdir(d))) {
		char full[PATH_MAX], vpath[PATH_MAX], target[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".remove") ||
		    !strcmp(e->d_name, ".wh..wh..opq"))
			continue;

		if (snprintf(full, sizeof(full), "%s/%s", dir_path, e->d_name) >= (int)sizeof(full))
			continue;
		if (lstat(full, &st) != 0)
			continue;

		const char *parent_rel = (strlen(dir_path) > root_len) ? dir_path + root_len + 1 : "";
		char rel[PATH_MAX];
		if (!strncmp(e->d_name, ".wh.", 4) && e->d_name[4]) {
			if (parent_rel[0])
				snprintf(rel, sizeof(rel), "%s/%s", parent_rel, e->d_name + 4);
			else
				snprintf(rel, sizeof(rel), "%s", e->d_name + 4);
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				if (count_out) (*count_out)++;
				if (payload) {
					int rc = um_queue_rule(payload, base_args,
							       is_load ? UM_FLAG_WHITEOUT : 0,
							       "/", vpath, NULL);
					if (rc && !err) err = rc;
				}
			}
			continue;
		}

		if (parent_rel[0])
			snprintf(rel, sizeof(rel), "%s/%s", parent_rel, e->d_name);
		else
			snprintf(rel, sizeof(rel), "%s", e->d_name);

		if (S_ISDIR(st.st_mode)) {
			int opq = 0;
			char marker[PATH_MAX], xval;

			snprintf(marker, sizeof(marker), "%s/.remove", full);
			if (access(marker, F_OK) == 0) {
				if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
					if (count_out) (*count_out)++;
					if (payload) {
						int rc = um_queue_rule(payload, base_args,
								       is_load ? UM_FLAG_WHITEOUT : 0,
								       "/", vpath, NULL);
						if (rc && !err) err = rc;
					}
				}
				continue;
			}
			snprintf(marker, sizeof(marker), "%s/.replace", full);
			if (access(marker, F_OK) == 0) opq = 1;
			if (!opq) {
				snprintf(marker, sizeof(marker), "%s/.wh..wh..opq", full);
				if (access(marker, F_OK) == 0) opq = 1;
			}
			if (!opq && lgetxattr(full, "trusted.overlay.opaque", &xval, 1) == 1 && xval == 'y')
				opq = 1;
			for (int i = 0; i < cfg->nopaques && !opq; i++) {
				if (!strcmp(rel, cfg->opaques[i]))
					opq = 1;
			}
			if (opq && map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				if (count_out) (*count_out)++;
				if (payload) {
					int rc = um_queue_rule(payload, base_args,
							       is_load ? UM_FLAG_OPAQUE : 0,
							       "/", vpath, is_load ? full : NULL);
					if (rc && !err) err = rc;
				}
			}
			int sub_rc = walk_conf_tree(payload, base_args, cfg, full, root_len, is_load, count_out);
			if (sub_rc && !err) err = sub_rc;
		} else if (S_ISCHR(st.st_mode)) {
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				if (count_out) (*count_out)++;
				if (payload) {
					int rc = um_queue_rule(payload, base_args,
							       is_load ? UM_FLAG_WHITEOUT : 0,
							       "/", vpath, NULL);
					if (rc && !err) err = rc;
				}
			}
		} else if (S_ISLNK(st.st_mode)) {
			ssize_t ln = readlink(full, target, sizeof(target) - 1);
			if (ln > 0) {
				target[ln] = '\0';
				if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
					if (count_out) (*count_out)++;
					if (payload) {
						int rc = um_queue_rule(payload, base_args,
								       is_load ? UM_FLAG_SYMLINK : 0,
								       "/", vpath, is_load ? target : NULL);
						if (rc && !err) err = rc;
					}
				}
			}
		} else if (S_ISREG(st.st_mode)) {
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				if (count_out) (*count_out)++;
				if (payload) {
					int rc = um_queue_rule(payload, base_args, 0, "/", vpath,
							       is_load ? full : NULL);
					if (rc && !err) err = rc;
				}
			}
		}
	}

	closedir(d);
	return err;
}

int um_vfs_conf_exists(const char *mod_path)
{
	struct vfs_conf_data cfg;
	struct stat st;

	if (load_mod_vfs_conf(mod_path, &cfg) != 0)
		return 0;
	if (stat(cfg.mount_src, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;
	return um_dir_has_injectable_entry(cfg.mount_src);
}

int um_vfs_conf_count_entries(const char *mod_path)
{
	struct vfs_conf_data cfg;
	struct um_args args = {0};
	struct stat st;
	int cnt = 0;

	if (load_mod_vfs_conf(mod_path, &cfg) != 0)
		return 0;
	if (stat(cfg.mount_src, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;
	walk_conf_tree(NULL, &args, &cfg, cfg.mount_src, strlen(cfg.mount_src), 0, &cnt);
	return cnt;
}

int um_vfs_conf_stage_to_dir(const char *mod_path, const char *img_mod_root,
			     uint64_t *bytes_out, uint64_t *entries_out,
			     uint64_t *sig_hash)
{
	struct vfs_conf_data cfg;
	struct stat st;

	if (load_mod_vfs_conf(mod_path, &cfg) != 0)
		return 1;
	if (stat(cfg.mount_src, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;
	return stage_conf_tree(&cfg, cfg.mount_src, strlen(cfg.mount_src),
			       img_mod_root, bytes_out, entries_out, sig_hash);
}

int um_vfs_conf_apply(struct um_payload *payload, const char *mod_path, int is_load)
{
	struct vfs_conf_data cfg;
	struct um_args args;
	struct stat st;
	int rc;

	if (load_mod_vfs_conf(mod_path, &cfg) != 0)
		return 1; /* no custom conf */
	if (stat(cfg.mount_src, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;

	memset(&args, 0, sizeof(args));
	payload->magic = UM_MAGIC_SIG;
	payload->cmd = is_load ? UM_CMD_ADD_RULE : UM_CMD_DEL_RULE;
	payload->arg1 = 0;
	payload->data_size = 0;

	rc = walk_conf_tree(payload, &args, &cfg, cfg.mount_src, strlen(cfg.mount_src), is_load, NULL);
	int frc = um_flush_rules(payload);
	return rc ? rc : frc;
}
