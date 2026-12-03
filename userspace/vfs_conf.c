// SPDX-License-Identifier: GPL-2.0
/*
 * vfs_conf.c - Custom [mount] / [redirect] / [opaque] rule parser for UranMount.
 * Reads <mod>/uranmount.conf or <mod>/vfs.conf and maps entries via VFS IPC.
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

static int walk_conf_tree(struct um_payload *payload, const struct um_args *base_args,
			  const struct vfs_conf_data *cfg, const char *dir_path,
			  size_t root_len, int is_load)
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
				int rc = um_queue_rule(payload, base_args,
						       is_load ? UM_FLAG_WHITEOUT : 0,
						       "/", vpath, NULL);
				if (rc && !err) err = rc;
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
					int rc = um_queue_rule(payload, base_args,
							       is_load ? UM_FLAG_WHITEOUT : 0,
							       "/", vpath, NULL);
					if (rc && !err) err = rc;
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
				int rc = um_queue_rule(payload, base_args,
						       is_load ? UM_FLAG_OPAQUE : 0,
						       "/", vpath, is_load ? full : NULL);
				if (rc && !err) err = rc;
			}
			int sub_rc = walk_conf_tree(payload, base_args, cfg, full, root_len, is_load);
			if (sub_rc && !err) err = sub_rc;
		} else if (S_ISCHR(st.st_mode)) {
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				int rc = um_queue_rule(payload, base_args,
						       is_load ? UM_FLAG_WHITEOUT : 0,
						       "/", vpath, NULL);
				if (rc && !err) err = rc;
			}
		} else if (S_ISLNK(st.st_mode)) {
			ssize_t ln = readlink(full, target, sizeof(target) - 1);
			if (ln > 0) {
				target[ln] = '\0';
				if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
					int rc = um_queue_rule(payload, base_args,
							       is_load ? UM_FLAG_SYMLINK : 0,
							       "/", vpath, is_load ? target : NULL);
					if (rc && !err) err = rc;
				}
			}
		} else if (S_ISREG(st.st_mode)) {
			if (map_rel_to_virtual(cfg, rel, vpath, sizeof(vpath)) == 0) {
				int rc = um_queue_rule(payload, base_args, 0, "/", vpath,
						       is_load ? full : NULL);
				if (rc && !err) err = rc;
			}
		}
	}

	closedir(d);
	return err;
}

int um_vfs_conf_apply(struct um_payload *payload, const char *mod_path, int is_load)
{
	char conf_path[PATH_MAX];
	struct vfs_conf_data cfg;
	struct um_args args;
	struct stat st;
	int rc;

	snprintf(conf_path, sizeof(conf_path), "%s/uranmount.conf", mod_path);
	if (access(conf_path, R_OK) != 0) {
		snprintf(conf_path, sizeof(conf_path), "%s/vfs.conf", mod_path);
		if (access(conf_path, R_OK) != 0)
			return 1; /* no custom conf */
	}

	if (parse_vfs_conf(conf_path, mod_path, &cfg) != 0)
		return 1;
	if (stat(cfg.mount_src, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;

	memset(&args, 0, sizeof(args));
	payload->magic = UM_MAGIC_SIG;
	payload->cmd = is_load ? UM_CMD_ADD_RULE : UM_CMD_DEL_RULE;
	payload->arg1 = 0;
	payload->data_size = 0;

	rc = walk_conf_tree(payload, &args, &cfg, cfg.mount_src, strlen(cfg.mount_src), is_load);
	int frc = um_flush_rules(payload);
	return rc ? rc : frc;
}
