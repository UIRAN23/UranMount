// SPDX-License-Identifier: GPL-2.0
/*
 * uranmount_cli.c - UranMount Userspace CLI & Hybrid Metamodule Coordinator.
 * Provides full NoMount CLI parity (nm compat) + hybrid VFS/OverlayFS orchestration,
 * per-module backend selection, SELinux fallback controls, and JSON telemetry.
 */
#include "um_common.h"

/* --- Minimal safe output buffering --- */

static void write_strn(int fd, const char *s, size_t len)
{
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, s + off, len - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			break;
		}
		off += (size_t)n;
	}
}
#define print_strn(s, len) write_strn(STDOUT_FILENO, (s), (len))
#define print_literal(s)   print_strn((s), sizeof(s) - 1)

void um_json_escape_fp(FILE *fp, const char *s, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '"' || c == '\\') {
			fputc('\\', fp);
			fputc(c, fp);
		} else if (c < 0x20) {
			fprintf(fp, "\\u%04x", c);
		} else {
			fputc(c, fp);
		}
	}
}

/* --- IPC --- */

int um_send_payload(struct um_payload *payload)
{
	unsigned long ptr = (unsigned long)payload;
	long ret;

	payload->status = INT_MIN;
	ret = syscall(SYS_add_key, "uranmount", "trigger", &ptr, sizeof(ptr), -1);
	if (ret < 0 && errno == ENODEV && payload->status == INT_MIN) {
		payload->status = INT_MIN;
		ret = syscall(SYS_add_key, "nomount", "trigger", &ptr, sizeof(ptr), -1);
	}
	return payload->status == INT_MIN ? (ret < 0 ? -errno : -EIO) : payload->status;
}

int um_flush_rules(struct um_payload *p)
{
	int err;
	if (!p->data_size)
		return 0;
	err = um_send_payload(p);
	p->arg1 = 0;
	p->data_size = 0;
	return err;
}

/* --- String / Path / UID Helpers --- */

static int parse_uid_val(const char *s, unsigned int *out)
{
	unsigned int uid = 0;
	if (!s || !*s) return -EINVAL;
	for (; *s; s++) {
		unsigned int d = (unsigned int)(unsigned char)*s - '0';
		if (d > 9 || uid > (UINT_MAX - d) / 10) return -EINVAL;
		uid = uid * 10 + d;
	}
	*out = uid;
	return 0;
}

static int parse_uid_range(const char *s, unsigned int *start, unsigned int *end)
{
	unsigned int first = 0, last = 0;
	const char *dash = strchr(s, '-');
	size_t head = dash ? (size_t)(dash - s) : strlen(s);
	char buf[16];

	if (head >= sizeof(buf)) return -EINVAL;
	memcpy(buf, s, head);
	buf[head] = '\0';
	if (parse_uid_val(buf, &first)) return -EINVAL;
	if (!dash || !dash[1]) last = first;
	else if (parse_uid_val(dash + 1, &last)) return -EINVAL;
	if (last < first) { unsigned int t = first; first = last; last = t; }
	*start = first;
	*end = last;
	return 0;
}

int um_resolve_path(char *base, char *end, const char *cwd, const char *rel, int lexical)
{
	if (!rel || !*rel) return -EINVAL;
	if (!lexical && *rel != '/') {
		/* For raw symlink target strings keep verbatim */
		size_t l = strlen(rel);
		if ((size_t)(end - base) < l) return 0;
		memcpy(base, rel, l);
		return (int)l;
	}
	if (*rel != '/' && (!cwd || *cwd != '/')) return -EINVAL;
	if (base == end) return 0;

	char *out = base;
	for (int pass = (*rel == '/'); pass < 2; pass++) {
		for (const char *s = pass ? rel : cwd; *s;) {
			while (*s == '/') s++;
			if (!*s) break;
			const char *c = s;
			while (*s && *s != '/') s++;
			size_t len = (size_t)(s - c);
			if (len > NAME_MAX) return -ENAMETOOLONG;
			if (lexical && c[0] == '.') {
				if (len == 1) continue;
				if (len == 2 && c[1] == '.') {
					while (out > base && *--out != '/') {}
					continue;
				}
			}
			if ((size_t)(end - out) <= len) return 0;
			*out++ = '/';
			memcpy(out, c, len);
			out += len;
		}
	}
	return out == base ? -EINVAL : (int)(out - base);
}

int um_queue_rule(struct um_payload *p, const struct um_args *args, unsigned int flags,
		  const char *cwd, const char *vpath, const char *rpath)
{
	int error = 0;
	unsigned int header = (p->cmd == UM_CMD_ADD_RULE)
		? (unsigned int)sizeof(struct um_rule_hdr)
		: (unsigned int)sizeof(struct um_del_hdr);

	for (;;) {
		char *start = p->buffer + p->data_size;
		char *end = p->buffer + sizeof(p->buffer);
		char *v;
		int vlen, rlen = 0;

		if ((size_t)(end - start) < header) goto full;
		v = start + header;
		vlen = um_resolve_path(v, end, cwd, vpath, 1);
		if (vlen < 0) return vlen;
		if (!vlen) goto full;
		if (rpath) {
			if (flags & UM_FLAG_SYMLINK) {
				size_t sl = strlen(rpath);
				if ((size_t)(end - (v + vlen)) < sl) goto full;
				if (!sl || sl >= PATH_MAX) return -EINVAL;
				memcpy(v + vlen, rpath, sl);
				rlen = (int)sl;
			} else {
				rlen = um_resolve_path(v + vlen, end, cwd, rpath, 1);
				if (rlen < 0) return rlen;
				if (!rlen) goto full;
			}
		}

		if (p->cmd == UM_CMD_ADD_RULE) {
			struct um_rule_hdr *h = (void *)start;
			h->flags = flags;
			h->uid = args->target_uid;
			h->uid_end = args->target_uid_end;
			h->deny_start = args->deny_start;
			h->deny_end = args->deny_end;
			h->v_len = (um_u16)vlen;
			h->r_len = (um_u16)rlen;
		} else {
			struct um_del_hdr *h = (void *)start;
			h->uid = args->target_uid;
			h->uid_end = args->target_uid_end;
			h->deny_start = args->deny_start;
			h->deny_end = args->deny_end;
			h->v_len = (um_u16)vlen;
		}
		p->data_size = (um_u32)((v + vlen + rlen) - p->buffer);
		return error;
	full:
		if (!p->data_size) return -E2BIG;
		{
			int rc = um_flush_rules(p);
			if (!error) error = rc;
		}
	}
}

int um_read_prop_value(const char *prop_path, const char *key, char *out, size_t out_sz)
{
	FILE *fp = fopen(prop_path, "r");
	char line[512];
	size_t klen = strlen(key);

	out[0] = '\0';
	if (!fp) return -ENOENT;
	while (fgets(line, sizeof(line), fp)) {
		if (!strncmp(line, key, klen) && line[klen] == '=') {
			char *v = line + klen + 1;
			size_t l = strlen(v);
			while (l > 0 && (v[l - 1] == '\r' || v[l - 1] == '\n')) v[--l] = '\0';
			snprintf(out, out_sz, "%s", v);
			fclose(fp);
			return 0;
		}
	}
	fclose(fp);
	return -ENOENT;
}

/* --- Config Persistence (/data/adb/uranmount/config.prop) --- */

static enum um_backend_mode parse_mode_str(const char *s)
{
	if (!s || !*s || !strcmp(s, "auto")) return MODE_AUTO;
	if (!strcmp(s, "vfs") || !strcmp(s, "nomount")) return MODE_VFS;
	if (!strcmp(s, "overlay") || !strcmp(s, "overlayfs")) return MODE_OVERLAY;
	if (!strcmp(s, "skip") || !strcmp(s, "ignore") || !strcmp(s, "off")) return MODE_SKIP;
	return MODE_AUTO;
}

const char *um_mode_name(enum um_backend_mode m)
{
	switch (m) {
	case MODE_VFS:     return "vfs";
	case MODE_OVERLAY: return "overlay";
	case MODE_SKIP:    return "skip";
	case MODE_NONE:    return "none";
	default:           return "auto";
	}
}

void um_load_global_cfg(struct um_global_cfg *cfg)
{
	char val[64];
	cfg->default_mode = MODE_AUTO;
	cfg->selinux_fallback = 1;
	cfg->susfs_hide = 1;

	if (um_read_prop_value(UM_CONFIG_FILE, "default_mode", val, sizeof(val)) == 0)
		cfg->default_mode = parse_mode_str(val);
	if (um_read_prop_value(UM_CONFIG_FILE, "selinux_fallback", val, sizeof(val)) == 0)
		cfg->selinux_fallback = (!strcmp(val, "0") || !strcmp(val, "off") || !strcmp(val, "false")) ? 0 : 1;
	if (um_read_prop_value(UM_CONFIG_FILE, "susfs_hide", val, sizeof(val)) == 0)
		cfg->susfs_hide = (!strcmp(val, "0") || !strcmp(val, "off") || !strcmp(val, "false")) ? 0 : 1;
}

enum um_backend_mode um_get_module_mode(const char *mod_id)
{
	char key[256], val[64];
	snprintf(key, sizeof(key), "mod.%s", mod_id);
	if (um_read_prop_value(UM_CONFIG_FILE, key, val, sizeof(val)) == 0)
		return parse_mode_str(val);
	return MODE_AUTO;
}

int um_set_config_kv(const char *key, const char *val)
{
	char lines[256][512];
	int nlines = 0, replaced = 0;
	size_t klen = strlen(key);
	char tmp[PATH_MAX];
	FILE *fp;

	mkdir(UM_DATA_DIR, 0755);
	fp = fopen(UM_CONFIG_FILE, "r");
	if (fp) {
		while (nlines < 255 && fgets(lines[nlines], sizeof(lines[nlines]), fp)) {
			size_t l = strlen(lines[nlines]);
			while (l > 0 && (lines[nlines][l - 1] == '\r' || lines[nlines][l - 1] == '\n'))
				lines[nlines][--l] = '\0';
			if (!strncmp(lines[nlines], key, klen) && lines[nlines][klen] == '=') {
				snprintf(lines[nlines], sizeof(lines[nlines]), "%s=%s", key, val);
				replaced = 1;
			}
			nlines++;
		}
		fclose(fp);
	}
	if (!replaced && nlines < 256)
		snprintf(lines[nlines++], sizeof(lines[0]), "%s=%s", key, val);

	snprintf(tmp, sizeof(tmp), "%s.tmp", UM_CONFIG_FILE);
	fp = fopen(tmp, "w");
	if (!fp) return -errno;
	for (int i = 0; i < nlines; i++)
		fprintf(fp, "%s\n", lines[i]);
	fclose(fp);
	return rename(tmp, UM_CONFIG_FILE) == 0 ? 0 : -errno;
}

int um_set_module_mode(const char *mod_id, const char *mode_str)
{
	char key[256];
	enum um_backend_mode m = parse_mode_str(mode_str);
	snprintf(key, sizeof(key), "mod.%s", mod_id);
	return um_set_config_kv(key, um_mode_name(m));
}

/* --- Dynamic Partition Discovery (including OPLUS / ColorOS my_*) --- */

static const char *const BASE_PARTITIONS[] = {
	"system", "system_ext", "vendor", "odm", "product",
	"apex", "oem", "optics", "prism", "mi_ext",
	"my_bigball", "my_carrier", "my_company", "my_engineering",
	"my_heytap", "my_manifest", "my_preload", "my_product",
	"my_region", "my_reserve", "my_stock", NULL,
};

static int is_known_partition(const char *p, size_t len)
{
	for (int i = 0; BASE_PARTITIONS[i]; i++) {
		if (!strcmp(BASE_PARTITIONS[i], "system")) continue;
		if (strlen(BASE_PARTITIONS[i]) == len && !memcmp(p, BASE_PARTITIONS[i], len))
			return 1;
	}
	return len > 3 && !memcmp(p, "my_", 3);
}

int um_collect_partitions(char parts[][64], int max_parts, const char *override_targets)
{
	int n = 0;

	if (override_targets && *override_targets) {
		const char *p = override_targets;
		while (*p && n < max_parts) {
			while (*p == ' ' || *p == ',') p++;
			if (!*p) break;
			size_t len = 0;
			while (p[len] && p[len] != ' ' && p[len] != ',') len++;
			if (len < 64) {
				memcpy(parts[n], p, len);
				parts[n][len] = '\0';
				n++;
			}
			p += len;
		}
		return n;
	}

	for (int i = 0; BASE_PARTITIONS[i] && n < max_parts; i++)
		snprintf(parts[n++], 64, "%s", BASE_PARTITIONS[i]);

	DIR *d = opendir("/");
	if (d) {
		struct dirent *e;
		while ((e = readdir(d)) && n < max_parts) {
			if (strncmp(e->d_name, "my_", 3) != 0)
				continue;
			int dup = 0;
			for (int k = 0; k < n; k++) {
				if (!strcmp(parts[k], e->d_name)) { dup = 1; break; }
			}
			if (!dup)
				snprintf(parts[n++], 64, "%s", e->d_name);
		}
		closedir(d);
	}
	return n;
}

int um_check_module_partition(const char *mod_path, const char *part_name)
{
	char path[PATH_MAX];
	struct stat st;

	snprintf(path, sizeof(path), "%s/%s", mod_path, part_name);
	if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;

	snprintf(path, sizeof(path), "/%s", part_name);
	if (stat(path, &st) == 0 && S_ISDIR(st.st_mode))
		return 1;
	snprintf(path, sizeof(path), "/system/%s", part_name);
	if (stat(path, &st) == 0 && S_ISDIR(st.st_mode))
		return 1;
	return 0;
}

/* --- Module Catalog & VFS Tree Walker --- */

static const char *um_vpath(const struct um_walk *ctx)
{
	const char *path = ctx->path + ctx->root_len;
	if (!strncmp(path, "/system/", 8)) {
		const char *part = path + 8;
		size_t len = 0;
		while (part[len] && part[len] != '/') len++;
		if (is_known_partition(part, len))
			return path + 7;
	}
	return path;
}

static int dir_has_real_content(int fd)
{
	int nfd = openat(fd, ".", O_RDONLY | O_DIRECTORY);
	if (nfd < 0) return -errno;
	DIR *d = fdopendir(nfd);
	if (!d) { int e = -errno; close(nfd); return e; }
	int result = 0;
	struct dirent *e;

	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".remove") ||
		    !strcmp(e->d_name, ".wh..wh..opq"))
			continue;
		result = 1;
		break;
	}
	closedir(d);
	return result;
}

static int check_dir_markers(int fd, int check_contents)
{
	struct stat st;
	char val;

	if (fstatat(fd, ".remove", &st, AT_SYMLINK_NOFOLLOW) == 0)
		return UM_FLAG_WHITEOUT;

	int opaque = (fstatat(fd, ".replace", &st, AT_SYMLINK_NOFOLLOW) == 0) ||
		     (fstatat(fd, ".wh..wh..opq", &st, AT_SYMLINK_NOFOLLOW) == 0);
	if (!opaque)
		opaque = (fgetxattr(fd, "trusted.overlay.opaque", &val, 1) == 1 && val == 'y');
	if (!opaque)
		return 0;
	if (!check_contents)
		return UM_FLAG_OPAQUE;
	int entries = dir_has_real_content(fd);
	if (entries < 0) return entries;
	return entries ? UM_FLAG_OPAQUE : UM_FLAG_WHITEOUT;
}

static int catalog_add_mod(struct um_catalog *cat, const char *mod_id, const char *name,
			   const char *root, int disable, int skip,
			   enum um_backend_mode cfg_mode)
{
	if (cat->nmods >= cat->mods_cap) {
		int cap = cat->mods_cap ? cat->mods_cap * 2 : 16;
		struct um_modinfo *m = realloc(cat->mods, (size_t)cap * sizeof(*m));
		if (!m) return -ENOMEM;
		cat->mods = m;
		cat->mods_cap = cap;
	}
	struct um_modinfo *m = &cat->mods[cat->nmods];
	memset(m, 0, sizeof(*m));
	m->mod_id = strdup(mod_id);
	m->name = strdup(name);
	m->root = strdup(root);
	if (!m->mod_id || !m->name || !m->root) return -ENOMEM;
	m->disable = disable;
	m->skip = skip;
	m->cfg_mode = cfg_mode;
	m->first_map = cat->nmaps;
	return cat->nmods++;
}

static void catalog_free(struct um_catalog *cat)
{
	for (int i = 0; i < cat->nmods; i++) {
		free(cat->mods[i].mod_id);
		free(cat->mods[i].name);
		free(cat->mods[i].root);
	}
	for (int i = 0; i < cat->nmaps; i++) {
		free(cat->maps[i].vpath);
		free(cat->maps[i].real);
	}
	free(cat->mods);
	free(cat->maps);
}

static int path_has_prefix(const char *path, size_t len, const char *prefix, size_t plen)
{
	return plen <= len && (plen == len || path[plen] == '/') && !memcmp(path, prefix, plen);
}

static int is_protected_dir(const char *vpath)
{
	const char *p, *base;

	if (!vpath || vpath[0] != '/')
		return 1;
	p = vpath + 1;
	if (!strchr(p, '/') && (!strcmp(p, "system") || is_known_partition(p, strlen(p))))
		return 1;
	base = strrchr(vpath, '/');
	base = base ? base + 1 : vpath;
	if (!strcmp(base, "bin") || !strcmp(base, "lib") ||
	    !strcmp(base, "lib64") || !strcmp(base, "etc"))
		return 1;
	return 0;
}

static void emit_walk_rule(struct um_walk *ctx, unsigned int flags, const char *override_r)
{
	static const struct um_args global_rule = {0};
	const char *real = NULL;
	int rc;

	if (ctx->catalog)
		return;
	if (ctx->payload->cmd == UM_CMD_ADD_RULE && !(flags & UM_FLAG_WHITEOUT))
		real = override_r ? override_r : ctx->path;
	rc = um_queue_rule(ctx->payload, &global_rule, flags, NULL, um_vpath(ctx), real);
	if (rc && !ctx->error)
		ctx->error = rc;
}

static int walk_module_dir(struct um_walk *ctx, int parent_fd, const char *name,
			   unsigned char type, const struct um_ancestor *parent, int depth)
{
	struct stat st;
	int rc = 0;

	if (depth >= 64)
		return -ELOOP;

	if (type == DT_UNKNOWN) {
		if (fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW))
			return -errno;
		type = (unsigned char)(st.st_mode >> 12);
	}

	if (type == DT_LNK) {
		char sym_tgt[PATH_MAX];
		ssize_t ln = readlinkat(parent_fd, name, sym_tgt, sizeof(sym_tgt) - 1);
		if (ln > 0) {
			sym_tgt[ln] = '\0';
			emit_walk_rule(ctx, UM_FLAG_SYMLINK, sym_tgt);
		}
		return 0;
	}

	if (type != DT_DIR) {
		if (!strcmp(name, ".replace") || !strcmp(name, ".remove") ||
		    !strcmp(name, ".wh..wh..opq"))
			return 0;
		if (!strncmp(name, ".wh.", 4) && name[4]) {
			/* Rewrite virtual suffix to target name for whiteout rule */
			char *slash = strrchr(ctx->path, '/');
			if (slash) {
				char save_buf[NAME_MAX + 1];
				snprintf(save_buf, sizeof(save_buf), "%s", slash + 1);
				snprintf(slash + 1, sizeof(ctx->path) - (size_t)(slash + 1 - ctx->path),
					 "%s", name + 4);
				emit_walk_rule(ctx, UM_FLAG_WHITEOUT, NULL);
				strcpy(slash + 1, save_buf);
			}
			return 0;
		}
		if (type == DT_CHR)
			emit_walk_rule(ctx, UM_FLAG_WHITEOUT, NULL);
		else if (type == DT_REG)
			emit_walk_rule(ctx, 0, NULL);
		return 0;
	}

	int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY);
	if (fd < 0) return -errno;
	DIR *d = fdopendir(fd);
	if (!d) { int e = -errno; close(fd); return e; }

	if (fstat(dirfd(d), &st)) { rc = -errno; goto done; }
	struct um_ancestor here = { parent, st.st_dev, st.st_ino };
	for (const struct um_ancestor *a = parent; a; a = a->parent) {
		if (a->dev == here.dev && a->ino == here.ino) {
			rc = -ELOOP;
			goto done;
		}
	}

	unsigned int cmd = ctx->payload ? ctx->payload->cmd : UM_CMD_UNSPEC;
	int flags = check_dir_markers(dirfd(d), cmd != UM_CMD_DEL_RULE);
	if (flags < 0) { rc = flags; goto done; }
	if (flags && is_protected_dir(um_vpath(ctx)))
		flags = 0;
	if (flags) emit_walk_rule(ctx, (unsigned int)flags, NULL);
	if (flags == UM_FLAG_WHITEOUT && cmd != UM_CMD_DEL_RULE) goto done;

	size_t len = strlen(ctx->path);
	for (;;) {
		errno = 0;
		struct dirent *e = readdir(d);
		if (!e) { if (errno) rc = -errno; break; }
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (ctx->catalog && e->d_type == DT_REG)
			continue;
		if (len + 1 + strlen(e->d_name) >= sizeof(ctx->path)) {
			rc = -ENAMETOOLONG;
			break;
		}
		ctx->path[len] = '/';
		strcpy(ctx->path + len + 1, e->d_name);
		rc = walk_module_dir(ctx, dirfd(d), e->d_name, e->d_type, &here, depth + 1);
		ctx->path[len] = '\0';
		if (rc) break;
	}
done:
	closedir(d);
	return rc;
}

int um_dir_has_injectable_entry(const char *dir)
{
	DIR *d;
	struct dirent *e;
	char xval;

	if (lgetxattr(dir, "trusted.overlay.opaque", &xval, 1) == 1 && xval == 'y')
		return 1;
	d = opendir(dir);
	if (!d)
		return 0;
	while ((e = readdir(d))) {
		char sub[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".remove") ||
		    !strcmp(e->d_name, ".wh..wh..opq") ||
		    (!strncmp(e->d_name, ".wh.", 4) && e->d_name[4])) {
			closedir(d);
			return 1;
		}
		if (snprintf(sub, sizeof(sub), "%s/%s", dir, e->d_name) >= (int)sizeof(sub))
			continue;
		if (lstat(sub, &st) != 0)
			continue;
		if (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) || S_ISCHR(st.st_mode)) {
			closedir(d);
			return 1;
		}
		if (S_ISDIR(st.st_mode) && um_dir_has_injectable_entry(sub)) {
			closedir(d);
			return 1;
		}
	}
	closedir(d);
	return 0;
}

static int count_injectable_dir(const char *dir, int is_sys_root)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int cnt = 0;

	if (!d)
		return 0;
	while ((e = readdir(d))) {
		char sub[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (!strcmp(e->d_name, ".replace") || !strcmp(e->d_name, ".remove") ||
		    !strcmp(e->d_name, ".wh..wh..opq")) {
			cnt++;
			continue;
		}
		if (is_sys_root && um_is_separate_system_partition(e->d_name))
			continue;
		if (!strncmp(e->d_name, ".wh.", 4) && e->d_name[4]) {
			cnt++;
			continue;
		}
		if (snprintf(sub, sizeof(sub), "%s/%s", dir, e->d_name) >= (int)sizeof(sub))
			continue;
		if (lstat(sub, &st) != 0)
			continue;
		if (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) || S_ISCHR(st.st_mode))
			cnt++;
		else if (S_ISDIR(st.st_mode))
			cnt += count_injectable_dir(sub, 0);
	}
	closedir(d);
	return cnt;
}

int um_count_module_injectable(const char *mod_path)
{
	char parts[64][64];
	int nparts = um_collect_partitions(parts, 64, NULL);
	struct { dev_t dev; ino_t ino; } seen[64];
	int nseen = 0, total = 0;

	for (int i = 0; i < nparts; i++) {
		char pdir[PATH_MAX], sys_sub[PATH_MAX];
		struct stat lst, st, sys_st;
		int is_sys = !strcmp(parts[i], "system");

		if (!um_check_module_partition(mod_path, parts[i]))
			continue;
		snprintf(pdir, sizeof(pdir), "%s/%s", mod_path, parts[i]);
		if (lstat(pdir, &lst) != 0 || stat(pdir, &st) != 0 || !S_ISDIR(st.st_mode))
			continue;
		if (!is_sys && S_ISLNK(lst.st_mode)) {
			snprintf(sys_sub, sizeof(sys_sub), "%s/system/%s", mod_path, parts[i]);
			if (stat(sys_sub, &sys_st) == 0 &&
			    sys_st.st_dev == st.st_dev && sys_st.st_ino == st.st_ino)
				continue;
		}
		int dup = 0;
		for (int s = 0; s < nseen; s++) {
			if (seen[s].dev == st.st_dev && seen[s].ino == st.st_ino) { dup = 1; break; }
		}
		if (dup) continue;
		if (nseen < 64) {
			seen[nseen].dev = st.st_dev;
			seen[nseen].ino = st.st_ino;
			nseen++;
		}
		if (is_sys) {
			/* Include separate system/<part> entries in total count */
			total += count_injectable_dir(pdir, 0);
		} else {
			total += count_injectable_dir(pdir, 0);
		}
	}
	total += um_vfs_conf_count_entries(mod_path);
	return total;
}

int um_walk_partitions(struct um_walk *ctx, const char *override_targets)
{
	char parts[64][64];
	int nparts = um_collect_partitions(parts, 64, override_targets);
	struct { dev_t dev; ino_t ino; } seen[64];
	int nseen = 0;

	for (int i = 0; i < nparts; i++) {
		char pdir[PATH_MAX], sys_sub[PATH_MAX];
		struct stat lst, st, sys_st;

		if (!um_check_module_partition(ctx->path, parts[i]))
			continue;
		snprintf(pdir, sizeof(pdir), "%s/%s", ctx->path, parts[i]);
		if (lstat(pdir, &lst) != 0)
			continue;
		if (stat(pdir, &st) != 0 || !S_ISDIR(st.st_mode))
			continue;
		if (strcmp(parts[i], "system") != 0 && S_ISLNK(lst.st_mode)) {
			snprintf(sys_sub, sizeof(sys_sub), "%s/system/%s", ctx->path, parts[i]);
			if (stat(sys_sub, &sys_st) == 0 &&
			    sys_st.st_dev == st.st_dev && sys_st.st_ino == st.st_ino)
				continue;
		}
		int dup = 0;
		for (int s = 0; s < nseen; s++) {
			if (seen[s].dev == st.st_dev && seen[s].ino == st.st_ino) {
				dup = 1;
				break;
			}
		}
		if (dup) continue;
		if (nseen < 64) {
			seen[nseen].dev = st.st_dev;
			seen[nseen].ino = st.st_ino;
			nseen++;
		}

		if (!um_dir_has_injectable_entry(pdir))
			continue;

		ctx->has_injectable = 1;
		if (!ctx->payload && !ctx->catalog)
			continue;
		snprintf(ctx->path + ctx->root_len, sizeof(ctx->path) - ctx->root_len,
			 "/%s", parts[i]);
		int rc = walk_module_dir(ctx, AT_FDCWD, ctx->path, DT_DIR, NULL, 0);
		ctx->path[ctx->root_len] = '\0';
		if (rc) return rc;
	}
	return 0;
}

int um_load_module_vfs(const char *mod_path, const char *targets)
{
	struct um_workspace *ws = um_alloc_workspace();
	if (!ws) return -ENOMEM;
	struct um_walk ctx = { .payload = &ws->payload };
	int rc = 0;

	if (!mod_path || !realpath(mod_path, ctx.path)) {
		rc = mod_path ? -errno : -EINVAL;
		goto out;
	}
	ctx.root_len = strlen(ctx.path);
	ws->payload.magic = UM_MAGIC_SIG;
	ws->payload.cmd = UM_CMD_ADD_RULE;
	rc = um_walk_partitions(&ctx, targets);
	if (!rc) rc = um_flush_rules(&ws->payload);
	if (!rc) rc = ctx.error;
	if (!rc) {
		int crc = um_vfs_conf_apply(&ws->payload, ctx.path, 1);
		if (crc < 0) rc = crc;
	}
out:
	free(ws);
	return rc;
}

int um_unload_module_vfs(const char *mod_path, const char *targets)
{
	struct um_workspace *ws = um_alloc_workspace();
	if (!ws) return -ENOMEM;
	struct um_walk ctx = { .payload = &ws->payload };
	int rc = 0;

	if (!mod_path || !realpath(mod_path, ctx.path)) {
		rc = mod_path ? -errno : -EINVAL;
		goto out;
	}
	ctx.root_len = strlen(ctx.path);
	ws->payload.magic = UM_MAGIC_SIG;
	ws->payload.cmd = UM_CMD_DEL_RULE;
	rc = um_walk_partitions(&ctx, targets);
	if (!rc) rc = um_flush_rules(&ws->payload);
	if (!rc) rc = ctx.error;
	if (!rc) {
		int crc = um_vfs_conf_apply(&ws->payload, ctx.path, 0);
		if (crc < 0) rc = crc;
	}
out:
	free(ws);
	return rc;
}

/* --- Command Handlers --- */

static int mod_in_list(const char *mod_id, const char *list)
{
	size_t id_len = strlen(mod_id);
	const char *p = list;
	while (*p) {
		const char *comma = strchr(p, ',');
		size_t plen = comma ? (size_t)(comma - p) : strlen(p);
		if (plen == id_len && !memcmp(p, mod_id, id_len)) return 1;
		if (!comma) break;
		p = comma + 1;
	}
	return 0;
}

static int is_metamodule_prop(const char *prop_path)
{
	char val[32];
	if (um_read_prop_value(prop_path, "metamodule", val, sizeof(val)) != 0)
		return 0;
	return !strcasecmp(val, "true") || !strcmp(val, "1");
}

static int cmd_module_list(struct um_workspace *ws, struct um_args *args)
{
	DIR *d = opendir(UM_MODULES_DIR);
	struct um_catalog cat = {0};
	struct um_global_cfg gcfg;
	char ovl_mods[128][256];
	int novl = 0, rt_vfs = 0;
	int live_vfs = 0;
	int rc = 0;

	if (!d) return 1;
	um_load_global_cfg(&gcfg);
	um_read_runtime_info(&rt_vfs, NULL, ovl_mods, &novl, NULL, 0, NULL, NULL, 0);

	ws->payload.magic = UM_MAGIC_SIG;
	ws->payload.cmd = UM_CMD_GET_VERSION;
	live_vfs = (um_send_payload(&ws->payload) == 0);

	ws->payload.cmd = UM_CMD_GET_LIST;
	ws->payload.arg1 = 0;
	rc = live_vfs ? um_send_payload(&ws->payload) : -ENODEV;
	if (rc == -ENODEV) ws->payload.data_size = 0;

	struct dirent *e;
	while ((e = readdir(d))) {
		const char *mod_id = e->d_name;
		char mod_path[PATH_MAX], prop_path[PATH_MAX], name[256], flag_p[PATH_MAX];
		struct um_walk ctx = {0};
		struct stat st;

		if (mod_id[0] == '.' || !strcmp(mod_id, "nomount") || !strcmp(mod_id, "uranmount"))
			continue;
		if (args->mod_only && !mod_in_list(mod_id, args->mod_only))
			continue;
		snprintf(mod_path, sizeof(mod_path), "%s/%s", UM_MODULES_DIR, mod_id);
		if (stat(mod_path, &st) != 0 || !S_ISDIR(st.st_mode))
			continue;
		snprintf(prop_path, sizeof(prop_path), "%s/module.prop", mod_path);
		if (is_metamodule_prop(prop_path))
			continue;
		if (um_read_prop_value(prop_path, "name", name, sizeof(name)) != 0)
			snprintf(name, sizeof(name), "%s", mod_id);
		if (!realpath(mod_path, ctx.path)) continue;
		ctx.root_len = strlen(ctx.path);

		snprintf(flag_p, sizeof(flag_p), "%s/disable", mod_path);
		int disable = access(flag_p, F_OK) == 0;
		snprintf(flag_p, sizeof(flag_p), "%s/remove", mod_path);
		if (access(flag_p, F_OK) == 0) disable = 1;
		snprintf(flag_p, sizeof(flag_p), "%s/skip_mount", mod_path);
		int skip = access(flag_p, F_OK) == 0;

		enum um_backend_mode cfg_m = um_get_module_mode(mod_id);
		int idx = catalog_add_mod(&cat, mod_id, name, ctx.path, disable, skip, cfg_m);
		if (idx < 0) break;
		um_walk_partitions(&ctx, args->mod_targets);
		if (!ctx.has_injectable && um_vfs_conf_exists(ctx.path))
			ctx.has_injectable = 1;
		cat.mods[idx].has_injectable = ctx.has_injectable;

		if (!ctx.has_injectable) {
			cat.mods[idx].eff_mode = MODE_NONE;
		} else if (disable || skip || cfg_m == MODE_SKIP) {
			cat.mods[idx].eff_mode = MODE_SKIP;
		} else {
			int in_ovl = 0;
			for (int k = 0; k < novl; k++) {
				if (!strcmp(ovl_mods[k], mod_id)) { in_ovl = 1; break; }
			}
			if (in_ovl) {
				cat.mods[idx].eff_mode = MODE_OVERLAY;
				cat.mods[idx].count = um_count_module_injectable(ctx.path);
			} else if (cfg_m == MODE_OVERLAY || (cfg_m == MODE_AUTO && gcfg.default_mode == MODE_OVERLAY)) {
				cat.mods[idx].eff_mode = MODE_OVERLAY;
			} else {
				cat.mods[idx].eff_mode = live_vfs ? MODE_VFS : MODE_OVERLAY;
			}
		}
	}
	closedir(d);

	while (live_vfs && !rc && ws->payload.data_size) {
		char *data = ws->payload.buffer;
		unsigned int pos = 0;
		while (pos < ws->payload.data_size) {
			struct um_rule_hdr *h = (void *)(data + pos);
			pos += sizeof(*h);
			char *v = data + pos; pos += h->v_len;
			char *r = data + pos; pos += h->r_len;
			for (int i = 0; i < cat.nmods; i++) {
				if (h->r_len && path_has_prefix(r, h->r_len, cat.mods[i].root, strlen(cat.mods[i].root))) {
					cat.mods[i].count++;
					break;
				}
				if ((h->flags & UM_FLAG_SYMLINK) && v) {
					/* symlink rules are tracked separately */
				}
			}
		}
		if (ws->payload.arg1 == ~0U) break;
		rc = um_send_payload(&ws->payload);
	}

	printf("{\n  \"mods\": [");
	for (int i = 0; i < cat.nmods; i++) {
		struct um_modinfo *m = &cat.mods[i];
		if (i) printf(",");
		printf("\n    {\"modId\": \"");
		um_json_escape_fp(stdout, m->mod_id, strlen(m->mod_id));
		printf("\", \"realName\": \"");
		um_json_escape_fp(stdout, m->name, strlen(m->name));
		printf("\", \"disable\": %s, \"skipMount\": %s, \"hasInjectable\": %s, "
		       "\"fileCount\": %d, \"configuredMode\": \"%s\", \"effectiveMode\": \"%s\"}",
		       m->disable ? "true" : "false",
		       m->skip ? "true" : "false",
		       m->has_injectable ? "true" : "false",
		       m->count,
		       um_mode_name(m->cfg_mode),
		       um_mode_name(m->eff_mode));
	}
	printf("\n  ]\n}\n");
	catalog_free(&cat);
	return 0;
}

static int collect_active_modules(struct um_global_cfg *gcfg, int vfs_ready,
				  const char *vfs_cand[], int *nvfs,
				  const char *ovl_cand[], int *novl)
{
	DIR *d = opendir(UM_MODULES_DIR);
	struct dirent *e;

	*nvfs = 0;
	*novl = 0;
	if (!d)
		return 1;

	while ((e = readdir(d))) {
		char mod_path[PATH_MAX], prop_path[PATH_MAX], flag_p[PATH_MAX];
		struct um_walk probe = {0};
		struct stat st;

		if (e->d_name[0] == '.' || !strcmp(e->d_name, "nomount") ||
		    !strcmp(e->d_name, "uranmount"))
			continue;
		snprintf(mod_path, sizeof(mod_path), "%s/%s", UM_MODULES_DIR, e->d_name);
		if (stat(mod_path, &st) != 0 || !S_ISDIR(st.st_mode))
			continue;
		snprintf(prop_path, sizeof(prop_path), "%s/module.prop", mod_path);
		if (is_metamodule_prop(prop_path))
			continue;

		snprintf(flag_p, sizeof(flag_p), "%s/disable", mod_path);
		if (access(flag_p, F_OK) == 0) continue;
		snprintf(flag_p, sizeof(flag_p), "%s/remove", mod_path);
		if (access(flag_p, F_OK) == 0) continue;
		snprintf(flag_p, sizeof(flag_p), "%s/skip_mount", mod_path);
		if (access(flag_p, F_OK) == 0) continue;

		enum um_backend_mode cfg_m = um_get_module_mode(e->d_name);
		if (cfg_m == MODE_SKIP)
			continue;

		if (!realpath(mod_path, probe.path))
			continue;
		probe.root_len = strlen(probe.path);
		um_walk_partitions(&probe, NULL);
		if (!probe.has_injectable && !um_vfs_conf_exists(probe.path))
			continue;

		enum um_backend_mode eff = (cfg_m == MODE_AUTO)
			? (gcfg->default_mode == MODE_OVERLAY ? MODE_OVERLAY : MODE_VFS)
			: cfg_m;

		if (eff == MODE_VFS && vfs_ready) {
			if (*nvfs < 128) vfs_cand[(*nvfs)++] = strdup(e->d_name);
		} else {
			if (*novl < 128) ovl_cand[(*novl)++] = strdup(e->d_name);
		}
	}
	closedir(d);
	return 0;
}

static int cmd_mount_all(struct um_workspace *ws)
{
	struct um_global_cfg gcfg;
	const char *vfs_cand[128], *vfs_ids[128];
	const char *ovl_ids[128];
	int vfs_cand_cnt = 0, vfs_cnt = 0, ovl_cnt = 0;
	int vfs_ready = 0;
	const char *fallback_reason = "";
	int err = 0;

	um_load_global_cfg(&gcfg);

	ws->payload.magic = UM_MAGIC_SIG;
	ws->payload.cmd = UM_CMD_GET_VERSION;
	if (um_send_payload(&ws->payload) == 0) {
		if (access(UM_VFS_GUARD_FILE, F_OK) == 0) {
			unlink(UM_VFS_GUARD_FILE);
			vfs_ready = 0;
			fallback_reason = "VFS boot guard active (auto-fallback to OverlayFS)";
			fprintf(stderr, "uranmount: previous VFS boot guard detected, falling back to OverlayFS\n");
		} else {
			vfs_ready = 1;
			ws->payload.cmd = UM_CMD_SELINUX_MODE;
			ws->payload.arg1 = (um_u32)gcfg.selinux_fallback;
			um_send_payload(&ws->payload);
		}
	} else {
		fallback_reason = "VFS LKM unavailable";
	}

	if (collect_active_modules(&gcfg, vfs_ready, vfs_cand, &vfs_cand_cnt, ovl_ids, &ovl_cnt) != 0)
		return 1;

	if (vfs_cand_cnt > 0) {
		um_mkdir_p(UM_DATA_DIR, 0755);
		int gfd = open(UM_VFS_GUARD_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (gfd >= 0) close(gfd);
	}
	for (int i = 0; i < vfs_cand_cnt; i++) {
		char mod_path[PATH_MAX];
		snprintf(mod_path, sizeof(mod_path), "%s/%s", UM_MODULES_DIR, vfs_cand[i]);
		if (um_load_module_vfs(mod_path, NULL) == 0) {
			vfs_ids[vfs_cnt++] = vfs_cand[i];
		} else {
			if (ovl_cnt < 128) ovl_ids[ovl_cnt++] = vfs_cand[i];
			else free((void *)vfs_cand[i]);
			if (!fallback_reason[0]) fallback_reason = "VFS load fallback on module";
		}
	}
	unlink(UM_VFS_GUARD_FILE);

	if (um_overlay_mount_modules(ovl_ids, ovl_cnt, vfs_ids, vfs_cnt,
				     vfs_ready, fallback_reason) != 0)
		err = 1;

	for (int i = 0; i < vfs_cnt; i++) free((void *)vfs_ids[i]);
	for (int i = 0; i < ovl_cnt; i++) free((void *)ovl_ids[i]);
	return err;
}

static int cmd_status(struct um_workspace *ws, int is_json)
{
	struct um_stats st = {0};
	struct um_global_cfg cfg;
	int vfs_ready = 0;
	char ver[128] = "unavailable";
	int susfs_hidden = 0;
	int susfs_present = (access("/proc/susfs_hide_modules", F_OK) == 0 ||
			     access("/proc/susfs_path", F_OK) == 0);

	um_load_global_cfg(&cfg);
	ws->payload.magic = UM_MAGIC_SIG;
	ws->payload.cmd = UM_CMD_GET_VERSION;
	if (um_send_payload(&ws->payload) == 0) {
		vfs_ready = 1;
		size_t l = ws->payload.data_size;
		if (l >= sizeof(ver)) l = sizeof(ver) - 1;
		memcpy(ver, ws->payload.buffer, l);
		ver[l] = '\0';

		ws->payload.cmd = UM_CMD_GET_STATS;
		if (um_send_payload(&ws->payload) == 0 && ws->payload.data_size >= sizeof(st))
			memcpy(&st, ws->payload.buffer, sizeof(st));
	}

	if (access("/proc/susfs_hide_modules", F_OK) == 0 && cfg.susfs_hide) {
		FILE *fp = fopen("/proc/modules", "r");
		if (fp) {
			char line[256];
			int found = 0;
			while (fgets(line, sizeof(line), fp)) {
				if (!strncmp(line, "uranmount ", 10)) { found = 1; break; }
			}
			fclose(fp);
			if (!found && vfs_ready) susfs_hidden = 1;
		}
	}

	char ovl_mods[128][256];
	char ovl_storage[32], fb_reason[256];
	unsigned long long rt_img_bytes = 0;
	int nvfs = 0, novl = 0, rt_vfs = 0;
	struct stat img_st;
	int img_exists = (stat(UM_OVL_IMG_PATH, &img_st) == 0);
	unsigned long long disk_img_bytes = img_exists ? (unsigned long long)img_st.st_size : 0;

	um_read_runtime_info(&rt_vfs, &nvfs, ovl_mods, &novl, ovl_storage, sizeof(ovl_storage),
			     &rt_img_bytes, fb_reason, sizeof(fb_reason));

	if (is_json) {
		printf("{\n"
		       "  \"vfs_ready\": %s,\n"
		       "  \"driver_version\": \"%s\",\n"
		       "  \"default_mode\": \"%s\",\n"
		       "  \"selinux_fallback\": %u,\n"
		       "  \"susfs_present\": %s,\n"
		       "  \"susfs_hide\": %d,\n"
		       "  \"susfs_hidden\": %s,\n"
		       "  \"nomount_alias\": %s,\n"
		       "  \"block_isolated\": %s,\n"
		       "  \"rules_count\": %u,\n"
		       "  \"opaque_count\": %u,\n"
		       "  \"whiteout_count\": %u,\n"
		       "  \"symlink_count\": %u,\n"
		       "  \"uid_count\": %u,\n"
		       "  \"lookup_hits\": %llu,\n"
		       "  \"open_hits\": %llu,\n"
		       "  \"selinux_fallbacks\": %llu,\n"
		       "  \"vfs_module_count\": %d,\n"
		       "  \"overlay_module_count\": %d,\n"
		       "  \"overlay_storage\": \"%s\",\n"
		       "  \"overlay_img_exists\": %s,\n"
		       "  \"overlay_img_bytes\": %llu,\n"
		       "  \"fallback_reason\": \"",
		       vfs_ready ? "true" : "false", ver, um_mode_name(cfg.default_mode),
		       vfs_ready ? st.selinux_mode : (unsigned int)cfg.selinux_fallback,
		       susfs_present ? "true" : "false",
		       cfg.susfs_hide, susfs_hidden ? "true" : "false",
		       st.nomount_alias ? "true" : "false",
		       st.block_isolated ? "true" : "false",
		       st.rules_count, st.opaque_count, st.whiteout_count,
		       st.symlink_count, st.uid_count,
		       (unsigned long long)st.lookup_hits,
		       (unsigned long long)st.open_hits,
		       (unsigned long long)st.selinux_fallbacks,
		       nvfs, novl, ovl_storage,
		       img_exists ? "true" : "false",
		       rt_img_bytes ? rt_img_bytes : disk_img_bytes);
		um_json_escape_fp(stdout, fb_reason, strlen(fb_reason));
		printf("\"\n}\n");
	} else {
		printf("UranMount Status\n"
		       "  VFS Driver:   %s (%s, %d mod(s))\n"
		       "  NoMount IPC:  %s\n"
		       "  SusFS Hidden: %s\n"
		       "  Rules:        %u (opaque=%u whiteout=%u symlink=%u)\n"
		       "  UIDs Blocked: %u (isolated=%s)\n"
		       "  Hits:         lookup=%llu open=%llu selinux_fallback=%llu\n"
		       "  OverlayFS:    %d module(s) (%s, %llu bytes)\n",
		       vfs_ready ? "active" : "fallback", ver, nvfs,
		       st.nomount_alias ? "yes" : "no",
		       susfs_hidden ? "yes" : "no",
		       st.rules_count, st.opaque_count, st.whiteout_count, st.symlink_count,
		       st.uid_count, st.block_isolated ? "on" : "off",
		       (unsigned long long)st.lookup_hits,
		       (unsigned long long)st.open_hits,
		       (unsigned long long)st.selinux_fallbacks,
		       novl, ovl_storage,
		       rt_img_bytes ? rt_img_bytes : disk_img_bytes);
	}
	return 0;
}

static int cmd_img(struct um_workspace *ws, struct um_args *args)
{
	const char *sub = args->extra1 ? args->extra1 : "status";
	struct um_global_cfg gcfg;
	const char *vfs_ids[128], *ovl_ids[128];
	int vfs_cnt = 0, ovl_cnt = 0, vfs_ready = 0;

	if (!strcmp(sub, "rebuild")) {
		uint64_t new_bytes = 0;
		um_load_global_cfg(&gcfg);
		ws->payload.magic = UM_MAGIC_SIG;
		ws->payload.cmd = UM_CMD_GET_VERSION;
		vfs_ready = (um_send_payload(&ws->payload) == 0);
		if (collect_active_modules(&gcfg, vfs_ready, vfs_ids, &vfs_cnt, ovl_ids, &ovl_cnt) != 0)
			return 1;
		int rc = um_overlay_rebuild_img_for_modules(ovl_ids, ovl_cnt, vfs_ids, vfs_cnt,
							    vfs_ready, "", &new_bytes);
		for (int i = 0; i < vfs_cnt; i++) free((void *)vfs_ids[i]);
		for (int i = 0; i < ovl_cnt; i++) free((void *)ovl_ids[i]);
		if (args->is_json) {
			printf("{\"rebuilt\": %s, \"modules\": %d, \"img_bytes\": %llu}\n",
			       rc == 0 ? "true" : "false", ovl_cnt, (unsigned long long)new_bytes);
		} else if (rc == 0) {
			printf("modules.img rebuilt (%d module(s), %llu bytes)\n",
			       ovl_cnt, (unsigned long long)new_bytes);
		} else {
			fprintf(stderr, "uranmount: failed to rebuild modules.img (%d)\n", rc);
		}
		return rc != 0;
	}

	struct stat img_st;
	int exists = (stat(UM_OVL_IMG_PATH, &img_st) == 0);
	unsigned long long disk_bytes = exists ? (unsigned long long)img_st.st_size : 0;
	unsigned long long used_bytes = exists ? (unsigned long long)img_st.st_blocks * 512ULL : 0;
	char ovl_storage[32];
	int novl = 0, rt_vfs = 0;
	um_read_runtime_info(&rt_vfs, NULL, NULL, &novl, ovl_storage, sizeof(ovl_storage), NULL, NULL, 0);

	if (args->is_json) {
		printf("{\"exists\": %s, \"path\": \"%s\", \"img_bytes\": %llu, \"actual_bytes\": %llu, "
		       "\"overlay_storage\": \"%s\", \"overlay_module_count\": %d}\n",
		       exists ? "true" : "false", UM_OVL_IMG_PATH, disk_bytes, used_bytes,
		       ovl_storage, novl);
	} else {
		printf("OverlayFS Image: %s (%s, %llu bytes, sparse=%llu, storage=%s, mods=%d)\n",
		       UM_OVL_IMG_PATH, exists ? "present" : "missing",
		       disk_bytes, used_bytes, ovl_storage, novl);
	}
	return 0;
}

/* --- Argument Parser & Main --- */

static void parse_arguments(int argc, char **argv, struct um_args *args)
{
	memset(args, 0, sizeof(*args));
	args->data_start_idx = 2;
	if (argc < 2) return;

	const char *c1 = argv[1];
	if (!strcmp(c1, "rule") && argc >= 3) {
		const char *c2 = argv[2];
		if (!strcmp(c2, "add")) args->action = ACTION_RULE_ADD;
		else if (!strcmp(c2, "del")) args->action = ACTION_RULE_DEL;
		else if (!strcmp(c2, "list")) args->action = ACTION_RULE_LIST;
		else if (!strcmp(c2, "clear")) args->action = ACTION_RULE_CLEAR;
		args->data_start_idx = 3;
	} else if (!strcmp(c1, "uid") && argc >= 3) {
		const char *c2 = argv[2];
		if (!strcmp(c2, "add")) args->action = ACTION_UID_ADD;
		else if (!strcmp(c2, "del")) args->action = ACTION_UID_DEL;
		else if (!strcmp(c2, "list")) args->action = ACTION_UID_LIST;
		else if (!strcmp(c2, "clear")) args->action = ACTION_UID_CLEAR;
		else if (!strcmp(c2, "block_isolated")) args->action = ACTION_BLOCK_ISOLATED_UIDS;
		args->data_start_idx = 3;
	} else if (!strcmp(c1, "clear")) {
		if (argc >= 3 && !strcmp(argv[2], "rules")) args->action = ACTION_RULE_CLEAR;
		else if (argc >= 3 && !strcmp(argv[2], "uid")) args->action = ACTION_UID_CLEAR;
		else args->action = ACTION_CLEAR_ALL;
		args->data_start_idx = argc >= 3 ? 3 : 2;
	} else if (!strcmp(c1, "module") && argc >= 3) {
		const char *c2 = argv[2];
		if (!strcmp(c2, "load")) args->action = ACTION_MODULE_LOAD;
		else if (!strcmp(c2, "unload")) args->action = ACTION_MODULE_UNLOAD;
		else if (!strcmp(c2, "list")) args->action = ACTION_MODULE_LIST;
		else if (!strcmp(c2, "mode")) args->action = ACTION_MODULE_MODE;
		else if (!strcmp(c2, "reload")) args->action = ACTION_MODULE_RELOAD;
		args->data_start_idx = 3;
		for (int i = 3; i < argc; i++) {
			const char *a = argv[i];
			if (!strncmp(a, "--targets=", 10)) args->mod_targets = a + 10;
			else if (!strncmp(a, "--only=", 7)) args->mod_only = a + 7;
			else if (!strcmp(a, "--json")) args->is_json = 1;
			else if (!args->mod_path) args->mod_path = a;
			else if (!args->extra1) args->extra1 = a;
		}
	} else if (!strcmp(c1, "mount-all")) {
		args->action = ACTION_MOUNT_ALL;
	} else if (!strcmp(c1, "img")) {
		args->action = ACTION_IMG;
		for (int i = 2; i < argc; i++) {
			if (!strcmp(argv[i], "--json") || !strcmp(argv[i], "json")) args->is_json = 1;
			else if (!args->extra1) args->extra1 = argv[i];
		}
	} else if (!strcmp(c1, "status")) {
		args->action = ACTION_STATUS;
		for (int i = 2; i < argc; i++)
			if (!strcmp(argv[i], "--json") || !strcmp(argv[i], "json")) args->is_json = 1;
	} else if (!strcmp(c1, "selinux")) {
		args->action = ACTION_SELINUX;
		args->extra1 = argc >= 3 ? argv[2] : "status";
	} else if (!strcmp(c1, "config") && argc >= 4) {
		args->action = ACTION_CONFIG;
		args->extra1 = argv[2];
		args->extra2 = argc >= 5 ? argv[4] : NULL;
		args->mod_path = argv[3]; /* key */
	} else if (!strcmp(c1, "add") || !strcmp(c1, "a")) {
		args->action = ACTION_RULE_ADD;
	} else if (!strcmp(c1, "w") || !strcmp(c1, "whiteout")) {
		args->action = ACTION_RULE_ADD;
		args->is_whiteout = 1;
	} else if (!strcmp(c1, "del") || !strcmp(c1, "d")) {
		args->action = ACTION_RULE_DEL;
	} else if (!strcmp(c1, "block") || !strcmp(c1, "b")) {
		args->action = ACTION_UID_ADD;
	} else if (!strcmp(c1, "unblock") || !strcmp(c1, "u")) {
		args->action = ACTION_UID_DEL;
	} else if (!strcmp(c1, "list") || !strcmp(c1, "l")) {
		if (argc >= 3 && !strcmp(argv[2], "uid")) {
			args->action = ACTION_UID_LIST;
			args->data_start_idx = 3;
		} else {
			args->action = ACTION_RULE_LIST;
		}
	} else if (!strcmp(c1, "version") || !strcmp(c1, "v") || !strcmp(c1, "-v")) {
		args->action = ACTION_VERSION;
	} else if (!strcmp(c1, "--help") || !strcmp(c1, "-h") || !strcmp(c1, "help")) {
		args->extra1 = "help";
	}
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--try-lock")) {
		if (!flock(STDIN_FILENO, LOCK_EX | LOCK_NB)) return 0;
		return errno == EWOULDBLOCK ? 1 : 2;
	}

	struct um_workspace *ws = um_alloc_workspace();
	struct um_args args;
	int exit_code = 1;

	if (!ws) return 1;
	struct um_payload *payload = &ws->payload;
	payload->magic = UM_MAGIC_SIG;
	parse_arguments(argc, argv, &args);

	if (args.action == ACTION_MOUNT_ALL) {
		exit_code = cmd_mount_all(ws);
		goto done;
	}
	if (args.action == ACTION_IMG) {
		exit_code = cmd_img(ws, &args);
		goto done;
	}
	if (args.action == ACTION_STATUS) {
		exit_code = cmd_status(ws, args.is_json);
		goto done;
	}
	if (args.action == ACTION_MODULE_LIST) {
		exit_code = cmd_module_list(ws, &args);
		goto done;
	}
	if (args.action == ACTION_MODULE_LOAD || args.action == ACTION_MODULE_UNLOAD) {
		int is_load = (args.action == ACTION_MODULE_LOAD);
		int rc = is_load ? um_load_module_vfs(args.mod_path, args.mod_targets)
				 : um_unload_module_vfs(args.mod_path, args.mod_targets);
		fprintf(stderr, "%s=%d\n", is_load ? "nm_load_status" : "nm_unload_status", rc ? 1 : 0);
		exit_code = rc != 0;
		goto done;
	}
	if (args.action == ACTION_MODULE_MODE) {
		if (!args.mod_path) goto done;
		if (!args.extra1) {
			printf("%s\n", um_mode_name(um_get_module_mode(args.mod_path)));
			exit_code = 0;
		} else {
			exit_code = um_set_module_mode(args.mod_path, args.extra1) != 0;
		}
		goto done;
	}
	if (args.action == ACTION_MODULE_RELOAD) {
		char mpath[PATH_MAX], flag[PATH_MAX];
		if (!args.mod_path) goto done;
		snprintf(mpath, sizeof(mpath), "%s/%s", UM_MODULES_DIR, args.mod_path);
		um_unload_module_vfs(mpath, NULL);
		snprintf(flag, sizeof(flag), "%s/disable", mpath);
		int disabled = (access(flag, F_OK) == 0);
		snprintf(flag, sizeof(flag), "%s/skip_mount", mpath);
		if (access(flag, F_OK) == 0) disabled = 1;
		enum um_backend_mode m = um_get_module_mode(args.mod_path);
		if (disabled || m == MODE_SKIP || m == MODE_OVERLAY) {
			exit_code = 0;
			goto done;
		}
		exit_code = um_load_module_vfs(mpath, NULL) != 0;
		goto done;
	}
	if (args.action == ACTION_SELINUX) {
		payload->cmd = UM_CMD_SELINUX_MODE;
		if (!strcmp(args.extra1, "on") || !strcmp(args.extra1, "1")) {
			payload->arg1 = 1;
			um_set_config_kv("selinux_fallback", "1");
		} else if (!strcmp(args.extra1, "off") || !strcmp(args.extra1, "0")) {
			payload->arg1 = 0;
			um_set_config_kv("selinux_fallback", "0");
		} else {
			payload->arg1 = 2;
		}
		if (um_send_payload(payload) == 0) {
			print_strn(payload->buffer, payload->data_size);
			exit_code = 0;
		}
		goto done;
	}
	if (args.action == ACTION_CONFIG) {
		if (!strcmp(args.extra1, "get")) {
			char v[128];
			if (um_read_prop_value(UM_CONFIG_FILE, args.mod_path, v, sizeof(v)) == 0) {
				printf("%s\n", v);
				exit_code = 0;
			}
		} else if (!strcmp(args.extra1, "set") && args.extra2) {
			exit_code = um_set_config_kv(args.mod_path, args.extra2) != 0;
		}
		goto done;
	}

	/* Collect positional arguments & flags for rule/uid commands */
	char *pos_args[64];
	int p_count = 0, needs_cwd = 0;
	for (int i = args.data_start_idx; i < argc && p_count < 64; i++) {
		if (argv[i][0] == '/') {
			pos_args[p_count++] = argv[i];
		} else if (!strcmp(argv[i], "--uid")) {
			unsigned int uid = 0;
			if (i + 1 >= argc || parse_uid_val(argv[++i], &uid)) goto done;
			args.target_uid = uid;
			args.target_uid_end = uid;
		} else if (!strcmp(argv[i], "--uid-range")) {
			const char *s = i + 1 < argc ? argv[++i] : "";
			if (!strcmp(s, "all")) {
				args.target_uid = 0;
				args.target_uid_end = 0xFFFFFFFFU;
			} else if (parse_uid_range(s, &args.target_uid, &args.target_uid_end)) {
				goto done;
			}
		} else if (!strcmp(argv[i], "--uid-excluded")) {
			if (i + 1 >= argc || parse_uid_range(argv[++i], &args.deny_start, &args.deny_end))
				goto done;
		} else if (!strcmp(argv[i], "--json") || !strcmp(argv[i], "json")) {
			args.is_json = 1;
		} else if (!strcmp(argv[i], "--whiteout")) {
			args.is_whiteout = 1;
		} else if (!strcmp(argv[i], "--opaque")) {
			args.is_opaque = 1;
		} else if (!strcmp(argv[i], "--symlink")) {
			args.is_symlink = 1;
		} else {
			needs_cwd = 1;
			pos_args[p_count++] = argv[i];
		}
	}

	switch (args.action) {
	case ACTION_RULE_ADD:
	case ACTION_RULE_DEL: {
		if (args.deny_start || args.deny_end) {
			if (!args.deny_start || !args.deny_end ||
			    args.deny_start < args.target_uid || args.deny_end > args.target_uid_end)
				goto done;
		}
		int step = (args.action == ACTION_RULE_ADD && !args.is_whiteout) ? 2 : 1;
		if (!p_count) { exit_code = 0; goto done; }
		if (p_count % step) goto done;
		const char *cwd = "/";
		if (needs_cwd && !(cwd = getcwd(ws->cwd, sizeof(ws->cwd)))) cwd = "/";
		payload->cmd = (args.action == ACTION_RULE_DEL) ? UM_CMD_DEL_RULE : UM_CMD_ADD_RULE;
		payload->arg1 = 0;
		payload->data_size = 0;
		unsigned int flags = (args.is_whiteout ? UM_FLAG_WHITEOUT : 0) |
				     (args.is_opaque ? UM_FLAG_OPAQUE : 0) |
				     (args.is_symlink ? UM_FLAG_SYMLINK : 0);
		exit_code = 0;
		for (int i = 0; i + step - 1 < p_count; i += step) {
			int rc = um_queue_rule(payload, &args, flags, cwd,
					       pos_args[i], step == 2 ? pos_args[i + 1] : NULL);
			if (rc < 0) exit_code = 1;
		}
		if (um_flush_rules(payload) < 0) exit_code = 1;
		break;
	}
	case ACTION_UID_ADD:
	case ACTION_UID_DEL:
		if (p_count < 1) goto done;
		payload->cmd = (args.action == ACTION_UID_ADD) ? UM_CMD_ADD_UID : UM_CMD_DEL_UID;
		exit_code = 0;
		for (int i = 0; i < p_count; i++) {
			unsigned int uid = 0;
			if (parse_uid_val(pos_args[i], &uid)) { exit_code = 1; goto done; }
			payload->target_uid = uid;
			if (um_send_payload(payload) < 0) exit_code = 1;
		}
		break;
	case ACTION_BLOCK_ISOLATED_UIDS:
		if (p_count == 0) {
			payload->cmd = UM_CMD_GET_ISOLATED_STATE;
			if (um_send_payload(payload) == 0 && payload->data_size > 0) {
				print_strn(payload->buffer, payload->data_size);
				exit_code = 0;
			}
		} else {
			payload->cmd = UM_CMD_BLOCK_ISOLATED_UIDS;
			if (!strcmp(pos_args[0], "on") || !strcmp(pos_args[0], "1")) payload->arg1 = 1;
			else if (!strcmp(pos_args[0], "off") || !strcmp(pos_args[0], "0")) payload->arg1 = 0;
			else goto done;
			exit_code = (um_send_payload(payload) < 0);
		}
		break;
	case ACTION_CLEAR_ALL:
		payload->cmd = UM_CMD_CLEAR_ALL;
		exit_code = (um_send_payload(payload) < 0);
		break;
	case ACTION_RULE_CLEAR:
		payload->cmd = UM_CMD_CLEAR_RULES;
		exit_code = (um_send_payload(payload) < 0);
		break;
	case ACTION_UID_CLEAR:
		payload->cmd = UM_CMD_CLEAR_UIDS;
		exit_code = (um_send_payload(payload) < 0);
		break;
	case ACTION_VERSION:
		payload->cmd = UM_CMD_GET_VERSION;
		if (um_send_payload(payload) == 0) {
			payload->buffer[payload->data_size++] = '\n';
			print_strn(payload->buffer, payload->data_size);
			exit_code = 0;
		}
		break;
	case ACTION_RULE_LIST:
	case ACTION_UID_LIST: {
		int is_uids = (args.action == ACTION_UID_LIST);
		int first = 1;
		if (is_uids) args.is_json = 1;
		if (args.is_json) printf("[\n");
		payload->cmd = is_uids ? UM_CMD_GET_UIDS : UM_CMD_GET_LIST;
		payload->arg1 = 0;
		do {
			exit_code = (um_send_payload(payload) < 0);
			if (exit_code || payload->data_size == 0) break;
			char *data = payload->buffer;
			unsigned int pos = 0;
			while (pos < payload->data_size) {
				if (is_uids) {
					unsigned int uid;
					memcpy(&uid, data + pos, 4);
					pos += 4;
					if (!first) printf(",\n");
					printf("  %u", uid);
					first = 0;
				} else {
					struct um_rule_hdr h;
					memcpy(&h, data + pos, sizeof(h));
					pos += sizeof(h);
					char *v = data + pos; pos += h.v_len;
					char *r = data + pos; pos += h.r_len;
					int is_wh = !!(h.flags & UM_FLAG_WHITEOUT);
					int is_vd = !!(h.flags & UM_FLAG_VIRTUAL_DIR);
					int is_op = !!(h.flags & UM_FLAG_OPAQUE);
					int is_sy = !!(h.flags & UM_FLAG_SYMLINK);
					if (args.is_json) {
						if (!first) printf(",\n");
						first = 0;
						printf("  {\n    \"virtual\": \"");
						um_json_escape_fp(stdout, v, h.v_len);
						printf("\"");
						if (is_wh) printf(",\n    \"whiteout\": true");
						else if (is_vd) printf(",\n    \"virtual_dir\": true");
						else {
							printf(",\n    \"real\": \"");
							um_json_escape_fp(stdout, r, h.r_len);
							printf("\"");
							if (is_op) printf(",\n    \"opaque\": true");
							if (is_sy) printf(",\n    \"symlink\": true");
						}
						if (h.uid || h.uid_end) {
							printf(",\n    \"uid\": %u,\n    \"uid_end\": %u",
							       h.uid, h.uid_end);
						}
						printf("\n  }");
					} else {
						printf("%.*s", (int)h.v_len, v);
						if (is_wh) printf(" (whiteout)");
						else if (is_vd) printf(" (virtual dir)");
						else {
							printf(" -> %.*s", (int)h.r_len, r);
							if (is_op) printf(" (opaque)");
							if (is_sy) printf(" (symlink)");
						}
						if (h.uid || h.uid_end) {
							if (h.uid == h.uid_end) printf(" [UID: %u]", h.uid);
							else printf(" [UID: %u-%u]", h.uid, h.uid_end);
						}
						printf("\n");
					}
				}
			}
		} while (payload->arg1 != ~0U);
		if (args.is_json) printf("\n]\n");
		break;
	}
	default:
		if (args.extra1 && !strcmp(args.extra1, "help"))
			exit_code = 0;
		print_literal(
			"UranMount CLI (uranmount / nm compat)\n"
			"  version | status [--json] | mount-all\n"
			"  img [status|rebuild] [--json]\n"
			"  rule add [--whiteout|--opaque|--symlink] [--uid ...] <vpath> [<rpath>]\n"
			"  rule del <vpath> | rule list [--json] | rule clear\n"
			"  module load|unload <path> | module list | module mode <id> [auto|vfs|overlay|skip] | module reload <id>\n"
			"  uid add|del|list|clear | uid block_isolated [on|off]\n"
			"  selinux [on|off|status] | config get|set <key> [<val>]\n"
		);
		break;
	}

done:
	free(ws);
	return exit_code;
}
