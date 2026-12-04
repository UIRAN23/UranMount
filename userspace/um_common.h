/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _UM_COMMON_H
#define _UM_COMMON_H

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/loop.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "../kernel/uranmount_uapi.h"

#ifndef SYS_add_key
#define SYS_add_key 217
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#ifndef NAME_MAX
#define NAME_MAX 255
#endif

#define UM_MODULES_DIR  "/data/adb/modules"
#define UM_DATA_DIR     "/data/adb/uranmount"
#define UM_CONFIG_FILE  "/data/adb/uranmount/config.prop"
#define UM_RUNTIME_FILE "/data/adb/uranmount/runtime.json"
#define UM_VFS_GUARD_FILE "/data/adb/uranmount/.vfs_guard"
#define UM_OVL_IMG_PATH "/data/adb/uranmount/modules.img"
#define UM_OVL_SIG_PATH "/data/adb/uranmount/modules.img.sig"
#define UM_OVL_IMG_MNT  "/dev/.uranmount_img"
#define UM_OVL_STAGE_ROOT "/dev/.uranmount_ovl"

enum um_cli_action {
	ACTION_NONE = 0,
	ACTION_RULE_ADD,
	ACTION_RULE_DEL,
	ACTION_RULE_LIST,
	ACTION_RULE_CLEAR,
	ACTION_UID_ADD,
	ACTION_UID_DEL,
	ACTION_UID_LIST,
	ACTION_UID_CLEAR,
	ACTION_CLEAR_ALL,
	ACTION_VERSION,
	ACTION_BLOCK_ISOLATED_UIDS,
	ACTION_MODULE_LOAD,
	ACTION_MODULE_UNLOAD,
	ACTION_MODULE_LIST,
	ACTION_MODULE_MODE,
	ACTION_MODULE_RELOAD,
	ACTION_MOUNT_ALL,
	ACTION_STATUS,
	ACTION_SELINUX,
	ACTION_CONFIG,
	ACTION_IMG,
};

enum um_backend_mode {
	MODE_AUTO = 0,
	MODE_VFS,
	MODE_OVERLAY,
	MODE_SKIP,
	MODE_NONE,
};

struct um_args {
	enum um_cli_action action;
	int data_start_idx;
	int is_json;
	int is_whiteout;
	int is_opaque;
	int is_symlink;
	unsigned int target_uid;
	unsigned int target_uid_end;
	unsigned int deny_start;
	unsigned int deny_end;
	const char *mod_path;
	const char *mod_targets;
	const char *mod_only;
	const char *extra1;
	const char *extra2;
};

struct um_workspace {
	struct um_payload payload;
	char cwd[PATH_MAX];
} __attribute__((aligned(4096)));

_Static_assert(sizeof(struct um_payload) == 4096, "um_payload must be one page");

static inline struct um_workspace *um_alloc_workspace(void)
{
	void *p = NULL;
	if (posix_memalign(&p, 16384, sizeof(struct um_workspace)) != 0 || !p)
		return NULL;
	memset(p, 0, sizeof(struct um_workspace));
	return (struct um_workspace *)p;
}

struct um_mapping {
	char *vpath;
	char *real;
	int dir;
};

struct um_modinfo {
	char *mod_id;
	char *name;
	char *root;
	int disable;
	int skip;
	int has_injectable;
	int count;
	enum um_backend_mode cfg_mode;
	enum um_backend_mode eff_mode;
	int first_map;
	int nmaps;
};

struct um_catalog {
	struct um_modinfo *mods;
	int nmods, mods_cap;
	struct um_mapping *maps;
	int nmaps, maps_cap;
};

struct um_ancestor {
	const struct um_ancestor *parent;
	dev_t dev;
	ino_t ino;
};

struct um_walk {
	struct um_payload *payload;
	struct um_catalog *catalog;
	int module_index;
	size_t root_len;
	int has_injectable;
	int entry_count;
	int error;
	char path[PATH_MAX];
};

struct um_global_cfg {
	enum um_backend_mode default_mode;
	int selinux_fallback;
	int susfs_hide;
};

/* Core IPC & utility helpers (in uranmount_cli.c) */
int um_send_payload(struct um_payload *payload);
int um_flush_rules(struct um_payload *p);
int um_queue_rule(struct um_payload *p, const struct um_args *args, unsigned int flags,
		  const char *cwd, const char *vpath, const char *rpath);
int um_resolve_path(char *base, char *end, const char *cwd, const char *rel, int lexical);
void um_json_escape_fp(FILE *fp, const char *s, size_t len);
int um_read_prop_value(const char *prop_path, const char *key, char *out, size_t out_sz);
int um_mkdir_p(const char *path, mode_t mode);
int um_is_separate_system_partition(const char *name);
int um_dir_has_injectable_entry(const char *dir);

/* Config helpers */
void um_load_global_cfg(struct um_global_cfg *cfg);
enum um_backend_mode um_get_module_mode(const char *mod_id);
int um_set_module_mode(const char *mod_id, const char *mode_str);
int um_set_config_kv(const char *key, const char *val);
const char *um_mode_name(enum um_backend_mode m);

/* Partition & module helpers */
int um_collect_partitions(char parts[][64], int max_parts, const char *override_targets);
int um_check_module_partition(const char *mod_path, const char *part_name);
int um_walk_partitions(struct um_walk *ctx, const char *override_targets);
int um_count_module_injectable(const char *mod_path);
int um_load_module_vfs(const char *mod_path, const char *targets);
int um_unload_module_vfs(const char *mod_path, const char *targets);

/* vfs_conf.c */
int um_vfs_conf_exists(const char *mod_path);
int um_vfs_conf_count_entries(const char *mod_path);
int um_vfs_conf_apply(struct um_payload *payload, const char *mod_path, int is_load);
int um_vfs_conf_stage_to_dir(const char *mod_path, const char *img_mod_root,
			     uint64_t *bytes_out, uint64_t *entries_out,
			     uint64_t *sig_hash);

/* overlay_engine.c */
int um_overlay_copy_with_meta(const char *src, const char *dst, const struct stat *st,
			      const char *stock_vpath);
void um_overlay_apply_selinux_ctx(const char *dst, const char *src, const char *stock_vpath);
int um_overlay_mount_modules(const char *mod_ids[], int mod_count,
			     const char *vfs_ids[], int vfs_count,
			     int vfs_ready, const char *fallback_reason);
int um_overlay_rebuild_img_for_modules(const char *mod_ids[], int mod_count,
				       const char *vfs_ids[], int vfs_count,
				       int vfs_ready, const char *fallback_reason,
				       uint64_t *out_img_bytes);
void um_read_runtime_info(int *vfs_ready, int *nvfs,
			  char ovl_mods[][256], int *novl,
			  char *ovl_storage, size_t storage_sz,
			  unsigned long long *img_bytes,
			  char *fallback_reason, size_t fb_sz);

#endif /* _UM_COMMON_H */
