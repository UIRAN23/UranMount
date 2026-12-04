/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _URANMOUNT_CORE_H
#define _URANMOUNT_CORE_H

#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/exportfs.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/highmem.h>
#include <linux/key-type.h>
#include <linux/list.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <linux/xattr.h>

#include "uranmount_uapi.h"

#ifndef URANMOUNT_VERSION
#define URANMOUNT_VERSION "v1.0.0"
#endif

#define URANMOUNT_PROTO_VER "23-uranmount-" URANMOUNT_VERSION

#define UM_CLEAR_UIDS  (1U << 0)
#define UM_CLEAR_RULES (1U << 1)
#define UM_CLEAR_EXIT  (1U << 2)

#define um_info(fmt, ...) pr_info("uranmount: " fmt, ##__VA_ARGS__)
#define um_warn(fmt, ...) pr_warn("uranmount: " fmt, ##__VA_ARGS__)
#define um_err(fmt, ...)  pr_err("uranmount: " fmt, ##__VA_ARGS__)
#define um_debug(fmt, ...) pr_debug("uranmount: " fmt, ##__VA_ARGS__)

#define UM_LEAF_HT_BITS 10
#define UM_UID_BLOOM_WORDS 16

/* --- GKI 5.10..6.18 Compatibility Layer --- */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#define UM_IDMAP_PATH(path) mnt_idmap((path).mnt),
#define UM_IDMAP_ARG struct mnt_idmap *idmap,
#define UM_IDMAP_CALL idmap,
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#define UM_IDMAP_PATH(path) mnt_user_ns((path).mnt),
#define UM_IDMAP_ARG struct user_namespace *mnt_userns,
#define UM_IDMAP_CALL mnt_userns,
#else
#define UM_IDMAP_PATH(path)
#define UM_IDMAP_ARG
#define UM_IDMAP_CALL
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define UM_ACTOR_RET bool
#define UM_ACTOR_CONTINUE true
#else
#define UM_ACTOR_RET int
#define UM_ACTOR_CONTINUE 0
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define um_inode_is_new(inode) (inode_state_read_once(inode) & I_NEW)
#else
#define um_inode_is_new(inode) ((inode)->i_state & I_NEW)
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
#define UM_XATTR_FLAGS_ARG , int flags
#define UM_XATTR_FLAGS_VAL , flags
#define um_vfs_getxattr(d, i, n, b, s) __vfs_getxattr((d), (i), (n), (b), (s), 0)
#else
#define UM_XATTR_FLAGS_ARG
#define UM_XATTR_FLAGS_VAL
#define um_vfs_getxattr(d, i, n, b, s) __vfs_getxattr((d), (i), (n), (b), (s))
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
#define um_lookup_one_len_unlocked(name, dentry, len) \
	lookup_one_unlocked(&nop_mnt_idmap, &(struct qstr)QSTR_INIT((name), (len)), (dentry))
#else
#define um_lookup_one_len_unlocked(name, dentry, len) \
	lookup_one_len_unlocked((name), (dentry), (len))
#endif

#ifndef for_each_alias
#define for_each_alias(dentry, inode) \
	hlist_for_each_entry(dentry, &(inode)->i_dentry, d_u.d_alias)
#endif

#ifndef DCACHE_DONTCACHE
#define DCACHE_DONTCACHE 0
#endif

static inline void um_sync_inode_times(struct inode *v_inode, struct inode *r_inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	v_inode->i_atime_sec = r_inode->i_atime_sec;
	v_inode->i_atime_nsec = r_inode->i_atime_nsec;
	v_inode->i_mtime_sec = r_inode->i_mtime_sec;
	v_inode->i_mtime_nsec = r_inode->i_mtime_nsec;
	v_inode->i_ctime_sec = r_inode->i_ctime_sec;
	v_inode->i_ctime_nsec = r_inode->i_ctime_nsec;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	v_inode->i_atime = r_inode->i_atime;
	v_inode->i_mtime = r_inode->i_mtime;
	inode_set_ctime_to_ts(v_inode, inode_get_ctime(r_inode));
#else
	v_inode->i_atime = r_inode->i_atime;
	v_inode->i_mtime = r_inode->i_mtime;
	v_inode->i_ctime = r_inode->i_ctime;
#endif
}

static inline int um_call_iterate(struct file *file, struct dir_context *ctx,
				  const struct file_operations *fop)
{
	if (fop->iterate_shared)
		return fop->iterate_shared(file, ctx);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	if (fop->iterate)
		return fop->iterate(file, ctx);
#endif
	return -ENOTDIR;
}

static inline const char *um_xattr_match_full(const struct xattr_handler *handler,
					      const char *name)
{
	if (!handler || !name)
		return NULL;
	return xattr_full_name(handler, name);
}

static __always_inline void __um_rcu_unlock(int *g)
{
	(void)g;
	rcu_read_unlock();
}
#define um_rcu_guard() \
	rcu_read_lock(); \
	int __attribute__((cleanup(__um_rcu_unlock), unused)) __UNIQUE_ID(umrcu)

/* --- Core Data Structures --- */

struct um_leaf;
struct um_dir_node;

struct um_uid_array {
	struct rcu_head rcu;
	int count;
	u64 bloom_mask[UM_UID_BLOOM_WORDS];
	uid_t uids[];
};

struct um_dir_ops {
	const struct inode_operations *orig_iop;
	const struct file_operations *orig_fop;
	struct um_dir_node __rcu *dir_node;
	const struct dentry_operations __rcu *orig_dops;

	struct inode_operations fake_iop;
	struct file_operations fake_fop;
	struct dentry_operations fake_dops;
	struct rcu_head rcu;
};

struct um_sop {
	struct super_operations fake_sop; /* MUST stay at offset 0 */
	const struct super_operations *orig_sop;
	const struct xattr_handler **orig_xattr;
	const struct xattr_handler **fake_xattr;
	struct export_operations fake_export_op;
	const struct export_operations *orig_export_op;
	struct super_block *sb;
	struct rcu_head rcu;
	struct list_head list;
};

struct um_xattr_proxy {
	struct xattr_handler fake;
	const struct xattr_handler *orig;
};

struct um_inode_info {
	struct path r_path;
	union {
		struct um_dir_node *dir_node;
		struct um_leaf *leaf;
		const void *node;
	};
	struct file __rcu *r_file;
	char *sym_target;
	u16 sym_len;
	bool is_symlink;
	bool opaque;
	bool backing_child;
	struct rcu_head rcu;
};

struct um_child {
	struct um_leaf *leaf;
	u32 hash;
};

struct um_child_array {
	struct rcu_head rcu;
	int count;
	u16 bucket_slots;
	u32 starts[] __aligned(4);
};

struct um_dir_node {
	struct rcu_head rcu;
	struct um_child_array __rcu *children;
	int readdir_count;
	atomic_t refs;
	struct dentry *pinned_dentry;
	struct um_leaf *owner;
};

struct um_rule {
	struct path r_path;
	char *sym_target;
	u16 sym_len;
	u16 flags;
	unsigned int target_uid;
	unsigned int uid_end;
	unsigned int deny_start;
	unsigned int deny_end;
};

struct um_rule_array {
	struct um_rule_array *next;
	int count;
	int uid_count;
	struct um_rule rules[];
};

struct um_leaf {
	struct path anchor;
	struct um_rule_array __rcu *rules;
	struct um_dir_node *this_dir;
	struct um_dir_node *parent_dir;
	unsigned long v_ino;
	u32 v_hash;
	u16 v_len;
	u16 child_len;
	bool native_file;
	u16 child_hash;
	atomic_t refs;
	union {
		struct hlist_node ht_node;
		struct um_leaf *next;
		struct rcu_head rcu;
	};
	char paths[];
};

struct um_rule_info {
	u16 flags;
	bool backing_child;
	unsigned long v_ino;
	unsigned long key;
	struct path r_path;
	char *sym_target;
	u16 sym_len;
	struct um_dir_node *this_dir;
	struct um_leaf *leaf;
};

#define um_get_child_name(leaf) ((leaf)->paths + (leaf)->v_len - (leaf)->child_len)

/* --- Shared State (defined in uranmount_main.c) --- */
extern struct mutex um_mutex;
extern struct um_uid_array __rcu *um_uids;
extern struct hlist_head um_leaves_ht[1 << UM_LEAF_HT_BITS];
extern struct list_head um_sb_list;
extern struct um_rule_array *um_retired_arrays;
extern struct um_leaf *um_retired_leaves;
extern struct work_struct um_reclaim_work;
extern bool um_shutdown_released;
extern bool um_block_isolated_uids;
extern bool um_selinux_mode;
extern bool um_nomount_alias_active;
extern const struct cred *um_service_cred;

extern atomic64_t um_stat_lookup_hits;
extern atomic64_t um_stat_open_hits;
extern atomic64_t um_stat_selinux_fallbacks;

extern struct um_rule_array um_virtual_parent_rules;

/* --- VFS Operations Vectors (defined in uranmount_vfs.c) --- */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
extern const struct file_operations um_file_fops_mmap_prepare;
#endif
extern const struct file_operations um_file_fops;
extern const struct inode_operations um_file_iops;
extern const struct file_operations um_dir_fops;
extern const struct inode_operations um_dir_iops;
extern const struct inode_operations um_lnk_iops;
extern const struct dentry_operations um_dops;

/* --- Shared Inline Helpers --- */
static inline u32 um_name_hash(const char *name, size_t len)
{
	return full_name_hash((const void *)(unsigned long)UM_MAGIC_SIG, name, len);
}

static __always_inline bool um_child_matches(struct um_leaf *leaf, const char *name, size_t len)
{
	const char *child_name;
	if (unlikely(!len || leaf->child_len != len))
		return false;
	child_name = um_get_child_name(leaf);
	return child_name[0] == name[0] &&
	       child_name[len - 1] == name[len - 1] &&
	       !memcmp(child_name, name, len);
}

static inline struct um_child *um_entries(struct um_child_array *arr)
{
	uintptr_t p = (uintptr_t)arr->starts + arr->bucket_slots * sizeof(u32);
	return (struct um_child *)((p + 7) & ~(uintptr_t)7);
}

static inline bool um_inode_is_virtual(struct inode *inode)
{
	return inode->i_op == &um_file_iops ||
	       inode->i_op == &um_dir_iops ||
	       inode->i_op == &um_lnk_iops;
}

static __always_inline void um_uid_bloom_set(struct um_uid_array *arr, uid_t uid)
{
	arr->bloom_mask[(uid >> 6) & (UM_UID_BLOOM_WORDS - 1)] |= 1ULL << (uid & 63);
}

static __always_inline bool um_uid_bloom_test(struct um_uid_array *arr, uid_t uid)
{
	return !!(arr->bloom_mask[(uid >> 6) & (UM_UID_BLOOM_WORDS - 1)] & (1ULL << (uid & 63)));
}

static __always_inline bool um_is_uid_blocked(uid_t target_uid)
{
	struct um_uid_array *arr;
	int i;

	if (unlikely(READ_ONCE(um_block_isolated_uids))) {
		uid_t app_id = target_uid % 100000U;
		if (app_id >= 90000U && app_id <= 99999U)
			return true;
	}

	if (likely(!rcu_access_pointer(um_uids)))
		return false;

	um_rcu_guard();
	arr = rcu_dereference(um_uids);
	if (arr && um_uid_bloom_test(arr, target_uid)) {
		for (i = 0; i < arr->count; i++) {
			if (arr->uids[i] == target_uid)
				return true;
		}
	}
	return false;
}

/* --- Cross-TU Function Declarations --- */

/* uranmount_selinux.c */
int um_resolve_selinux_xattr(struct inode *v_inode, struct dentry *v_dentry,
			     void *buffer, size_t size);

/* uranmount_vfs.c */
struct um_rule *um_select_rule(struct um_leaf *leaf, unsigned int uid);
struct um_leaf *um_find_leaf(const char *path, u16 len, u32 hash);
struct um_leaf *um_find_leaf_in_dir(struct um_dir_node *dir_node, const char *name, size_t len);
void um_dir_put(struct um_dir_node *dir_node);
void um_leaf_put(struct um_leaf *leaf);
void um_free_leaf(struct um_leaf *leaf, bool deferred);
struct um_dir_node *um_alloc_dir_node(void);
struct um_leaf *um_alloc_leaf(const char *path, u16 len, u32 hash);
void um_rule_array_free(struct um_rule_array *arr);
void um_resolve_anchor_locked(struct um_leaf *leaf);
int um_generate_virtual_topology(struct um_leaf *target, unsigned int uid);
struct um_dir_node *um_delete_child_locked(struct um_leaf *leaf, bool clear);
struct um_dir_node *um_detach_leaf_locked(struct um_leaf *leaf);
int um_prune_empty_virtual_dirs_locked(struct um_dir_node *dir);
void um_publish_rules_locked(struct um_leaf *leaf, struct um_rule_array *array,
			     struct um_rule_array *old);
void um_retire_leaf_locked(struct um_leaf *leaf);
int um_hijack_superblock(struct super_block *sb, bool with_xattr);
void um_restore_superblocks(void);
int um_unwrap_virtual_backing(struct path *path);

/* uranmount_main.c */
int um_del_rule_locked(const char *path, u16 len, unsigned int uid,
		       unsigned int uid_end, unsigned int deny_start,
		       unsigned int deny_end);
void um_clear_state(unsigned int clear_flags);
void um_shutdown_release(void);
void um_reclaim_fn(struct work_struct *work);

#endif /* _URANMOUNT_CORE_H */
