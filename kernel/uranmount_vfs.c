// SPDX-License-Identifier: GPL-2.0
/*
 * UranMount VFS Engine - In-RAM dcache/inode/superblock redirection.
 * Clean architecture supporting native virtual symlinks, opaque/whiteout dirs,
 * UID scoping, and GKI 5.10 - 6.18 kCFI compatibility.
 */
#include "uranmount_core.h"

/* --- Virtual readdir cursor protocol --- */
#define UM_SIG_16 0x554DULL /* "UM" */

static inline bool um_is_virtual_pos(loff_t pos)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return (pos & 0xFFFF0000ULL) == (UM_SIG_16 << 16);
#endif
	return (pos & 0xFFFF000000000000ULL) == (UM_SIG_16 << 48);
}

static inline loff_t um_pack_pos(u32 id, u32 frag)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return (UM_SIG_16 << 16) | (id & 0xFFFF);
#endif
	return ((loff_t)UM_SIG_16 << 48) | ((loff_t)(frag & 0xFFFF) << 32) | id;
}

static inline u32 um_unpack_frag(loff_t pos)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return 0;
#endif
	return (u32)((pos >> 32) & 0xFFFF);
}

static inline u32 um_unpack_pos(loff_t pos)
{
#ifdef CONFIG_COMPAT
	if (in_compat_syscall())
		return (u32)(pos & 0xFFFF);
#endif
	return (u32)pos;
}

static __always_inline u32 um_child_frag(u32 hash)
{
	return (hash >> 16) & 0xFFFF;
}

static inline u16 um_child_slots_for(int count)
{
	if (count <= 2)
		return 0;
	if (count <= 16)
		return 9;
	if (count <= 64)
		return 33;
	if (count <= 256)
		return 129;
	if (count <= 1024)
		return 257;
	return 513;
}

static inline u32 um_child_bucket(struct um_child_array *arr, u32 hash)
{
	return (hash >> 5) & (arr->bucket_slots - 2);
}

/* Forward declarations needed by inline helpers */
extern int vfs_path_lookup(struct dentry *, struct vfsmount *, const char *,
			   unsigned int, struct path *);
static struct dentry *um_hijacked_lookup(struct inode *dir, struct dentry *dentry,
					  unsigned int flags);
static int um_hijacked_iterate_dir(struct file *file, struct dir_context *ctx);
static void um_hijacked_put_super(struct super_block *sb);
static void um_hijack_dentry_ops(struct inode *dir, struct dentry *dentry, bool injected);

static inline struct um_dir_ops *um_get_iop(const struct inode_operations *iop)
{
	if (likely(iop) && iop->lookup == um_hijacked_lookup)
		return container_of(iop, struct um_dir_ops, fake_iop);
	return NULL;
}

static inline struct um_dir_ops *um_get_fop(const struct file_operations *fop)
{
	if (unlikely(!fop))
		return NULL;
	if (fop->iterate_shared == um_hijacked_iterate_dir)
		return container_of(fop, struct um_dir_ops, fake_fop);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	if (fop->iterate == um_hijacked_iterate_dir)
		return container_of(fop, struct um_dir_ops, fake_fop);
#endif
	return NULL;
}

static inline struct um_sop *um_get_sop(const struct super_operations *sop)
{
	if (likely(sop) && sop->put_super == um_hijacked_put_super)
		return container_of(sop, struct um_sop, fake_sop);
	return NULL;
}

#define UM_DOP_INITIALIZING ((const struct dentry_operations *)1L)

static inline const struct dentry_operations *um_get_orig_dops(struct um_dir_ops *iop)
{
	const struct dentry_operations *dops;

	if (!iop)
		return NULL;
	dops = smp_load_acquire(&iop->orig_dops);
	return (dops == UM_DOP_INITIALIZING) ? NULL : dops;
}

static inline int um_call_orig_revalidate(const struct dentry_operations *dops,
					  struct inode *parent_inode,
					  const struct qstr *name,
					  struct dentry *dentry,
					  unsigned int flags)
{
	if (!dops || !dops->d_revalidate)
		return 1;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
	return dops->d_revalidate(parent_inode, name, dentry, flags);
#else
	return dops->d_revalidate(dentry, flags);
#endif
}

static bool um_is_pseudo_fs(struct super_block *sb)
{
	switch (sb->s_magic) {
	case PROC_SUPER_MAGIC:
	case SYSFS_MAGIC:
	case DEVPTS_SUPER_MAGIC:
	case DEBUGFS_MAGIC:
	case TRACEFS_MAGIC:
	case SECURITYFS_MAGIC:
	case CGROUP_SUPER_MAGIC:
#ifdef CGROUP2_SUPER_MAGIC
	case CGROUP2_SUPER_MAGIC:
#endif
	case SELINUX_MAGIC:
	case BPF_FS_MAGIC:
		return true;
	default:
		return false;
	}
}

static bool um_is_kernfs(struct super_block *sb)
{
	switch (sb->s_magic) {
	case SYSFS_MAGIC:
	case CGROUP_SUPER_MAGIC:
#ifdef CGROUP2_SUPER_MAGIC
	case CGROUP2_SUPER_MAGIC:
#endif
	case TRACEFS_MAGIC:
	case SECURITYFS_MAGIC:
	case BPF_FS_MAGIC:
	case DEBUGFS_MAGIC:
		return true;
	default:
		return false;
	}
}

static bool um_dir_lookup_tolerates_cross_sb(struct super_block *sb)
{
	switch (sb->s_magic) {
	case F2FS_SUPER_MAGIC:
	case EXT4_SUPER_MAGIC:
#if defined(EROFS_SUPER_MAGIC_V1) && BITS_PER_LONG == 64
	case EROFS_SUPER_MAGIC_V1:
#endif
	case SQUASHFS_MAGIC:
		return true;
	default:
		return false;
	}
}

static inline int um_drop_dentry(struct dentry *dentry, unsigned int flags, bool weak)
{
	if (flags & LOOKUP_RCU)
		return -ECHILD;
	d_drop(dentry);
	return weak ? -ESTALE : 0;
}

static inline struct dentry *um_hash_and_lookup(struct dentry *dir, struct qstr *n)
{
	n->hash = full_name_hash(dir, n->name, n->len);
	return (unlikely(dir->d_flags & DCACHE_OP_HASH) && dir->d_op->d_hash(dir, n) < 0)
		? NULL : d_lookup(dir, n);
}

/* --- Rule & Topology Lookups --- */

struct um_rule *um_select_rule(struct um_leaf *leaf, unsigned int uid)
{
	struct um_rule_array *arr = rcu_dereference_check(leaf->rules, lockdep_is_held(&um_mutex));
	struct um_rule *fallback = NULL;
	struct um_rule *r, *end;

	if (!arr)
		return NULL;
	if (!arr->uid_count)
		return arr->rules;

	r = arr->rules;
	end = r + arr->count;
	if (arr->uid_count != arr->count)
		fallback = r++;
	while (r < end) {
		if (r->target_uid > uid)
			break;
		if (uid <= r->uid_end) {
			if (r->deny_start && uid >= r->deny_start && uid <= r->deny_end) {
				r++;
				continue;
			}
			return r;
		}
		r++;
	}
	return fallback;
}

struct um_leaf *um_find_leaf(const char *path, u16 len, u32 hash)
{
	struct um_leaf *leaf;

	hash_for_each_possible(um_leaves_ht, leaf, ht_node, hash) {
		if (leaf->v_hash == hash && leaf->v_len == len &&
		    !memcmp(leaf->paths, path, len))
			return leaf;
	}
	return NULL;
}

struct um_leaf *um_find_leaf_in_dir(struct um_dir_node *dir_node, const char *name, size_t len)
{
	struct um_child_array *children;
	struct um_child *entries;
	u32 hash, bucket, i;

	if (!dir_node)
		return NULL;
	children = rcu_dereference_check(dir_node->children, lockdep_is_held(&um_mutex));
	if (!children)
		return NULL;

	entries = um_entries(children);
	hash = um_name_hash(name, len);
	if (!children->bucket_slots) {
		for (i = 0; i < (u32)children->count; i++) {
			if (entries[i].hash == hash &&
			    um_child_matches(entries[i].leaf, name, len))
				return entries[i].leaf;
		}
		return NULL;
	}
	bucket = um_child_bucket(children, hash);
	for (i = children->starts[bucket]; i < children->starts[bucket + 1]; i++) {
		if (entries[i].hash == hash &&
		    um_child_matches(entries[i].leaf, name, len))
			return entries[i].leaf;
	}
	return NULL;
}

static bool um_backing_gone(struct dentry *d)
{
	struct inode *inode = READ_ONCE(d->d_inode);
	return !inode || inode->i_nlink == 0;
}

static bool um_resolve_rule_from_leaf(struct um_leaf *leaf, uid_t fsuid,
				      struct um_rule_info *out)
{
	struct um_rule *rule = um_select_rule(leaf, fsuid);

	if (!rule)
		return false;

	out->flags = rule->flags;
	out->v_ino = leaf->v_ino;
	out->r_path = rule->r_path;
	out->sym_target = NULL;
	out->sym_len = 0;

	if ((rule->flags & UM_FLAG_SYMLINK) && rule->sym_target) {
		out->sym_target = kmemdup_nul(rule->sym_target, rule->sym_len, GFP_ATOMIC);
		if (!out->sym_target)
			return false;
		out->sym_len = rule->sym_len;
	}

	out->this_dir = (rule->flags & UM_FLAG_IS_DIR) ? leaf->this_dir : NULL;
	out->key = (unsigned long)(out->this_dir ? (void *)out->this_dir : (void *)leaf);
	out->leaf = (rule->flags & (UM_FLAG_IS_DIR | UM_FLAG_WHITEOUT)) ? NULL : leaf;
	if (out->leaf)
		atomic_inc(&out->leaf->refs);
	if (out->r_path.dentry)
		path_get(&out->r_path);
	if (out->this_dir)
		atomic_inc(&out->this_dir->refs);
	return true;
}

static int um_rebind_path(struct um_rule_info *rule_info)
{
	struct dentry *dentry = rule_info->r_path.dentry;
	struct inode *old_inode = d_backing_inode(dentry), *new_inode;
	struct dentry *parent, *new_d;
	const char *name;
	unsigned int seq;
	u16 len;

	if (!old_inode)
		return -ENOENT;
	if (!um_backing_gone(dentry))
		return 0;

	for (;;) {
		seq = raw_seqcount_begin(&dentry->d_seq);
		parent = dget_parent(dentry);
		name = dentry->d_name.name;
		len = dentry->d_name.len;
		if (!read_seqcount_retry(&dentry->d_seq, seq))
			break;
		dput(parent);
	}

	new_d = um_lookup_one_len_unlocked(name, parent, len);
	dput(parent);
	if (IS_ERR(new_d))
		return PTR_ERR(new_d);

	new_inode = d_backing_inode(new_d);
	if (!d_is_positive(new_d) || new_d->d_sb != dentry->d_sb || !new_inode ||
	    um_inode_is_virtual(new_inode) || d_mountpoint(new_d) ||
	    ((new_inode->i_mode ^ old_inode->i_mode) & S_IFMT)) {
		dput(new_d);
		return -ENOENT;
	}

	dput(rule_info->r_path.dentry);
	rule_info->r_path.dentry = new_d;
	return 0;
}

/* --- Refcounting & Eviction --- */

static void um_dir_rcu_free(struct rcu_head *head)
{
	struct um_dir_node *dir = container_of(head, struct um_dir_node, rcu);

	if (dir->pinned_dentry)
		dput(dir->pinned_dentry);
	kfree(rcu_dereference_raw(dir->children));
	kfree(dir);
}

void um_dir_put(struct um_dir_node *dir_node)
{
	if (dir_node && atomic_dec_and_test(&dir_node->refs))
		call_rcu(&dir_node->rcu, um_dir_rcu_free);
}

static void um_inode_info_rcu_free(struct rcu_head *head)
{
	struct um_inode_info *info = container_of(head, struct um_inode_info, rcu);

	kfree(info->sym_target);
	kfree(info);
}

static inline void um_destroy_virtual_inode(struct inode *inode)
{
	struct um_inode_info *info = READ_ONCE(inode->i_private);
	struct file *r_file;

	if (!info)
		return;

	WRITE_ONCE(inode->i_private, NULL);
	r_file = rcu_dereference_raw(info->r_file);
	if (r_file)
		fput(r_file);
	if (inode->i_op == &um_file_iops || inode->i_op == &um_lnk_iops)
		um_leaf_put(info->leaf);
	else
		um_dir_put(info->dir_node);
	if (info->r_path.dentry)
		path_put(&info->r_path);
	call_rcu(&info->rcu, um_inode_info_rcu_free);
}

static inline void um_destroy_hijacked_inode(struct inode *inode)
{
	struct um_dir_ops *ops = um_get_iop(smp_load_acquire(&inode->i_op));
	struct um_dir_node *node;

	if (!ops && !(ops = um_get_fop(smp_load_acquire(&inode->i_fop))))
		return;
	if (!(node = xchg(&ops->dir_node, NULL)))
		return;

	if (inode->i_op == &ops->fake_iop)
		smp_store_release(&inode->i_op, ops->orig_iop);
	if (inode->i_fop == &ops->fake_fop)
		smp_store_release(&inode->i_fop, ops->orig_fop);
	um_dir_put(node);
	kfree_rcu(ops, rcu);
}

/* --- Readdir Filtering --- */

struct um_proxy_ctx {
	struct dir_context ctx;
	struct dir_context *orig_ctx;
	struct um_dir_node *dir_node;
	uid_t fsuid;
	bool emitted;
	bool native_view;
};

static bool um_rule_needs_readdir(struct um_leaf *leaf, struct um_rule *rule)
{
	if (!leaf->native_file || rule->flags)
		return true;
	if (!rule->r_path.dentry)
		return true;
	return !S_ISREG(d_backing_inode(rule->r_path.dentry)->i_mode);
}

static UM_ACTOR_RET um_actor_proxy(struct dir_context *ctx, const char *name,
				   int namelen, loff_t offset, u64 ino, unsigned int d_type)
{
	struct um_proxy_ctx *proxy = container_of(ctx, struct um_proxy_ctx, ctx);
	struct dir_context *orig_ctx = proxy->orig_ctx;
	UM_ACTOR_RET ret;

	if (likely(namelen > 0 && !(namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.')))) {
		um_rcu_guard();
		struct um_leaf *leaf = um_find_leaf_in_dir(proxy->dir_node, name, namelen);
		struct um_rule *rule = leaf ? um_select_rule(leaf, proxy->fsuid) : NULL;

		if (unlikely(rule && (!proxy->native_view || um_rule_needs_readdir(leaf, rule)))) {
			proxy->ctx.pos = offset;
			return UM_ACTOR_CONTINUE;
		}
	}

	orig_ctx->pos = proxy->ctx.pos;
	ret = orig_ctx->actor(orig_ctx, name, namelen, offset, ino, d_type);
	proxy->ctx.pos = orig_ctx->pos;
	proxy->emitted = true;
	return ret;
}

static inline unsigned char um_mode_to_dtype(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:  return DT_REG;
	case S_IFDIR:  return DT_DIR;
	case S_IFLNK:  return DT_LNK;
	case S_IFCHR:  return DT_CHR;
	case S_IFBLK:  return DT_BLK;
	case S_IFIFO:  return DT_FIFO;
	case S_IFSOCK: return DT_SOCK;
	default:       return DT_UNKNOWN;
	}
}

static void um_emit_virtual_children(struct dir_context *ctx,
				     struct um_dir_node *dir_node,
				     uid_t fsuid, bool native_view)
{
	u32 index = 0, id;

	if (!dir_node)
		return;

	if (um_is_virtual_pos(ctx->pos)) {
		u32 frag = um_unpack_frag(ctx->pos);

		index = um_unpack_pos(ctx->pos);
		if (frag) {
			um_rcu_guard();
			struct um_child_array *array = rcu_dereference(dir_node->children);

			if (array) {
				if (index >= (u32)array->count ||
				    um_child_frag(um_entries(array)[index].hash) != frag) {
					for (u32 i = 0; i < (u32)array->count; i++) {
						if (um_child_frag(um_entries(array)[i].hash) == frag) {
							index = i;
							break;
						}
					}
				}
			}
		}
	}

	for (id = index; ; id++) {
		char name_buf[NAME_MAX + 1];
		int name_len = 0;
		unsigned long v_ino = 0;
		unsigned char d_type = 0;
		bool do_emit = false, has_more = false;
		u32 cur_frag = 0, next_frag = 0;
		struct um_child_array *array;

		rcu_read_lock();
		array = rcu_dereference(dir_node->children);
		if (array && id < (u32)array->count) {
			struct um_leaf *leaf = um_entries(array)[id].leaf;
			struct um_rule *rule = um_select_rule(leaf, fsuid);

			cur_frag = um_child_frag(um_entries(array)[id].hash);
			has_more = true;
			if (rule && !(rule->flags & UM_FLAG_WHITEOUT) &&
			    (!native_view || um_rule_needs_readdir(leaf, rule))) {
				name_len = leaf->child_len;
				if (likely(name_len <= NAME_MAX)) {
					memcpy(name_buf, um_get_child_name(leaf), name_len);
					v_ino = leaf->v_ino;
					if (rule->flags & UM_FLAG_SYMLINK) {
						d_type = DT_LNK;
					} else {
						struct inode *r_inode = rule->r_path.dentry
							? d_backing_inode(rule->r_path.dentry) : NULL;
						d_type = r_inode ? um_mode_to_dtype(r_inode->i_mode) : DT_DIR;
					}
					do_emit = true;
				}
			}
			if (id + 1 < (u32)array->count)
				next_frag = um_child_frag(um_entries(array)[id + 1].hash);
		}
		rcu_read_unlock();
		if (!has_more)
			break;

		ctx->pos = um_pack_pos(id, cur_frag);
		if (do_emit && !dir_emit(ctx, name_buf, name_len, v_ino, d_type))
			break;
		ctx->pos = um_pack_pos(id + 1, next_frag);
	}
}

/* --- Virtual Inode Allocation & Matching --- */

static inline umode_t um_visible_mode(umode_t mode)
{
	return mode & ~(S_ISUID | S_ISGID);
}

static void um_init_prealloc_inode(struct inode *inode, struct um_inode_info *info,
				   unsigned long v_ino)
{
	struct inode *r_inode = info->r_path.dentry ? d_backing_inode(info->r_path.dentry) : NULL;

	inode->i_ino = v_ino;
	inode->i_private = info;

	if (info->is_symlink) {
		inode->i_mode = S_IFLNK | 0777;
		inode->i_size = info->sym_len;
		inode->i_blocks = 0;
		inode->i_uid = GLOBAL_ROOT_UID;
		inode->i_gid = GLOBAL_ROOT_GID;
		inode->i_op = &um_lnk_iops;
		inode->i_fop = NULL;
		inode->i_flags |= S_PRIVATE | S_NOATIME | S_NOCMTIME | S_NOSEC;
		return;
	}

	inode->i_mode = r_inode ? um_visible_mode(r_inode->i_mode) : (S_IFDIR | 0755);
	inode->i_size = r_inode ? i_size_read(r_inode) : 4096;
	inode->i_blocks = r_inode ? r_inode->i_blocks : 8;
	inode->i_uid = r_inode ? r_inode->i_uid : GLOBAL_ROOT_UID;
	inode->i_gid = r_inode ? r_inode->i_gid : GLOBAL_ROOT_GID;

	if (r_inode && S_ISLNK(r_inode->i_mode)) {
		inode->i_op = &um_lnk_iops;
		inode->i_fop = NULL;
	} else if (r_inode && !S_ISDIR(r_inode->i_mode)) {
		inode->i_op = &um_file_iops;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
		inode->i_fop = (r_inode->i_fop && r_inode->i_fop->mmap_prepare)
			? &um_file_fops_mmap_prepare : &um_file_fops;
#else
		inode->i_fop = &um_file_fops;
#endif
	} else {
		inode->i_op = &um_dir_iops;
		inode->i_fop = &um_dir_fops;
	}

	if (r_inode) {
		um_sync_inode_times(inode, r_inode);
		inode->i_mapping = r_inode->i_mapping;
	}
	inode->i_flags |= S_PRIVATE | S_NOATIME | S_NOCMTIME | S_NOSEC;
	if (!S_ISLNK(inode->i_mode))
		inode->i_opflags |= IOP_NOFOLLOW;
}

static bool um_inode_matches_attrs(struct inode *inode, struct inode *r_inode)
{
	return !r_inode || um_inode_is_new(inode) ||
	       (inode->i_mode == um_visible_mode(r_inode->i_mode) &&
		uid_eq(inode->i_uid, r_inode->i_uid) &&
		gid_eq(inode->i_gid, r_inode->i_gid));
}

static bool um_inode_matches_binding(struct inode *inode, const struct um_inode_info *probe)
{
	struct um_inode_info *info = READ_ONCE(inode->i_private);
	struct inode *r_inode;

	if (!info || info->node != probe->node ||
	    info->is_symlink != probe->is_symlink ||
	    (probe->node && info->opaque != probe->opaque))
		return false;

	if (probe->is_symlink) {
		return info->sym_len == probe->sym_len &&
		       info->sym_target && probe->sym_target &&
		       !memcmp(info->sym_target, probe->sym_target, info->sym_len);
	}

	if (!path_equal(&info->r_path, &probe->r_path))
		return false;
	r_inode = probe->r_path.dentry ? d_backing_inode(probe->r_path.dentry) : NULL;
	return um_inode_matches_attrs(inode, r_inode);
}

static bool um_binding_matches_rule(struct inode *inode, const struct um_rule *rule)
{
	struct um_inode_info *info = READ_ONCE(inode->i_private);
	struct dentry *d, *rd;
	struct inode *r_inode;

	if (!info || info->backing_child || info->opaque)
		return false;

	if (rule->flags & UM_FLAG_SYMLINK) {
		return inode->i_op == &um_lnk_iops && info->is_symlink &&
		       info->sym_len == rule->sym_len &&
		       info->sym_target && rule->sym_target &&
		       !memcmp(info->sym_target, rule->sym_target, rule->sym_len);
	}

	if (info->is_symlink || inode->i_op != &um_file_iops)
		return false;
	d = READ_ONCE(info->r_path.dentry);
	if (!d || um_backing_gone(d))
		return false;
	rd = rule->r_path.dentry;
	if (!rd)
		return false;
	if (d != rd) {
		if (d->d_parent != rd->d_parent || d->d_name.len != rd->d_name.len ||
		    memcmp(d->d_name.name, rd->d_name.name, rd->d_name.len))
			return false;
	}
	r_inode = d_backing_inode(d);
	return um_inode_matches_attrs(inode, r_inode);
}

static int um_cached_inode_set(struct inode *inode, void *data)
{
	(void)inode;
	(void)data;
	return 0;
}

static int um_cached_inode_test(struct inode *inode, void *data)
{
	const struct um_inode_info *probe = data;
	return um_inode_is_virtual(inode) && um_inode_matches_binding(inode, probe);
}

static struct dentry *um_materialize_rule(struct inode *dir, struct dentry *dentry,
					  struct um_rule_info *rule_info, unsigned int flags)
{
	struct um_inode_info probe, *info = NULL;
	struct inode *inode;
	struct dentry *res = ERR_PTR(rule_info->backing_child ? -ENOMEM : -ENODATA);

	if (rule_info->r_path.dentry) {
		int err = um_rebind_path(rule_info);
		if (err)
			goto negative_dentry;
	}

	if (rule_info->flags & UM_FLAG_WHITEOUT)
		goto negative_dentry;
	if (flags & LOOKUP_RENAME_TARGET) {
		res = ERR_PTR(-EPERM);
		goto out;
	}

	memset(&probe, 0, sizeof(probe));
	probe.r_path = rule_info->r_path;
	probe.dir_node = rule_info->this_dir;
	probe.opaque = rule_info->this_dir && (rule_info->flags & UM_FLAG_OPAQUE);
	probe.backing_child = rule_info->backing_child;
	probe.is_symlink = !!(rule_info->flags & UM_FLAG_SYMLINK);
	probe.sym_target = rule_info->sym_target;
	probe.sym_len = rule_info->sym_len;
	if (rule_info->leaf)
		probe.leaf = rule_info->leaf;

	inode = iget5_locked(dir->i_sb, rule_info->key, um_cached_inode_test,
			     um_cached_inode_set, &probe);
	if (!inode)
		goto out;

	if (um_inode_is_new(inode)) {
		info = kmalloc(sizeof(*info), GFP_KERNEL);
		if (!info) {
			iget_failed(inode);
			goto out;
		}
		*info = probe;
		um_init_prealloc_inode(inode, info, rule_info->v_ino);
		unlock_new_inode(inode);
	}
	res = d_splice_alias(inode, dentry);
	if (!IS_ERR(res)) {
		um_hijack_dentry_ops(dir, res ? res : dentry, true);
		atomic64_inc(&um_stat_lookup_hits);
	}
	if (info)
		return res;
	goto out;

negative_dentry:
	um_hijack_dentry_ops(dir, dentry, true);
	d_add(dentry, NULL);
	res = NULL;
out:
	um_dir_put(rule_info->this_dir);
	um_leaf_put(rule_info->leaf);
	if (rule_info->r_path.dentry)
		path_put(&rule_info->r_path);
	kfree(rule_info->sym_target);
	return res;
}

/* --- i_op / s_op / f_op Hooks --- */

static struct dentry *um_hijacked_lookup(struct inode *dir, struct dentry *dentry,
					  unsigned int flags)
{
	const struct inode_operations *orig_iop;
	struct um_rule_info rule_info = {0};
	struct um_dir_ops *um_iop = NULL;
	struct dentry *res, *target;
	bool found = false, has_leaf = false;

	rcu_read_lock();
	orig_iop = rcu_dereference(dir->i_op);
	um_iop = um_get_iop(orig_iop);
	if (likely(um_iop)) {
		struct um_dir_node *dir_node = rcu_dereference(um_iop->dir_node);
		struct um_leaf *leaf = um_find_leaf_in_dir(dir_node, dentry->d_name.name,
							   dentry->d_name.len);
		orig_iop = um_iop->orig_iop;
		has_leaf = leaf != NULL;
		if (has_leaf) {
			uid_t fsuid = current_fsuid().val;
			if (likely(!um_is_uid_blocked(fsuid)))
				found = um_resolve_rule_from_leaf(leaf, fsuid, &rule_info);
		}
	}
	rcu_read_unlock();

	if (found)
		return um_materialize_rule(dir, dentry, &rule_info, flags);

	if (likely(orig_iop && orig_iop->lookup)) {
		res = orig_iop->lookup(dir, dentry, flags);
		target = res ? res : dentry;
		if (likely(!IS_ERR(target)) && has_leaf && !um_is_pseudo_fs(dir->i_sb))
			um_hijack_dentry_ops(dir, target, false);
		return res;
	}
	return ERR_PTR(-EOPNOTSUPP);
}

static int um_iterate_view(struct file *file, struct dir_context *ctx,
			   const struct file_operations *fop,
			   struct um_dir_node *dir_node,
			   bool native_view, bool opaque)
{
	struct file *real_file = native_view ? file : file->private_data;
	uid_t fsuid = current_fsuid().val;
	bool uid_blocked = um_is_uid_blocked(fsuid);
	struct um_proxy_ctx proxy_ctx;
	int res = 0;

	if (unlikely(um_is_virtual_pos(ctx->pos)))
		goto emit_virtual;
	if ((opaque && !uid_blocked) || !real_file) {
		if (ctx->pos < 2 && !dir_emit_dots(file, ctx))
			return 0;
		ctx->pos = um_pack_pos(0, 0);
		goto emit_virtual;
	}
	if (unlikely(uid_blocked || !dir_node))
		return um_call_iterate(real_file, ctx, fop);

	proxy_ctx = (struct um_proxy_ctx){
		.ctx.actor = um_actor_proxy,
		.ctx.pos = ctx->pos,
		.orig_ctx = ctx,
		.dir_node = dir_node,
		.fsuid = fsuid,
		.native_view = native_view,
	};
	res = um_call_iterate(real_file, &proxy_ctx.ctx, fop);
	ctx->pos = proxy_ctx.ctx.pos;
	if (res < 0 || proxy_ctx.emitted)
		return res;
	ctx->pos = um_pack_pos(0, 0);

emit_virtual:
	if (likely(!uid_blocked))
		um_emit_virtual_children(ctx, dir_node, fsuid, native_view);
	return res;
}

static int um_hijacked_iterate_dir(struct file *file, struct dir_context *ctx)
{
	const struct file_operations *orig_fop;
	struct um_dir_node *d, *dir_node = NULL;
	struct um_dir_ops *um_fop;
	int res;

	rcu_read_lock();
	orig_fop = rcu_dereference(file->f_op);
	um_fop = um_get_fop(orig_fop);
	if (um_fop) {
		orig_fop = um_fop->orig_fop;
		d = rcu_dereference(um_fop->dir_node);
		if (d && rcu_access_pointer(d->children) &&
		    (READ_ONCE(d->readdir_count) || um_is_virtual_pos(ctx->pos)) &&
		    atomic_inc_not_zero(&d->refs))
			dir_node = d;
	}
	rcu_read_unlock();

	if (unlikely(!orig_fop || !dir_node))
		return orig_fop ? um_call_iterate(file, ctx, orig_fop) : -ENOTDIR;
	res = um_iterate_view(file, ctx, orig_fop, dir_node, true, false);
	um_dir_put(dir_node);
	return res;
}

static int um_hijacked_unlink(struct inode *dir, struct dentry *dentry)
{
	const struct inode_operations *orig_iop;
	struct um_dir_ops *um_iop;
	struct um_dir_node *dir_node;
	struct um_leaf *leaf;
	struct um_rule *rule;
	struct inode *inode = d_inode(dentry);
	uid_t fsuid = current_fsuid().val;
	int ret;

	if (unlikely(!inode))
		return -ENOENT;

	orig_iop = smp_load_acquire(&dir->i_op);
	um_iop = um_get_iop(orig_iop);
	if (um_iop)
		orig_iop = um_iop->orig_iop;
	if (unlikely(!um_iop || !um_inode_is_virtual(inode) || um_is_uid_blocked(fsuid)))
		goto do_real_unlink;

	if (!mutex_trylock(&um_mutex))
		return -EBUSY;
	dir_node = rcu_dereference_protected(um_iop->dir_node, lockdep_is_held(&um_mutex));
	leaf = um_find_leaf_in_dir(dir_node, dentry->d_name.name, dentry->d_name.len);
	if (unlikely(!leaf || !(rule = um_select_rule(leaf, fsuid)) ||
		     (!rule->target_uid && !rule->uid_end))) {
		mutex_unlock(&um_mutex);
		goto do_real_unlink;
	}

	ret = um_del_rule_locked(leaf->paths, leaf->v_len, rule->target_uid,
				 rule->uid_end, rule->deny_start, rule->deny_end);
	mutex_unlock(&um_mutex);
	if (ret)
		return ret;

	d_drop(dentry);
	return 0;

do_real_unlink:
	if (um_inode_is_virtual(inode))
		return -ENOENT;
	if (orig_iop && orig_iop->unlink)
		return orig_iop->unlink(dir, dentry);
	return -EPERM;
}

static inline const struct inode_operations *um_get_real_iop(struct inode *dir)
{
	const struct inode_operations *iop = smp_load_acquire(&dir->i_op);
	struct um_dir_ops *ops = um_get_iop(iop);
	return ops ? ops->orig_iop : iop;
}

static int um_hijacked_rename(UM_IDMAP_ARG struct inode *old_dir, struct dentry *old_dentry,
			      struct inode *new_dir, struct dentry *new_dentry, unsigned int flags)
{
	const struct inode_operations *orig_iop;
	struct inode *old_inode = d_inode(old_dentry);
	struct inode *new_inode = d_inode(new_dentry);

	if ((old_inode && um_inode_is_virtual(old_inode)) ||
	    (new_inode && um_inode_is_virtual(new_inode)))
		return -EPERM;

	orig_iop = um_get_real_iop(old_dir);
	if (orig_iop && orig_iop->rename)
		return orig_iop->rename(UM_IDMAP_CALL old_dir, old_dentry,
					new_dir, new_dentry, flags);
	return -EPERM;
}

static int um_hijacked_rmdir(struct inode *dir, struct dentry *dentry)
{
	const struct inode_operations *orig_iop;
	struct inode *inode = d_inode(dentry);

	if (inode && um_inode_is_virtual(inode))
		return -EPERM;
	orig_iop = um_get_real_iop(dir);
	if (orig_iop && orig_iop->rmdir)
		return orig_iop->rmdir(dir, dentry);
	return -EPERM;
}

static int um_hijacked_link(struct dentry *old_dentry, struct inode *dir,
			    struct dentry *new_dentry)
{
	const struct inode_operations *orig_iop;
	struct inode *inode = d_inode(old_dentry);

	if (inode && um_inode_is_virtual(inode))
		return -EPERM;
	orig_iop = um_get_real_iop(dir);
	if (orig_iop && orig_iop->link)
		return orig_iop->link(old_dentry, dir, new_dentry);
	return -EPERM;
}

static int um_hijacked_drop_inode(struct inode *inode)
{
	struct um_sop *um_sop;

	if (um_inode_is_virtual(inode))
		return 1;

	um_sop = um_get_sop(smp_load_acquire(&inode->i_sb->s_op));
	if (um_sop && um_sop->orig_sop && um_sop->orig_sop->drop_inode)
		return um_sop->orig_sop->drop_inode(inode);

	return !inode->i_nlink || inode_unhashed(inode);
}

static void um_hijacked_evict_inode(struct inode *inode)
{
	struct um_sop *um_sop;

	if (um_inode_is_virtual(inode)) {
		um_destroy_virtual_inode(inode);
		truncate_inode_pages_final(&inode->i_data);
		clear_inode(inode);
		return;
	}
	um_destroy_hijacked_inode(inode);
	um_sop = um_get_sop(smp_load_acquire(&inode->i_sb->s_op));
	if (um_sop && um_sop->orig_sop && um_sop->orig_sop->evict_inode) {
		um_sop->orig_sop->evict_inode(inode);
	} else {
		truncate_inode_pages_final(&inode->i_data);
		clear_inode(inode);
	}
}

/* --- File / Inode / Xattr Operations --- */

static inline void um_sync_inode_size(struct inode *v_inode, struct inode *r_inode)
{
	loff_t size = i_size_read(r_inode);

	if (unlikely(i_size_read(v_inode) != size))
		i_size_write(v_inode, size);
}

static int um_open(struct inode *inode, struct file *file)
{
	struct um_inode_info *info = inode->i_private;
	struct file *real_file;
	bool readonly;
	int open_flags;

	if (unlikely(!info))
		return -ENODEV;
	if (unlikely(!info->r_path.dentry)) {
		file->private_data = NULL;
		atomic64_inc(&um_stat_open_hits);
		return 0;
	}

	readonly = (file->f_flags & ~(O_LARGEFILE | O_CLOEXEC)) == O_RDONLY;
	real_file = smp_load_acquire(&info->r_file);
	if (readonly && real_file && real_file->f_cred == file->f_cred) {
		if (!S_ISDIR(inode->i_mode))
			um_sync_inode_size(inode, file_inode(real_file));
		file->private_data = real_file;
		atomic64_inc(&um_stat_open_hits);
		return 0;
	}

	open_flags = file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY);
	real_file = dentry_open(&info->r_path, open_flags, file->f_cred);
	if (IS_ERR(real_file) && PTR_ERR(real_file) == -EACCES && readonly) {
		const struct cred *svc = READ_ONCE(um_service_cred);
		if (svc)
			real_file = dentry_open(&info->r_path, open_flags, svc);
	}
	if (IS_ERR(real_file))
		return PTR_ERR(real_file);

	if (!S_ISDIR(inode->i_mode))
		um_sync_inode_size(inode, file_inode(real_file));
	file->private_data = real_file;
	if (readonly && !READ_ONCE(info->r_file) && S_ISREG(inode->i_mode) &&
	    real_file->f_cred == file->f_cred) {
		unsigned long magic = info->r_path.dentry->d_sb->s_magic;
		if (magic == EXT4_SUPER_MAGIC || magic == F2FS_SUPER_MAGIC)
			cmpxchg(&info->r_file, NULL, real_file);
	}
	atomic64_inc(&um_stat_open_hits);
	return 0;
}

static int um_release(struct inode *inode, struct file *file)
{
	struct um_inode_info *info = READ_ONCE(inode->i_private);
	struct file *real_file = file->private_data;

	if (real_file && info && real_file != READ_ONCE(info->r_file))
		fput(real_file);
	file->private_data = NULL;
	return 0;
}

static loff_t um_llseek(struct file *file, loff_t offset, int whence)
{
	struct file *real_file = file->private_data;
	loff_t pos;

	if (!real_file)
		return -EINVAL;

	switch (whence) {
	case SEEK_SET:
		pos = offset;
		break;
	case SEEK_CUR:
		pos = file->f_pos + offset;
		break;
	case SEEK_END:
		pos = i_size_read(file_inode(real_file)) + offset;
		break;
	case SEEK_DATA:
	case SEEK_HOLE:
		pos = vfs_llseek(real_file, offset, whence);
		if (pos < 0)
			return pos;
		break;
	default:
		return -EINVAL;
	}
	if (pos < 0)
		return -EINVAL;
	file->f_pos = pos;
	return pos;
}

static ssize_t um_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct file *real_file = file->private_data;
	ssize_t ret;

	if (!real_file || !real_file->f_op->read_iter)
		return -EINVAL;
	if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT)))
		return -EOPNOTSUPP;

	iocb->ki_filp = real_file;
	ret = real_file->f_op->read_iter(iocb, to);
	iocb->ki_filp = file;
	return ret;
}

static ssize_t um_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct file *real_file = file->private_data;
	ssize_t ret;

	if (!real_file || !real_file->f_op->write_iter)
		return -EINVAL;
	if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT)))
		return -EOPNOTSUPP;

	iocb->ki_filp = real_file;
	ret = real_file->f_op->write_iter(iocb, from);
	iocb->ki_filp = file;
	if (ret > 0)
		um_sync_inode_size(file_inode(file), file_inode(real_file));
	return ret;
}

static inline void um_clear_inode_private(struct inode *inode)
{
	unsigned int old, flags = READ_ONCE(inode->i_flags);

	while (unlikely(flags & S_PRIVATE)) {
		old = cmpxchg(&inode->i_flags, flags, flags & ~S_PRIVATE);
		if (likely(old == flags))
			break;
		flags = old;
	}
}

static int um_mmap(struct file *file, struct vm_area_struct *vma)
{
	int ret = generic_file_mmap(file, vma);
	if (!ret)
		um_clear_inode_private(file_inode(file));
	return ret;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static int um_mmap_prepare(struct vm_area_desc *desc)
{
	int ret = generic_file_mmap_prepare(desc);
	if (!ret)
		um_clear_inode_private(file_inode(desc->file));
	return ret;
}
#endif

static long um_unlocked_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct file *real_file = file->private_data;
	if (!real_file || !real_file->f_op->unlocked_ioctl)
		return -ENOTTY;
	return real_file->f_op->unlocked_ioctl(real_file, cmd, arg);
}

#ifdef CONFIG_COMPAT
static long um_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct file *real_file = file->private_data;
	if (!real_file || !real_file->f_op->compat_ioctl)
		return -ENOTTY;
	return real_file->f_op->compat_ioctl(real_file, cmd, arg);
}
#endif

static ssize_t um_splice_read(struct file *in, loff_t *ppos,
			      struct pipe_inode_info *pipe,
			      size_t len, unsigned int flags)
{
	struct file *real_file = in->private_data;
	if (!real_file || !real_file->f_op->splice_read)
		return -EINVAL;
	return real_file->f_op->splice_read(real_file, ppos, pipe, len, flags);
}

static ssize_t um_splice_write(struct pipe_inode_info *pipe, struct file *out,
			       loff_t *ppos, size_t len, unsigned int flags)
{
	struct file *real_file = out->private_data;
	if (!real_file || !real_file->f_op->splice_write)
		return -EINVAL;
	return real_file->f_op->splice_write(pipe, real_file, ppos, len, flags);
}

static int um_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct file *real_file = file->private_data;
	if (!real_file || !real_file->f_op->fsync)
		return -EINVAL;
	return real_file->f_op->fsync(real_file, start, end, datasync);
}

static ssize_t um_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
	struct um_inode_info *info = READ_ONCE(d_backing_inode(dentry)->i_private);
	struct inode *r_inode;

	if (unlikely(!info))
		return -EIO;
	if (!info->r_path.dentry) {
		static const char sel[] = "security.selinux";
		if (!READ_ONCE(um_selinux_mode))
			return 0;
		if (!size)
			return sizeof(sel);
		if (size < sizeof(sel))
			return -ERANGE;
		memcpy(buffer, sel, sizeof(sel));
		return sizeof(sel);
	}

	r_inode = d_backing_inode(info->r_path.dentry);
	if (!r_inode || !r_inode->i_op || !r_inode->i_op->listxattr)
		return 0;
	return r_inode->i_op->listxattr(info->r_path.dentry, buffer, size);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 11, 0)
static int um_getattr(struct vfsmount *mnt, struct dentry *dentry, struct kstat *stat)
#else
static int um_getattr(UM_IDMAP_ARG const struct path *path, struct kstat *stat,
		      u32 request_mask, unsigned int query_flags)
#endif
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
	struct dentry *dentry = path->dentry;
#endif
	struct inode *v_inode = d_backing_inode(dentry);
	struct um_inode_info *info = READ_ONCE(v_inode->i_private);
	int res = 0;

	if (unlikely(!info))
		return -EIO;
	if (unlikely(!info->r_path.dentry)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
		generic_fillattr(UM_IDMAP_CALL request_mask, v_inode, stat);
#else
		generic_fillattr(UM_IDMAP_CALL v_inode, stat);
#endif
	} else {
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 11, 0)
		res = vfs_getattr_nosec(&info->r_path, stat);
#else
		res = vfs_getattr_nosec(&info->r_path, stat, request_mask, query_flags);
#endif
	}

	if (likely(res == 0)) {
		stat->ino = v_inode->i_ino;
		stat->dev = v_inode->i_sb->s_dev;
		stat->mode = um_visible_mode(stat->mode);
	}
	return res;
}

static int um_setattr(UM_IDMAP_ARG struct dentry *dentry, struct iattr *attr)
{
	struct inode *v_inode = d_inode(dentry);
	struct um_inode_info *info = READ_ONCE(v_inode->i_private);
	struct inode *r_inode;
	int err;

	if (unlikely(!info))
		return -EIO;
	if (!info->r_path.dentry)
		return info->is_symlink ? -EPERM : 0;

	r_inode = d_backing_inode(info->r_path.dentry);
	inode_lock(r_inode);
	err = notify_change(UM_IDMAP_CALL info->r_path.dentry, attr, NULL);
	inode_unlock(r_inode);

	if (likely(!err)) {
		if (attr->ia_valid & ATTR_SIZE)
			i_size_write(v_inode, i_size_read(r_inode));
		if (attr->ia_valid & ATTR_MODE)
			v_inode->i_mode = um_visible_mode(r_inode->i_mode);
		if (attr->ia_valid & ATTR_UID)
			v_inode->i_uid = r_inode->i_uid;
		if (attr->ia_valid & ATTR_GID)
			v_inode->i_gid = r_inode->i_gid;
		um_sync_inode_times(v_inode, r_inode);
	}
	return err;
}

static const char *um_get_link(struct dentry *dentry, struct inode *inode,
			       struct delayed_call *done)
{
	struct um_inode_info *info = rcu_dereference(inode->i_private);
	struct inode *real_inode;
	struct dentry *target_dentry;

	if (unlikely(!info))
		return ERR_PTR(-ECHILD);

	if (info->is_symlink && info->sym_target)
		return info->sym_target;

	if (unlikely(!info->r_path.dentry))
		return ERR_PTR(-ECHILD);

	real_inode = d_backing_inode(info->r_path.dentry);
	target_dentry = dentry ? info->r_path.dentry : NULL;
	if (real_inode && real_inode->i_op && real_inode->i_op->get_link)
		return real_inode->i_op->get_link(target_dentry, real_inode, done);

	return ERR_PTR(-EINVAL);
}

static int um_dir_iterate_dir(struct file *file, struct dir_context *ctx)
{
	struct um_inode_info *info = READ_ONCE(file_inode(file)->i_private);
	struct file *real_file = file->private_data;

	if (unlikely(!info))
		return -ENODEV;
	return um_iterate_view(file, ctx, real_file ? real_file->f_op : NULL,
			       info->dir_node, false, info->opaque);
}

static struct dentry *um_dir_lookup(struct inode *dir, struct dentry *dentry,
				    unsigned int flags)
{
	struct um_inode_info *info = dir->i_private;
	struct um_rule_info rule_info = {0};
	struct inode *r_dir;
	struct dentry *res;
	uid_t fsuid;
	bool uid_blocked, found = false, has_leaf = false;

	if (unlikely(!info))
		goto negative_dentry;

	fsuid = current_fsuid().val;
	uid_blocked = um_is_uid_blocked(fsuid);
	rcu_read_lock();
	{
		struct um_leaf *leaf = um_find_leaf_in_dir(READ_ONCE(info->dir_node),
							   dentry->d_name.name,
							   dentry->d_name.len);
		has_leaf = leaf != NULL;
		if (leaf && !uid_blocked)
			found = um_resolve_rule_from_leaf(leaf, fsuid, &rule_info);
	}
	rcu_read_unlock();
	if (found)
		return um_materialize_rule(dir, dentry, &rule_info, flags);

	if (info->opaque && !uid_blocked)
		goto negative_dentry;

	if (!info->r_path.dentry)
		goto negative_dentry;
	r_dir = d_backing_inode(info->r_path.dentry);

	if (r_dir->i_sb != dir->i_sb && !um_dir_lookup_tolerates_cross_sb(r_dir->i_sb)) {
		struct dentry *backing;

		backing = um_lookup_one_len_unlocked(dentry->d_name.name,
						     info->r_path.dentry,
						     dentry->d_name.len);
		if (IS_ERR(backing))
			return backing;
		if (d_is_negative(backing)) {
			dput(backing);
			goto negative_dentry;
		}
		if (um_inode_is_virtual(d_inode(backing))) {
			dput(backing);
			return ERR_PTR(-ELOOP);
		}
		rule_info = (struct um_rule_info){
			.r_path = { .mnt = info->r_path.mnt },
			.v_ino = d_inode(backing)->i_ino,
			.key = (unsigned long)backing,
			.backing_child = true,
		};
		rule_info.r_path.dentry = backing;
		path_get(&rule_info.r_path);
		dput(backing);
		return um_materialize_rule(dir, dentry, &rule_info, flags);
	}

	if (r_dir->i_op && r_dir->i_op->lookup) {
		res = r_dir->i_op->lookup(r_dir, dentry, flags);
		if (!IS_ERR(res ? res : dentry) && has_leaf && !um_is_pseudo_fs(r_dir->i_sb))
			um_hijack_dentry_ops(dir, res ? res : dentry, false);
		return res;
	}
	return ERR_PTR(-EOPNOTSUPP);

negative_dentry:
	um_hijack_dentry_ops(dir, dentry, true);
	d_add(dentry, NULL);
	return NULL;
}

static int um_xattr_get(const struct xattr_handler *handler, struct dentry *dentry,
			struct inode *inode, const char *name, void *buffer,
			size_t size UM_XATTR_FLAGS_ARG)
{
	struct um_xattr_proxy *proxy = container_of(handler, struct um_xattr_proxy, fake);

	if (um_inode_is_virtual(inode)) {
		struct um_inode_info *info = READ_ONCE(inode->i_private);
		const char *full = um_xattr_match_full(handler, name);

		if (unlikely(!info))
			return -ENODATA;
		if (full && !strcmp(full, "security.selinux"))
			return um_resolve_selinux_xattr(inode, dentry, buffer, size);
		if (!info->r_path.dentry || !full)
			return -ENODATA;
		return __vfs_getxattr(info->r_path.dentry, d_inode(info->r_path.dentry),
				      full, buffer, size UM_XATTR_FLAGS_VAL);
	}

	return proxy->orig->get(proxy->orig, dentry, inode, name, buffer,
				size UM_XATTR_FLAGS_VAL);
}

#ifdef UM_HAS_XATTR__GET
static int um_xattr__get(const struct xattr_handler *handler, struct dentry *dentry,
			 struct inode *inode, const char *name, void *buffer, size_t size)
{
	struct um_xattr_proxy *proxy = container_of(handler, struct um_xattr_proxy, fake);

	if (um_inode_is_virtual(inode)) {
		struct um_inode_info *info = READ_ONCE(inode->i_private);
		const char *full = um_xattr_match_full(handler, name);

		if (unlikely(!info))
			return -ENODATA;
		if (full && !strcmp(full, "security.selinux"))
			return um_resolve_selinux_xattr(inode, dentry, buffer, size);
		if (!info->r_path.dentry || !full)
			return -ENODATA;
		return __vfs_getxattr(info->r_path.dentry, d_inode(info->r_path.dentry),
				      full, buffer, size);
	}

	if (proxy->orig->__get)
		return proxy->orig->__get(proxy->orig, dentry, inode, name, buffer, size);
	return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size);
}
#endif

static int um_xattr_set(const struct xattr_handler *handler, UM_IDMAP_ARG struct dentry *dentry,
			struct inode *inode, const char *name, const void *buffer,
			size_t size, int flags)
{
	struct um_xattr_proxy *proxy = container_of(handler, struct um_xattr_proxy, fake);

	if (um_inode_is_virtual(inode)) {
		struct um_inode_info *info = READ_ONCE(inode->i_private);
		const char *full_name;

		if (unlikely(!info || !info->r_path.dentry))
			return -ENODATA;
		if (sb_rdonly(d_backing_inode(info->r_path.dentry)->i_sb))
			return -EROFS;
		full_name = xattr_full_name(handler, name);
		if (buffer)
			return vfs_setxattr(UM_IDMAP_PATH(info->r_path) info->r_path.dentry,
					    full_name, buffer, size, flags);
		return vfs_removexattr(UM_IDMAP_PATH(info->r_path) info->r_path.dentry,
				       full_name);
	}
	return proxy->orig->set(proxy->orig, UM_IDMAP_CALL dentry, inode, name,
				buffer, size, flags);
}

static int um_encode_fh(struct inode *inode, __u32 *fh, int *max_len, struct inode *parent)
{
	struct um_sop *um_sop;
	int (*encode_fh)(struct inode *, __u32 *, int *, struct inode *) = NULL;

	/*
	 * Kernel inotify/fanotify fdinfo walks reach encode_fh even without NFS;
	 * refuse virtual inodes OR virtual parents with FILEID_INVALID (never negative
	 * errno), and invoke the underlying encoder outside RCU since it may sleep.
	 */
	if (um_inode_is_virtual(inode))
		return FILEID_INVALID;
	if (parent && um_inode_is_virtual(parent))
		return FILEID_INVALID;

	rcu_read_lock();
	um_sop = um_get_sop(smp_load_acquire(&inode->i_sb->s_op));
	if (um_sop && um_sop->orig_export_op)
		encode_fh = um_sop->orig_export_op->encode_fh;
	rcu_read_unlock();

	return encode_fh ? encode_fh(inode, fh, max_len, parent) : FILEID_INVALID;
}

static int um_shutdown_sync_fs(struct super_block *sb, int wait)
{
	struct um_sop *um_sop = um_get_sop(smp_load_acquire(&sb->s_op));

	if (current->pid == 1)
		um_shutdown_release();
	if (um_sop && um_sop->orig_sop && um_sop->orig_sop->sync_fs)
		return um_sop->orig_sop->sync_fs(sb, wait);
	return 0;
}

static bool um_is_our_dops(struct um_dir_ops *iop, const struct dentry_operations *dop)
{
	return dop == &um_dops || (iop && dop == &iop->fake_dops);
}

static int um_d_revalidate_common(struct inode *parent_inode, const struct qstr *name,
				  struct dentry *dentry, unsigned int flags, bool weak)
{
	struct um_dir_node *parent_dir = NULL;
	const struct dentry_operations *orig_dops = NULL;
	struct inode *inode = READ_ONCE(dentry->d_inode);
	struct um_dir_ops *iop = NULL;
	struct um_rule *rule;
	const struct inode_operations *parent_iop;
	struct um_inode_info *bound;
	struct um_leaf *leaf = NULL;
	bool has_rule = false, whiteout = false, match_rule = false, uid_blocked = false;
	uid_t fsuid;

	if (unlikely(!parent_inode))
		return 1;
	if ((flags & LOOKUP_RENAME_TARGET) && inode && um_inode_is_virtual(inode))
		return (flags & LOOKUP_RCU) ? -ECHILD : -EPERM;

	rcu_read_lock();
	parent_iop = rcu_dereference(parent_inode->i_op);
	if (parent_iop == &um_dir_iops) {
		struct um_inode_info *pinfo = rcu_dereference(parent_inode->i_private);
		parent_dir = pinfo ? pinfo->dir_node : NULL;
	} else if ((iop = um_get_iop(parent_iop))) {
		parent_dir = rcu_dereference(iop->dir_node);
	}

	bound = (inode && um_inode_is_virtual(inode)) ? rcu_dereference(inode->i_private) : NULL;
	if (bound) {
		if (inode->i_op == &um_file_iops || inode->i_op == &um_lnk_iops)
			leaf = bound->leaf;
		else if (bound->dir_node)
			leaf = smp_load_acquire(&bound->dir_node->owner);
	}
	if (!leaf || leaf->parent_dir != parent_dir ||
	    !um_child_matches(leaf, name->name, name->len) ||
	    !rcu_access_pointer(leaf->rules))
		leaf = um_find_leaf_in_dir(parent_dir, name->name, name->len);

	if (leaf && !(uid_blocked = um_is_uid_blocked((fsuid = current_fsuid().val))) &&
	    (rule = um_select_rule(leaf, fsuid))) {
		has_rule = true;
		if (rule->flags & UM_FLAG_WHITEOUT) {
			whiteout = true;
		} else if (inode && um_inode_is_virtual(inode)) {
			if (rule->flags & UM_FLAG_IS_DIR) {
				struct um_inode_info tmp = {
					.r_path = rule->r_path,
					.dir_node = leaf->this_dir,
					.opaque = !!(rule->flags & UM_FLAG_OPAQUE),
				};
				match_rule = um_inode_matches_binding(inode, &tmp);
			} else {
				match_rule = um_binding_matches_rule(inode, rule);
			}
		}
	}

	if (!has_rule)
		orig_dops = um_get_orig_dops(iop);
	rcu_read_unlock();

	if (whiteout && !inode)
		return weak ? 0 : 1;
	if (match_rule)
		return 1;
	if (!has_rule && inode && um_inode_is_virtual(inode)) {
		struct um_inode_info *info = READ_ONCE(inode->i_private);
		if (info && info->backing_child) {
			struct um_inode_info *pinfo;
			struct dentry *backing, *backing_parent;
			bool valid;

			if (flags & LOOKUP_RCU)
				return -ECHILD;
			pinfo = READ_ONCE(parent_inode->i_private);
			backing_parent = pinfo ? pinfo->r_path.dentry : NULL;
			if (!backing_parent)
				return um_drop_dentry(dentry, flags, weak);

			backing = um_lookup_one_len_unlocked(name->name, backing_parent, name->len);
			if (IS_ERR(backing))
				return PTR_ERR(backing);
			valid = (backing == info->r_path.dentry && d_is_positive(backing) &&
				 um_inode_matches_attrs(inode, d_inode(backing)));
			dput(backing);
			return valid ? 1 : um_drop_dentry(dentry, flags, weak);
		}
	}

	if (has_rule || (!uid_blocked && um_is_our_dops(iop, READ_ONCE(dentry->d_op))) ||
	    (inode && um_inode_is_virtual(inode)))
		return um_drop_dentry(dentry, flags, weak);
	return um_call_orig_revalidate(orig_dops, parent_inode, name, dentry, flags);
}

static int um_d_weak_revalidate(struct dentry *dentry, unsigned int flags)
{
	return um_d_revalidate_common(d_inode(READ_ONCE(dentry->d_parent)),
				      &dentry->d_name, dentry, flags, true);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
static int um_d_revalidate(struct inode *parent_inode, const struct qstr *name,
			   struct dentry *dentry, unsigned int flags)
{
	return um_d_revalidate_common(parent_inode, name, dentry, flags, false);
}
#else
static int um_d_revalidate(struct dentry *dentry, unsigned int flags)
{
	return um_d_revalidate_common(d_inode(READ_ONCE(dentry->d_parent)),
				      &dentry->d_name, dentry, flags, false);
}
#endif

const struct dentry_operations um_dops = {
	.d_revalidate = um_d_revalidate,
	.d_weak_revalidate = um_d_weak_revalidate,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
const struct file_operations um_file_fops_mmap_prepare = {
	.owner = THIS_MODULE,
	.llseek = um_llseek,
	.open = um_open,
	.release = um_release,
	.read_iter = um_read_iter,
	.write_iter = um_write_iter,
	.mmap_prepare = um_mmap_prepare,
	.unlocked_ioctl = um_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = um_compat_ioctl,
#endif
	.splice_read = um_splice_read,
	.splice_write = um_splice_write,
	.fsync = um_fsync,
};
#endif

const struct file_operations um_file_fops = {
	.owner = THIS_MODULE,
	.llseek = um_llseek,
	.open = um_open,
	.release = um_release,
	.read_iter = um_read_iter,
	.write_iter = um_write_iter,
	.mmap = um_mmap,
	.unlocked_ioctl = um_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = um_compat_ioctl,
#endif
	.splice_read = um_splice_read,
	.splice_write = um_splice_write,
	.fsync = um_fsync,
};

const struct inode_operations um_file_iops = {
	.getattr = um_getattr,
	.setattr = um_setattr,
	.listxattr = um_listxattr,
};

const struct inode_operations um_lnk_iops = {
	.getattr = um_getattr,
	.setattr = um_setattr,
	.listxattr = um_listxattr,
	.get_link = um_get_link,
};

const struct file_operations um_dir_fops = {
	.owner = THIS_MODULE,
	.open = um_open,
	.release = um_release,
	.llseek = default_llseek,
	.read = generic_read_dir,
	.iterate_shared = um_dir_iterate_dir,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	.iterate = um_dir_iterate_dir,
#endif
};

const struct inode_operations um_dir_iops = {
	.lookup = um_dir_lookup,
	.getattr = um_getattr,
	.setattr = um_setattr,
	.listxattr = um_listxattr,
};

/* --- Superblock / Directory Ops Hijacking --- */

static void um_install_export_hook(struct um_sop *um_sop)
{
	struct super_block *sb = um_sop->sb;

	if (!sb->s_export_op || !sb->s_export_op->encode_fh || um_sop->orig_export_op)
		return;
	um_sop->orig_export_op = sb->s_export_op;
	um_sop->fake_export_op = *sb->s_export_op;
	um_sop->fake_export_op.encode_fh = um_encode_fh;
	smp_store_release(&sb->s_export_op, &um_sop->fake_export_op);
}

int um_hijack_superblock(struct super_block *sb, bool with_xattr)
{
	struct um_sop *um_sop = um_get_sop(smp_load_acquire(&sb->s_op));

	lockdep_assert_held(&um_mutex);

	if (!um_sop) {
		bool kernfs = with_xattr && um_is_kernfs(sb);

		if (!with_xattr && (sb_rdonly(sb) || um_is_pseudo_fs(sb)))
			return 0;
		if (kernfs) {
			list_for_each_entry(um_sop, &um_sb_list, list) {
				if (um_sop->sb == sb)
					return 0;
			}
		}
		um_sop = kzalloc(sizeof(*um_sop), GFP_KERNEL);
		if (!um_sop)
			return -ENOMEM;
		um_sop->orig_sop = sb->s_op;
		um_sop->sb = sb;
		if (!kernfs) {
			um_sop->fake_sop = *sb->s_op;
			um_sop->fake_sop.put_super = um_hijacked_put_super;
			if (with_xattr) {
				um_sop->fake_sop.drop_inode = um_hijacked_drop_inode;
				um_sop->fake_sop.evict_inode = um_hijacked_evict_inode;
			}
			if (!sb_rdonly(sb) && !um_is_pseudo_fs(sb))
				um_sop->fake_sop.sync_fs = um_shutdown_sync_fs;
			smp_store_release(&sb->s_op, &um_sop->fake_sop);
			if (with_xattr)
				um_install_export_hook(um_sop);
		}
		list_add_tail_rcu(&um_sop->list, &um_sb_list);
	} else if (!with_xattr || um_sop->fake_xattr) {
		return 0;
	} else {
		WRITE_ONCE(um_sop->fake_sop.drop_inode, um_hijacked_drop_inode);
		WRITE_ONCE(um_sop->fake_sop.evict_inode, um_hijacked_evict_inode);
		um_install_export_hook(um_sop);
	}

	if (with_xattr && sb->s_xattr) {
		const struct xattr_handler **new_array;
		struct um_xattr_proxy *proxies;
		int count = 0, i;

		while (sb->s_xattr[count])
			count++;
		new_array = kmalloc((count + 1) * sizeof(void *) + count * sizeof(*proxies),
				    GFP_KERNEL);
		if (!new_array)
			return -ENOMEM;
		proxies = (void *)(new_array + count + 1);
		new_array[count] = NULL;
		for (i = 0; i < count; i++) {
			proxies[i].orig = sb->s_xattr[i];
			proxies[i].fake = *sb->s_xattr[i];
			if (proxies[i].fake.get)
				proxies[i].fake.get = um_xattr_get;
#ifdef UM_HAS_XATTR__GET
			if (proxies[i].fake.__get)
				proxies[i].fake.__get = um_xattr__get;
#endif
			if (proxies[i].fake.set)
				proxies[i].fake.set = um_xattr_set;
			new_array[i] = &proxies[i].fake;
		}
		um_sop->orig_xattr = (const struct xattr_handler **)sb->s_xattr;
		um_sop->fake_xattr = new_array;
		smp_store_release((const struct xattr_handler ***)&sb->s_xattr, new_array);
	}

	return 0;
}

static inline int um_hijack_dir_ops(struct um_dir_node *dir_node, struct inode *inode)
{
	const struct inode_operations *iop = smp_load_acquire(&inode->i_op);
	const struct file_operations *fop;
	struct um_dir_ops *ops = um_get_iop(iop);
	bool iterate;
	int err;

	if (ops)
		return ops->dir_node == dir_node ? 0 : -EBUSY;
	fop = smp_load_acquire(&inode->i_fop);
	ops = um_get_fop(fop);
	if (ops)
		return ops->dir_node == dir_node ? 0 : -EBUSY;

	iterate = fop && (fop->iterate_shared
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
			  || fop->iterate
#endif
	);
	if (!iop && !iterate)
		return -EOPNOTSUPP;
	ops = kmalloc(sizeof(*ops), GFP_KERNEL);
	if (!ops)
		return -ENOMEM;
	err = um_hijack_superblock(inode->i_sb, true);
	if (err) {
		kfree(ops);
		return err;
	}

	ops->orig_iop = iop;
	ops->orig_fop = fop;
	ops->orig_dops = NULL;
	ops->dir_node = dir_node;
	if (iop) {
		ops->fake_iop = *iop;
		ops->fake_iop.lookup = um_hijacked_lookup;
		ops->fake_iop.unlink = um_hijacked_unlink;
		ops->fake_iop.rename = um_hijacked_rename;
		ops->fake_iop.rmdir = um_hijacked_rmdir;
		if (iop->link)
			ops->fake_iop.link = um_hijacked_link;
	}
	if (fop) {
		ops->fake_fop = *fop;
		ops->fake_fop.owner = THIS_MODULE;
		if (fop->iterate_shared)
			ops->fake_fop.iterate_shared = um_hijacked_iterate_dir;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
		if (fop->iterate)
			ops->fake_fop.iterate = um_hijacked_iterate_dir;
#endif
	}
	atomic_inc(&dir_node->refs);
	if (iop)
		smp_store_release(&inode->i_op, &ops->fake_iop);
	if (fop)
		smp_store_release(&inode->i_fop, &ops->fake_fop);
	return 0;
}

static void um_hijack_dentry_ops(struct inode *dir, struct dentry *dentry, bool injected)
{
#define UM_DCACHE_OPS (DCACHE_OP_HASH | DCACHE_OP_COMPARE | DCACHE_OP_DELETE | DCACHE_OP_PRUNE | DCACHE_OP_REAL)
	const struct dentry_operations *orig, *current_orig;
	struct um_dir_ops *iop;
	typeof(dentry->d_flags) new_flags;

	if (unlikely(!dentry || !dir))
		return;
	iop = um_get_iop(smp_load_acquire(&dir->i_op));
	orig = READ_ONCE(dentry->d_op);
	if (unlikely(!injected && !iop && orig) || um_is_our_dops(iop, orig))
		return;

	spin_lock(&dentry->d_lock);
	orig = dentry->d_op;
	if (um_is_our_dops(iop, orig)) {
		spin_unlock(&dentry->d_lock);
		return;
	}

	if (injected || !orig) {
		new_flags = dentry->d_flags & ~UM_DCACHE_OPS;
		new_flags |= (DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE);
		dentry->d_op = &um_dops;
		smp_store_release(&dentry->d_flags, new_flags);
	} else if (iop) {
		current_orig = smp_load_acquire(&iop->orig_dops);
		if (unlikely(current_orig != orig)) {
			if (!current_orig) {
				if (cmpxchg(&iop->orig_dops, NULL, UM_DOP_INITIALIZING) == NULL) {
					iop->fake_dops = *orig;
					iop->fake_dops.d_revalidate = um_d_revalidate;
					smp_store_release(&iop->orig_dops, orig);
				} else {
					while (smp_load_acquire(&iop->orig_dops) == UM_DOP_INITIALIZING)
						cpu_relax();
				}
			} else if (current_orig == UM_DOP_INITIALIZING) {
				while (smp_load_acquire(&iop->orig_dops) == UM_DOP_INITIALIZING)
					cpu_relax();
			}
		}
		new_flags = dentry->d_flags | DCACHE_OP_REVALIDATE;
		dentry->d_op = &iop->fake_dops;
		smp_store_release(&dentry->d_flags, new_flags);
	}

	spin_unlock(&dentry->d_lock);
}

static void um_clear_dops_sb(struct super_block *sb)
{
	struct inode *inode;
	struct dentry *dentry;

	spin_lock(&sb->s_inode_list_lock);
	list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
		bool is_virtual = um_inode_is_virtual(inode);

		spin_lock(&inode->i_lock);
		for_each_alias(dentry, inode) {
			const struct dentry_operations *dop, *orig = NULL;

			spin_lock(&dentry->d_lock);
			dop = dentry->d_op;
			if (dop && dop->d_revalidate == um_d_revalidate) {
				if (dop != &um_dops)
					orig = um_get_orig_dops(container_of(dop, struct um_dir_ops, fake_dops));
				if (orig) {
					dentry->d_op = orig;
					if (!orig->d_revalidate)
						dentry->d_flags &= ~DCACHE_OP_REVALIDATE;
				} else {
					dentry->d_op = NULL;
					dentry->d_flags &= ~(DCACHE_OP_REVALIDATE |
							     DCACHE_OP_WEAK_REVALIDATE |
							     DCACHE_OP_DELETE | DCACHE_OP_PRUNE |
							     DCACHE_OP_HASH | DCACHE_OP_COMPARE |
							     DCACHE_OP_REAL | DCACHE_DONTCACHE);
				}
			}
			spin_unlock(&dentry->d_lock);
			if (is_virtual)
				d_drop(dentry);
		}
		spin_unlock(&inode->i_lock);
	}
	spin_unlock(&sb->s_inode_list_lock);
}

static void um_sop_rcu_free(struct rcu_head *head)
{
	struct um_sop *um_sop = container_of(head, struct um_sop, rcu);

	kfree(um_sop->fake_xattr);
	kfree(um_sop);
}

static void um_unhook_superblock_locked(struct um_sop *um_sop)
{
	struct super_block *sb = um_sop->sb;

	if (READ_ONCE(sb->s_op) == &um_sop->fake_sop)
		smp_store_release(&sb->s_op, um_sop->orig_sop);
	if (um_sop->orig_export_op && READ_ONCE(sb->s_export_op) == &um_sop->fake_export_op)
		smp_store_release(&sb->s_export_op, um_sop->orig_export_op);
	if (um_sop->fake_xattr && READ_ONCE(sb->s_xattr) == um_sop->fake_xattr)
		smp_store_release((const struct xattr_handler ***)&sb->s_xattr, um_sop->orig_xattr);
	list_del_rcu(&um_sop->list);
	call_rcu(&um_sop->rcu, um_sop_rcu_free);
}

static void um_hijacked_put_super(struct super_block *sb)
{
	const struct super_operations *orig_sop;
	struct um_sop *um_sop;

	mutex_lock(&um_mutex);
	orig_sop = smp_load_acquire(&sb->s_op);
	um_sop = um_get_sop(orig_sop);
	if (um_sop) {
		orig_sop = um_sop->orig_sop;
		if (um_sop->sb == sb)
			um_unhook_superblock_locked(um_sop);
	}
	mutex_unlock(&um_mutex);

	if (orig_sop && orig_sop->put_super)
		orig_sop->put_super(sb);
}

void um_restore_superblocks(void)
{
	struct um_sop *um_sop, *tmp;
	struct inode *inode;

	list_for_each_entry_safe(um_sop, tmp, &um_sb_list, list) {
		struct super_block *sb = um_sop->sb;

		um_clear_dops_sb(sb);
		shrink_dcache_sb(sb);
		spin_lock(&sb->s_inode_list_lock);
		list_for_each_entry(inode, &sb->s_inodes, i_sb_list)
			um_destroy_hijacked_inode(inode);
		spin_unlock(&sb->s_inode_list_lock);
		um_unhook_superblock_locked(um_sop);
	}
}

/* --- Child Array & Leaf Management --- */

struct um_dir_node *um_alloc_dir_node(void)
{
	struct um_dir_node *dir_node = kzalloc(sizeof(*dir_node), GFP_KERNEL);
	if (dir_node)
		atomic_set(&dir_node->refs, 1);
	return dir_node;
}

static struct um_child_array *um_alloc_child_array(int count)
{
	u16 slots = um_child_slots_for(count);
	size_t sz = ALIGN(sizeof(struct um_child_array) + slots * sizeof(u32), 8) +
		    count * sizeof(struct um_child);
	struct um_child_array *array = kmalloc(sz, GFP_KERNEL);

	if (array) {
		array->count = count;
		array->bucket_slots = slots;
	}
	return array;
}

static void um_rebuild_children(struct um_child_array *array,
				struct um_child_array *old,
				struct um_child extra, int skip)
{
	int count = old ? old->count : 0;
	struct um_child *entries = um_entries(array);
	u16 b;
	int i;

	if (!array->bucket_slots) {
		int at = 0;
		for (i = 0; i < count; i++)
			if (i != skip)
				entries[at++] = um_entries(old)[i];
		if (extra.leaf)
			entries[at] = extra;
		return;
	}

	memset(array->starts, 0, array->bucket_slots * sizeof(u32));
	for (i = 0; i < count; i++)
		if (i != skip)
			array->starts[um_child_bucket(array, um_entries(old)[i].hash)]++;
	if (extra.leaf)
		array->starts[um_child_bucket(array, extra.hash)]++;

	for (b = 1; b < array->bucket_slots; b++)
		array->starts[b] += array->starts[b - 1];

	for (i = count - 1; i >= 0; i--) {
		struct um_child *child;
		if (i == skip)
			continue;
		child = &um_entries(old)[i];
		entries[--array->starts[um_child_bucket(array, child->hash)]] = *child;
	}
	if (extra.leaf)
		entries[--array->starts[um_child_bucket(array, extra.hash)]] = extra;
}

static bool um_rules_need_readdir(struct um_leaf *leaf, struct um_rule_array *rules)
{
	int i;
	for (i = 0; i < rules->count; i++)
		if (um_rule_needs_readdir(leaf, &rules->rules[i]))
			return true;
	return false;
}

static void um_publish_child_view_locked(struct um_dir_node *dir_node,
					 struct um_child_array *children)
{
	struct um_child_array *old = rcu_dereference_protected(dir_node->children,
							       lockdep_is_held(&um_mutex));
	rcu_assign_pointer(dir_node->children, children);
	if (!children) {
		WRITE_ONCE(dir_node->readdir_count, 0);
		if (dir_node->pinned_dentry) {
			struct dentry *pinned = dir_node->pinned_dentry;
			dir_node->pinned_dentry = NULL;
			dput(pinned);
		}
	}
	if (old)
		kfree_rcu(old, rcu);
}

static int um_inject_child_locked(struct um_dir_node *dir_node, struct um_leaf *leaf,
				  const char *name, size_t name_len)
{
	struct um_child_array *array;
	struct um_child_array *old = rcu_dereference_protected(dir_node->children,
							       lockdep_is_held(&um_mutex));
	int count = old ? old->count : 0;
	struct um_child child;

	if (unlikely(!name_len || name_len > NAME_MAX))
		return -EINVAL;
	if (um_find_leaf_in_dir(dir_node, name, name_len))
		return -EEXIST;

	leaf->child_len = name_len;
	child.leaf = leaf;
	child.hash = um_name_hash(name, name_len);
	leaf->child_hash = (u16)child.hash;

	array = um_alloc_child_array(count + 1);
	if (!array)
		return -ENOMEM;

	if (old && old->bucket_slots && array->bucket_slots == old->bucket_slots) {
		u32 bucket = um_child_bucket(array, child.hash);
		u32 pos = old->starts[bucket + 1];
		u16 i;

		for (i = 0; i <= bucket; i++)
			array->starts[i] = old->starts[i];
		for (; i < array->bucket_slots; i++)
			array->starts[i] = old->starts[i] + 1;
		memcpy(um_entries(array), um_entries(old), pos * sizeof(struct um_child));
		um_entries(array)[pos] = child;
		memcpy(um_entries(array) + pos + 1, um_entries(old) + pos,
		       (count - pos) * sizeof(struct um_child));
	} else {
		um_rebuild_children(array, old, child, -1);
	}

	leaf->parent_dir = dir_node;
	atomic_inc(&dir_node->refs);
	if (um_rules_need_readdir(leaf, rcu_dereference_protected(leaf->rules,
								  lockdep_is_held(&um_mutex))))
		WRITE_ONCE(dir_node->readdir_count, dir_node->readdir_count + 1);
	um_publish_child_view_locked(dir_node, array);
	return 0;
}

struct um_dir_node *um_delete_child_locked(struct um_leaf *leaf, bool clear)
{
	struct um_dir_node *dir_node = leaf->parent_dir;
	struct um_child_array *old, *array = NULL;

	if (!dir_node)
		return NULL;
	old = rcu_dereference_protected(dir_node->children, lockdep_is_held(&um_mutex));
	if (!old)
		return dir_node;
	if (!clear) {
		u32 bucket = 0;
		int pos = 0, end = old->count;

		if (old->bucket_slots) {
			bucket = um_child_bucket(old, leaf->child_hash);
			pos = old->starts[bucket];
			end = old->starts[bucket + 1];
		}
		for (; pos < end && um_entries(old)[pos].leaf != leaf; pos++)
			;
		if (pos == end)
			return dir_node;
		if (old->count > 1) {
			int new_count = old->count - 1;
			array = um_alloc_child_array(new_count);
			if (!array)
				return ERR_PTR(-ENOMEM);
			if (array->bucket_slots && array->bucket_slots == old->bucket_slots) {
				u16 i;
				for (i = 0; i <= bucket; i++)
					array->starts[i] = old->starts[i];
				for (; i < array->bucket_slots; i++)
					array->starts[i] = old->starts[i] - 1;
				memcpy(um_entries(array), um_entries(old),
				       pos * sizeof(struct um_child));
				memcpy(um_entries(array) + pos, um_entries(old) + pos + 1,
				       (new_count - pos) * sizeof(struct um_child));
			} else {
				um_rebuild_children(array, old, (struct um_child){0}, pos);
			}
		}
	}
	um_publish_child_view_locked(dir_node, array);
	if (array && um_rules_need_readdir(leaf, rcu_dereference_protected(leaf->rules,
									   lockdep_is_held(&um_mutex))))
		WRITE_ONCE(dir_node->readdir_count, dir_node->readdir_count - 1);
	return dir_node;
}

int um_unwrap_virtual_backing(struct path *path)
{
	struct inode *inode = d_backing_inode(path->dentry);
	struct um_inode_info *info;
	struct path backing;

	if (!um_inode_is_virtual(inode))
		return 0;
	info = READ_ONCE(inode->i_private);
	if (!info || !info->r_path.dentry || !info->r_path.mnt)
		return -EINVAL;

	backing = info->r_path;
	path_get(&backing);
	path_put(path);
	*path = backing;
	return 0;
}

struct um_leaf *um_alloc_leaf(const char *path, u16 len, u32 hash)
{
	struct um_leaf *leaf = kzalloc(sizeof(*leaf) + len + 1, GFP_KERNEL);
	if (!leaf)
		return ERR_PTR(-ENOMEM);
	atomic_set(&leaf->refs, 1);
	memcpy(leaf->paths, path, len);
	leaf->v_len = len;
	leaf->v_hash = hash;
	leaf->v_ino = hash;
	return leaf;
}

void um_resolve_anchor_locked(struct um_leaf *leaf)
{
	struct path anchor;
	struct inode *inode;
	struct um_dir_ops *ops;
	struct um_dir_node *dir;

	if (kern_path(leaf->paths, LOOKUP_FOLLOW, &anchor))
		return;
	inode = d_backing_inode(anchor.dentry);
	if (!S_ISDIR(inode->i_mode)) {
		path_put(&anchor);
		return;
	}

	leaf->v_ino = inode->i_ino;
	d_drop(anchor.dentry);
	leaf->anchor = anchor;

	if (inode->i_op != &um_dir_iops) {
		ops = um_get_iop(smp_load_acquire(&inode->i_op));
		if (!ops)
			ops = um_get_fop(smp_load_acquire(&inode->i_fop));
		dir = ops ? ops->dir_node : NULL;
		if (dir && !READ_ONCE(dir->owner)) {
			leaf->this_dir = dir;
			atomic_inc(&dir->refs);
		}
	}
}

void um_free_leaf(struct um_leaf *leaf, bool deferred)
{
	if (leaf->anchor.dentry)
		path_put(&leaf->anchor);
	um_dir_put(leaf->this_dir);
	um_dir_put(leaf->parent_dir);
	if (deferred)
		kfree_rcu(leaf, rcu);
	else
		kfree(leaf);
}

void um_leaf_put(struct um_leaf *leaf)
{
	if (leaf && atomic_dec_and_test(&leaf->refs))
		um_free_leaf(leaf, true);
}

void um_rule_array_free(struct um_rule_array *arr)
{
	int i;
	for (i = 0; i < arr->count; i++) {
		if (arr->rules[i].r_path.dentry)
			path_put(&arr->rules[i].r_path);
		kfree(arr->rules[i].sym_target);
	}
	kfree(arr);
}

static void um_retire_array_locked(struct um_rule_array *arr)
{
	arr->next = um_retired_arrays;
	um_retired_arrays = arr;
	schedule_work(&um_reclaim_work);
}

void um_publish_rules_locked(struct um_leaf *leaf, struct um_rule_array *array,
			     struct um_rule_array *old)
{
	struct um_dir_node *parent = leaf->parent_dir;
	bool before = um_rules_need_readdir(leaf, old);
	bool after = um_rules_need_readdir(leaf, array);

	if (parent && !before && after)
		WRITE_ONCE(parent->readdir_count, parent->readdir_count + 1);
	rcu_assign_pointer(leaf->rules, array);
	if (parent && before && !after)
		WRITE_ONCE(parent->readdir_count, parent->readdir_count - 1);
	if (old != &um_virtual_parent_rules)
		um_retire_array_locked(old);
}

void um_retire_leaf_locked(struct um_leaf *leaf)
{
	struct um_rule_array *array = rcu_dereference_protected(leaf->rules,
								lockdep_is_held(&um_mutex));
	if (leaf->this_dir)
		WRITE_ONCE(leaf->this_dir->owner, NULL);
	RCU_INIT_POINTER(leaf->rules, NULL);
	leaf->next = um_retired_leaves;
	um_retired_leaves = leaf;
	if (array != &um_virtual_parent_rules)
		um_retire_array_locked(array);
	else
		schedule_work(&um_reclaim_work);
}

static void um_prepare_native_file(struct um_leaf *leaf, struct um_dir_node *dir_node,
				   const struct path *parent, const char *name)
{
	struct um_rule_array *rules;
	struct um_rule *rule;
	struct path path;
	struct inode *inode;

	switch (parent->dentry->d_sb->s_magic) {
#if defined(EROFS_SUPER_MAGIC_V1) && BITS_PER_LONG == 64
	case EROFS_SUPER_MAGIC_V1:
#endif
	case SQUASHFS_MAGIC:
		break;
	default:
		return;
	}
	rules = rcu_dereference_protected(leaf->rules, lockdep_is_held(&um_mutex));
	rule = &rules->rules[0];
	if (dir_node->owner || rule->flags || !rule->r_path.dentry ||
	    !S_ISREG(d_backing_inode(rule->r_path.dentry)->i_mode))
		return;
	if (vfs_path_lookup(parent->dentry, parent->mnt, name, 0, &path))
		return;
	inode = d_backing_inode(path.dentry);
	if (path.dentry->d_parent == parent->dentry && S_ISREG(inode->i_mode) &&
	    inode->i_nlink == 1) {
		leaf->v_ino = inode->i_ino;
		leaf->native_file = true;
	}
	path_put(&path);
}

int um_generate_virtual_topology(struct um_leaf *target, unsigned int uid)
{
	struct um_leaf *child = target, *parent;
	struct hlist_node *h_tmp;
	int len = target->v_len, err = 0;
	HLIST_HEAD(pending);

	while (len > 1) {
		int slash = len - 1;
		int parent_len, name_len;
		const char *name;
		u32 hash;

		while (slash > 0 && target->paths[slash] != '/')
			slash--;
		parent_len = slash ? slash : 1;
		name = target->paths + slash + 1;
		name_len = len - slash - 1;
		hash = um_name_hash(target->paths, parent_len);

		parent = um_find_leaf(target->paths, parent_len, hash);
		if (parent) {
			struct um_rule *rule = um_select_rule(parent, uid);
			if ((rule && !(rule->flags & UM_FLAG_IS_DIR)) || !parent->this_dir) {
				err = -ENOTDIR;
				break;
			}
			if (parent->anchor.dentry &&
			    (err = um_hijack_dir_ops(parent->this_dir,
						     d_backing_inode(parent->anchor.dentry))))
				break;
			err = um_inject_child_locked(parent->this_dir, child, name, name_len);
			if (!err && parent->anchor.dentry) {
				struct dentry *dentry = um_hash_and_lookup(parent->anchor.dentry,
									   &(struct qstr)QSTR_INIT(name, name_len));
				if (dentry) {
					d_drop(dentry);
					dput(dentry);
				}
			}
			break;
		}

		{
			char saved = target->paths[parent_len];
			struct path path;
			int found;

			target->paths[parent_len] = '\0';
			found = kern_path(target->paths, LOOKUP_FOLLOW, &path);
			target->paths[parent_len] = saved;
			if (!found) {
				struct inode *inode = d_backing_inode(path.dentry);
				struct um_dir_node *dir = NULL;
				bool virtual = inode->i_op == &um_dir_iops;

				if (!S_ISDIR(inode->i_mode)) {
					err = -ENOTDIR;
				} else if (virtual) {
					dir = ((struct um_inode_info *)inode->i_private)->dir_node;
					if (dir)
						atomic_inc(&dir->refs);
					else
						err = -EOPNOTSUPP;
				} else {
					struct um_dir_ops *ops = um_get_iop(smp_load_acquire(&inode->i_op));
					if (!ops)
						ops = um_get_fop(smp_load_acquire(&inode->i_fop));
					dir = ops ? ops->dir_node : NULL;
					if (dir)
						atomic_inc(&dir->refs);
					else
						dir = um_alloc_dir_node();
					if (!dir)
						err = -ENOMEM;
				}
				if (!err && !virtual) {
					um_prepare_native_file(child, dir, &path, name);
					err = um_hijack_dir_ops(dir, inode);
				}
				if (!err && !(err = um_inject_child_locked(dir, child, name, name_len))) {
					struct dentry *cd;
					if (!virtual && !dir->owner && !dir->pinned_dentry)
						dir->pinned_dentry = dget(path.dentry);
					cd = um_hash_and_lookup(path.dentry,
								&(struct qstr)QSTR_INIT(name, name_len));
					if (cd) {
						d_drop(cd);
						dput(cd);
					}
				}
				um_dir_put(dir);
				path_put(&path);
				break;
			}
		}

		parent = um_alloc_leaf(target->paths, parent_len, hash);
		if (IS_ERR(parent)) {
			err = PTR_ERR(parent);
			break;
		}
		parent->this_dir = um_alloc_dir_node();
		if (!parent->this_dir) {
			um_free_leaf(parent, false);
			err = -ENOMEM;
			break;
		}
		parent->this_dir->owner = parent;
		RCU_INIT_POINTER(parent->rules, &um_virtual_parent_rules);

		hlist_add_head(&parent->ht_node, &pending);
		err = um_inject_child_locked(parent->this_dir, child, name, name_len);
		if (err)
			break;
		child = parent;
		len = parent_len;
	}

	hlist_for_each_entry_safe(parent, h_tmp, &pending, ht_node) {
		hlist_del(&parent->ht_node);
		if (!err) {
			hash_add(um_leaves_ht, &parent->ht_node, parent->v_hash);
		} else {
			um_delete_child_locked(parent, false);
			um_retire_leaf_locked(parent);
		}
	}
	return err;
}

struct um_dir_node *um_detach_leaf_locked(struct um_leaf *leaf)
{
	struct um_dir_node *parent = um_delete_child_locked(leaf, false);

	if (IS_ERR(parent))
		return parent;
	hash_del(&leaf->ht_node);
	um_retire_leaf_locked(leaf);
	return parent;
}

int um_prune_empty_virtual_dirs_locked(struct um_dir_node *dir)
{
	struct um_leaf *leaf;

	while (dir && !rcu_access_pointer(dir->children) && (leaf = dir->owner)) {
		struct um_rule_array *rules = rcu_dereference_protected(leaf->rules,
									lockdep_is_held(&um_mutex));
		int i;

		if (!rules)
			break;
		for (i = 0; i < rules->count; i++)
			if (!(rules->rules[i].flags & UM_FLAG_VIRTUAL_DIR))
				break;
		if (i < rules->count)
			break;
		dir = um_detach_leaf_locked(leaf);
		if (IS_ERR(dir))
			return PTR_ERR(dir);
	}
	return 0;
}
