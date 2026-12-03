// SPDX-License-Identifier: GPL-2.0
/*
 * UranMount Hybrid VFS Driver - Core state, key_type IPC, rule management, stats.
 */
#include <linux/init.h>
#include <linux/module.h>
#include "uranmount_core.h"

DEFINE_MUTEX(um_mutex);
struct um_uid_array __rcu *um_uids = NULL;
DEFINE_HASHTABLE(um_leaves_ht, UM_LEAF_HT_BITS);
LIST_HEAD(um_sb_list);
struct um_rule_array *um_retired_arrays = NULL;
struct um_leaf *um_retired_leaves = NULL;
bool um_shutdown_released = false;
bool um_block_isolated_uids = false;
bool um_selinux_mode = true;
bool um_nomount_alias_active = false;
const struct cred *um_service_cred = NULL;

atomic64_t um_stat_lookup_hits = ATOMIC64_INIT(0);
atomic64_t um_stat_open_hits = ATOMIC64_INIT(0);
atomic64_t um_stat_selinux_fallbacks = ATOMIC64_INIT(0);

struct um_rule_array um_virtual_parent_rules = {
	.count = 1,
	.rules = { { .flags = UM_FLAG_IS_DIR | UM_FLAG_VIRTUAL_DIR } },
};

void um_reclaim_fn(struct work_struct *work)
{
	struct um_rule_array *arrays;
	struct um_leaf *leaves;

	(void)work;
	mutex_lock(&um_mutex);
	arrays = um_retired_arrays;
	leaves = um_retired_leaves;
	um_retired_arrays = NULL;
	um_retired_leaves = NULL;
	mutex_unlock(&um_mutex);
	if (!arrays && !leaves)
		return;

	synchronize_rcu();
	while (arrays) {
		struct um_rule_array *arr = arrays;
		arrays = arr->next;
		um_rule_array_free(arr);
	}
	while (leaves) {
		struct um_leaf *leaf = leaves;
		leaves = leaf->next;
		um_leaf_put(leaf);
	}
}

DECLARE_WORK(um_reclaim_work, um_reclaim_fn);

void um_shutdown_release(void)
{
	if (READ_ONCE(um_shutdown_released))
		return;
	WRITE_ONCE(um_shutdown_released, true);
	um_clear_state(UM_CLEAR_UIDS | UM_CLEAR_RULES);
	flush_work(&um_reclaim_work);
}

/* --- UID Exclusion Array Management --- */

static int um_uid_add(uid_t target)
{
	struct um_uid_array *old, *new_arr;
	int count = 0, i;

	old = rcu_dereference_protected(um_uids, lockdep_is_held(&um_mutex));
	if (old) {
		count = old->count;
		for (i = 0; i < count; i++) {
			if (old->uids[i] == target)
				return -EEXIST;
		}
	}

	new_arr = kmalloc(sizeof(*new_arr) + (count + 1) * sizeof(uid_t), GFP_KERNEL);
	if (!new_arr)
		return -ENOMEM;

	new_arr->count = count + 1;
	if (old) {
		memcpy(new_arr->uids, old->uids, count * sizeof(uid_t));
		memcpy(new_arr->bloom_mask, old->bloom_mask, sizeof(new_arr->bloom_mask));
	} else {
		memset(new_arr->bloom_mask, 0, sizeof(new_arr->bloom_mask));
	}
	new_arr->uids[count] = target;
	um_uid_bloom_set(new_arr, target);
	rcu_assign_pointer(um_uids, new_arr);
	if (old)
		kfree_rcu(old, rcu);
	return 0;
}

static int um_uid_del(uid_t target)
{
	struct um_uid_array *old, *new_arr = NULL;
	int count, target_idx = -1, i;

	old = rcu_dereference_protected(um_uids, lockdep_is_held(&um_mutex));
	if (!old)
		return -ENOENT;
	count = old->count;
	for (i = 0; i < count; i++) {
		if (old->uids[i] == target) {
			target_idx = i;
			break;
		}
	}
	if (target_idx < 0)
		return -ENOENT;

	if (count > 1) {
		new_arr = kmalloc(sizeof(*new_arr) + (count - 1) * sizeof(uid_t), GFP_KERNEL);
		if (!new_arr)
			return -ENOMEM;
		new_arr->count = count - 1;
		if (target_idx > 0)
			memcpy(new_arr->uids, old->uids, target_idx * sizeof(uid_t));
		if (target_idx < count - 1)
			memcpy(new_arr->uids + target_idx, old->uids + target_idx + 1,
			       (count - target_idx - 1) * sizeof(uid_t));
		memset(new_arr->bloom_mask, 0, sizeof(new_arr->bloom_mask));
		for (i = 0; i < new_arr->count; i++)
			um_uid_bloom_set(new_arr, new_arr->uids[i]);
	}

	rcu_assign_pointer(um_uids, new_arr);
	kfree_rcu(old, rcu);
	return 0;
}

/* --- Rule Creation / Removal --- */

static bool um_rules_overlap(const struct um_rule *a, const struct um_rule *b)
{
	unsigned int lo = max(a->target_uid, b->target_uid);
	unsigned int hi = min(a->uid_end, b->uid_end);

	if (lo > hi)
		return false;
	if (a->deny_start > b->deny_start)
		swap(a, b);
	if (a->deny_start && a->deny_start <= lo && lo <= a->deny_end) {
		if (a->deny_end >= hi)
			return false;
		lo = a->deny_end + 1;
	}
	return !(b->deny_start && b->deny_start <= lo && b->deny_end >= hi);
}

static struct um_rule_array *um_alloc_rule_array(int count)
{
	struct um_rule_array *arr = kzalloc(sizeof(*arr) + count * sizeof(struct um_rule),
					    GFP_KERNEL);
	if (arr)
		arr->count = count;
	return arr;
}

static int um_copy_rule(struct um_rule *dst, const struct um_rule *src)
{
	*dst = *src;
	if (dst->r_path.dentry)
		path_get(&dst->r_path);
	if (src->sym_target) {
		dst->sym_target = kmemdup_nul(src->sym_target, src->sym_len, GFP_KERNEL);
		if (!dst->sym_target) {
			if (dst->r_path.dentry)
				path_put(&dst->r_path);
			dst->r_path.dentry = NULL;
			dst->r_path.mnt = NULL;
			return -ENOMEM;
		}
	}
	return 0;
}

static int um_prepare_rule(const char *r_path, u16 r_len, u32 flags,
			   unsigned int uid, unsigned int uid_end,
			   unsigned int deny_start, unsigned int deny_end,
			   struct um_rule *out)
{
	bool backed;

	if (flags & ~(UM_FLAG_VIRTUAL_DIR | UM_FLAG_WHITEOUT | UM_FLAG_OPAQUE | UM_FLAG_SYMLINK))
		return -EINVAL;
	if ((flags & UM_FLAG_WHITEOUT) &&
	    (flags & (UM_FLAG_VIRTUAL_DIR | UM_FLAG_OPAQUE | UM_FLAG_SYMLINK)))
		return -EINVAL;
	if ((flags & UM_FLAG_SYMLINK) &&
	    (flags & (UM_FLAG_VIRTUAL_DIR | UM_FLAG_OPAQUE | UM_FLAG_WHITEOUT)))
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	out->flags = flags;
	out->target_uid = uid;
	out->uid_end = uid_end;
	out->deny_start = deny_start;
	out->deny_end = deny_end;

	if (flags & UM_FLAG_SYMLINK) {
		if (!r_path || !r_len || r_len >= PATH_MAX)
			return -EINVAL;
		out->sym_target = kmemdup_nul(r_path, r_len, GFP_KERNEL);
		if (!out->sym_target)
			return -ENOMEM;
		out->sym_len = r_len;
		return 0;
	}

	backed = !(flags & (UM_FLAG_WHITEOUT | UM_FLAG_VIRTUAL_DIR));
	if (backed && !r_path)
		return -EINVAL;
	if (flags & UM_FLAG_VIRTUAL_DIR)
		out->flags |= UM_FLAG_IS_DIR;

	if (backed) {
		struct inode *inode;
		int err = kern_path(r_path, LOOKUP_FOLLOW, &out->r_path);
		if (err)
			return err;
		err = um_unwrap_virtual_backing(&out->r_path);
		if (err) {
			path_put(&out->r_path);
			return err;
		}
		inode = d_backing_inode(out->r_path.dentry);
		if (!inode || um_inode_is_virtual(inode) ||
		    (!S_ISDIR(inode->i_mode) && (flags & UM_FLAG_OPAQUE))) {
			path_put(&out->r_path);
			return -EINVAL;
		}
		err = um_hijack_superblock(out->r_path.dentry->d_sb, false);
		if (err) {
			path_put(&out->r_path);
			return err;
		}
		if (S_ISDIR(inode->i_mode))
			out->flags |= UM_FLAG_IS_DIR;
	}
	return 0;
}

static void um_release_rule(struct um_rule *r)
{
	if (r->r_path.dentry) {
		path_put(&r->r_path);
		r->r_path.dentry = NULL;
		r->r_path.mnt = NULL;
	}
	kfree(r->sym_target);
	r->sym_target = NULL;
}

static int um_add_rule_locked(const char *v_path, const char *r_path, u16 v_len, u16 r_len,
			      u32 flags, unsigned int uid, unsigned int uid_end,
			      unsigned int deny_start, unsigned int deny_end)
{
	struct um_rule new_rule;
	struct um_leaf *leaf;
	struct um_rule_array *old, *array;
	struct um_dir_node *new_dir = NULL;
	int pos = 0, count, new_count, err = 0, j = 0, i;
	bool fresh, replace = false;
	char *r_buf = NULL;
	u32 hash;

	if (READ_ONCE(um_shutdown_released))
		return -ESHUTDOWN;

	while (v_len > 1 && v_path[v_len - 1] == '/')
		v_len--;
	if (v_len <= 1 || v_path[0] != '/' || uid > uid_end)
		return -EINVAL;
	for (i = 1; i < v_len; i++) {
		u16 start = i;
		u16 len;
		while (i < v_len && v_path[i] != '/') {
			if (!v_path[i])
				return -EINVAL;
			i++;
		}
		len = i - start;
		if (!len || (len <= 2 && v_path[start] == '.' && (len == 1 || v_path[start + 1] == '.')))
			return -EINVAL;
	}

	if (deny_start || deny_end) {
		if (!deny_start || !deny_end)
			return -EINVAL;
		if (deny_start > deny_end) {
			unsigned int t = deny_start;
			deny_start = deny_end;
			deny_end = t;
		}
		if (deny_start < uid || deny_end > uid_end)
			return -EINVAL;
	}

	if (r_path && r_len) {
		r_buf = kmemdup_nul(r_path, r_len, GFP_KERNEL);
		if (!r_buf)
			return -ENOMEM;
	}

	err = um_prepare_rule(r_buf, r_len, flags, uid, uid_end, deny_start, deny_end, &new_rule);
	kfree(r_buf);
	if (err)
		return err;

	hash = um_name_hash(v_path, v_len);
	leaf = um_find_leaf(v_path, v_len, hash);
	fresh = !leaf;
	if (fresh) {
		leaf = um_alloc_leaf(v_path, v_len, hash);
		if (IS_ERR(leaf)) {
			err = PTR_ERR(leaf);
			goto out_rule;
		}
	}

	if (fresh && (new_rule.flags & UM_FLAG_IS_DIR))
		um_resolve_anchor_locked(leaf);

	old = rcu_dereference_protected(leaf->rules, lockdep_is_held(&um_mutex));
	count = old ? old->count : 0;

	if (uid == 0 && uid_end == 0) {
		replace = count && old->uid_count != count;
	} else {
		while (pos < count &&
		       (old->rules[pos].target_uid < uid ||
			(old->rules[pos].target_uid == uid && old->rules[pos].uid_end < uid_end)))
			pos++;
		replace = pos < count && old->rules[pos].target_uid == uid &&
			  old->rules[pos].uid_end == uid_end;
		if (!replace && old) {
			for (i = count - old->uid_count; i < count; i++) {
				if (um_rules_overlap(&old->rules[i], &new_rule)) {
					err = -EEXIST;
					goto out_leaf;
				}
			}
		}
	}

	new_count = count + !replace;
	if ((new_rule.flags & UM_FLAG_IS_DIR) && !leaf->this_dir) {
		new_dir = um_alloc_dir_node();
		if (!new_dir) {
			err = -ENOMEM;
			goto out_leaf;
		}
	}

	array = um_alloc_rule_array(new_count);
	if (!array) {
		err = -ENOMEM;
		goto out_dir;
	}

	for (i = 0; i < pos; i++, j++) {
		err = um_copy_rule(&array->rules[j], &old->rules[i]);
		if (err)
			goto out_array;
	}
	array->rules[j++] = new_rule;
	for (i = pos + replace; i < count; i++, j++) {
		err = um_copy_rule(&array->rules[j], &old->rules[i]);
		if (err)
			goto out_array;
	}
	array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

	if (new_dir)
		leaf->this_dir = new_dir;
	if (fresh) {
		RCU_INIT_POINTER(leaf->rules, array);
		if (leaf->this_dir && !READ_ONCE(leaf->this_dir->owner))
			smp_store_release(&leaf->this_dir->owner, leaf);
		err = um_generate_virtual_topology(leaf, uid);
		if (err) {
			um_delete_child_locked(leaf, false);
			um_retire_leaf_locked(leaf);
			return err;
		}
		hash_add(um_leaves_ht, &leaf->ht_node, leaf->v_hash);
	} else {
		if (new_dir)
			smp_store_release(&new_dir->owner, leaf);
		um_publish_rules_locked(leaf, array, old);
	}
	return 0;

out_array:
	um_rule_array_free(array);
	goto out_dir_no_free_new_rule;
out_dir:
	um_dir_put(new_dir);
out_leaf:
	if (fresh)
		um_free_leaf(leaf, false);
out_rule:
	um_release_rule(&new_rule);
	return err;
out_dir_no_free_new_rule:
	um_dir_put(new_dir);
	if (fresh)
		um_free_leaf(leaf, false);
	return err;
}

int um_del_rule_locked(const char *path, u16 len, unsigned int uid,
		       unsigned int uid_end, unsigned int deny_start,
		       unsigned int deny_end)
{
	struct um_leaf *leaf;
	struct um_rule_array *old, *array;
	int pos = 0, new_count, i, j, err;
	bool stub_virtual = false;

	while (len > 1 && path[len - 1] == '/')
		len--;
	leaf = um_find_leaf(path, len, um_name_hash(path, len));
	if (!leaf)
		return 0;
	old = rcu_dereference_protected(leaf->rules, lockdep_is_held(&um_mutex));
	if (!old)
		return 0;

	while (pos < old->count &&
	       (old->rules[pos].target_uid != uid || old->rules[pos].uid_end != uid_end ||
		old->rules[pos].deny_start != deny_start || old->rules[pos].deny_end != deny_end))
		pos++;
	if (pos == old->count)
		return 0;

	if (leaf->this_dir && rcu_access_pointer(leaf->this_dir->children) &&
	    ((old->rules[pos].flags & UM_FLAG_IS_DIR) || !pos || old->uid_count == old->count)) {
		if (old->rules[pos].flags & UM_FLAG_VIRTUAL_DIR)
			return 0;
		if (!old->uid_count) {
			um_publish_rules_locked(leaf, &um_virtual_parent_rules, old);
			return 0;
		}
		stub_virtual = true;
	}

	if (!stub_virtual && old->count == 1) {
		struct um_dir_node *parent = um_detach_leaf_locked(leaf);
		if (IS_ERR(parent))
			return PTR_ERR(parent);
		return um_prune_empty_virtual_dirs_locked(parent);
	}

	new_count = stub_virtual ? old->count : old->count - 1;
	array = um_alloc_rule_array(new_count);
	if (!array)
		return -ENOMEM;

	for (i = 0; i < pos; i++) {
		err = um_copy_rule(&array->rules[i], &old->rules[i]);
		if (err) {
			um_rule_array_free(array);
			return err;
		}
	}
	if (stub_virtual) {
		array->rules[pos] = (struct um_rule){
			.target_uid = uid,
			.uid_end = uid_end,
			.deny_start = deny_start,
			.deny_end = deny_end,
			.flags = UM_FLAG_IS_DIR | UM_FLAG_VIRTUAL_DIR,
		};
	}
	for (i = pos + 1, j = pos + stub_virtual; i < old->count; i++, j++) {
		err = um_copy_rule(&array->rules[j], &old->rules[i]);
		if (err) {
			um_rule_array_free(array);
			return err;
		}
	}
	array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

	um_publish_rules_locked(leaf, array, old);
	return 0;
}

void um_clear_state(unsigned int clear_flags)
{
	mutex_lock(&um_mutex);
	if (clear_flags & UM_CLEAR_UIDS) {
		struct um_uid_array *old = rcu_dereference_protected(um_uids,
								     lockdep_is_held(&um_mutex));
		RCU_INIT_POINTER(um_uids, NULL);
		if (old)
			kfree_rcu(old, rcu);
	}
	if (clear_flags & UM_CLEAR_RULES) {
		struct um_leaf *leaf;
		struct hlist_node *tmp;
		int bkt;

		hash_for_each_safe(um_leaves_ht, bkt, tmp, leaf, ht_node) {
			um_delete_child_locked(leaf, true);
			hash_del(&leaf->ht_node);
			um_retire_leaf_locked(leaf);
		}
	}
	if (clear_flags & UM_CLEAR_EXIT)
		um_restore_superblocks();
	mutex_unlock(&um_mutex);
}

/* --- Stats Collection --- */

static void um_collect_stats(struct um_stats *st)
{
	struct um_leaf *leaf;
	struct um_uid_array *uarr;
	int bkt;

	memset(st, 0, sizeof(*st));
	st->lookup_hits = (um_u64)atomic64_read(&um_stat_lookup_hits);
	st->open_hits = (um_u64)atomic64_read(&um_stat_open_hits);
	st->selinux_fallbacks = (um_u64)atomic64_read(&um_stat_selinux_fallbacks);
	st->block_isolated = READ_ONCE(um_block_isolated_uids) ? 1 : 0;
	st->selinux_mode = READ_ONCE(um_selinux_mode) ? 1 : 0;
	st->nomount_alias = READ_ONCE(um_nomount_alias_active) ? 1 : 0;

	mutex_lock(&um_mutex);
	uarr = rcu_dereference_protected(um_uids, lockdep_is_held(&um_mutex));
	st->uid_count = uarr ? (um_u32)uarr->count : 0;
	hash_for_each(um_leaves_ht, bkt, leaf, ht_node) {
		struct um_rule_array *rules = rcu_dereference_protected(leaf->rules,
									lockdep_is_held(&um_mutex));
		int i;
		if (!rules)
			continue;
		for (i = 0; i < rules->count; i++) {
			u32 f = rules->rules[i].flags;
			if (f & UM_FLAG_VIRTUAL_DIR)
				continue;
			st->rules_count++;
			if (f & UM_FLAG_OPAQUE)
				st->opaque_count++;
			if (f & UM_FLAG_WHITEOUT)
				st->whiteout_count++;
			if (f & UM_FLAG_SYMLINK)
				st->symlink_count++;
		}
	}
	mutex_unlock(&um_mutex);
}

/* --- Keyring IPC API --- */

#define UM_LIST_SKIP_BITS 20
#define UM_LIST_IDX_MASK ((1U << UM_LIST_SKIP_BITS) - 1U)

static int um_process_payload(unsigned long user_addr)
{
	struct um_payload *payload;
	struct page *page;
	unsigned long pg_off = offset_in_page(user_addr);
	char *buf_ptr, *buf_end;

	BUILD_BUG_ON(UM_LEAF_HT_BITS + UM_LIST_SKIP_BITS > 32);

	if (pg_off + sizeof(*payload) > PAGE_SIZE ||
	    get_user_pages_fast(user_addr, 1, FOLL_WRITE, &page) != 1)
		return -EFAULT;

	payload = (struct um_payload *)((char *)kmap(page) + pg_off);
	if (payload->magic != UM_MAGIC_SIG) {
		kunmap(page);
		put_page(page);
		return -EFAULT;
	}

	if (!READ_ONCE(um_service_cred) && capable(CAP_SYS_ADMIN)) {
		mutex_lock(&um_mutex);
		if (!um_service_cred)
			WRITE_ONCE(um_service_cred, get_cred(current_cred()));
		mutex_unlock(&um_mutex);
	}

	payload->status = 0;

	switch (payload->cmd) {
	case UM_CMD_GET_VERSION: {
		size_t vlen = strlen(URANMOUNT_PROTO_VER);
		if (vlen >= sizeof(payload->buffer))
			vlen = sizeof(payload->buffer) - 1;
		memcpy(payload->buffer, URANMOUNT_PROTO_VER, vlen);
		payload->data_size = (um_u32)vlen;
		break;
	}

	case UM_CMD_ADD_RULE: {
		unsigned int data_size = payload->data_size, offset = payload->arg1;
		if (data_size > sizeof(payload->buffer) || offset > data_size) {
			payload->status = -EINVAL;
			break;
		}
		buf_ptr = payload->buffer + offset;
		buf_end = payload->buffer + data_size;
		mutex_lock(&um_mutex);
		while (buf_ptr < buf_end) {
			struct um_rule_hdr h;
			int err;
			if ((size_t)(buf_end - buf_ptr) < sizeof(h)) {
				if (!payload->status)
					payload->status = -EINVAL;
				break;
			}
			h = *(struct um_rule_hdr *)buf_ptr;
			if (unlikely(!h.v_len || h.v_len >= PATH_MAX || h.r_len >= PATH_MAX) ||
			    (size_t)(h.v_len + h.r_len) > (size_t)(buf_end - buf_ptr) - sizeof(h)) {
				if (!payload->status)
					payload->status = -EINVAL;
				break;
			}
			buf_ptr += sizeof(h);
			err = um_add_rule_locked(buf_ptr, buf_ptr + h.v_len, h.v_len, h.r_len,
						 h.flags, h.uid, h.uid_end,
						 h.deny_start, h.deny_end);
			if (!payload->status)
				payload->status = err;
			buf_ptr += (size_t)h.v_len + (size_t)h.r_len;
		}
		mutex_unlock(&um_mutex);
		payload->arg1 = (um_u32)(buf_ptr - payload->buffer);
		break;
	}

	case UM_CMD_DEL_RULE: {
		unsigned int data_size = payload->data_size, offset = payload->arg1;
		if (data_size > sizeof(payload->buffer) || offset > data_size) {
			payload->status = -EINVAL;
			break;
		}
		buf_ptr = payload->buffer + offset;
		buf_end = payload->buffer + data_size;
		mutex_lock(&um_mutex);
		while (buf_ptr < buf_end) {
			struct um_del_hdr h;
			int err;
			if ((size_t)(buf_end - buf_ptr) < sizeof(h)) {
				payload->status = -EINVAL;
				break;
			}
			h = *(struct um_del_hdr *)buf_ptr;
			if (!h.v_len || h.v_len > (size_t)(buf_end - buf_ptr) - sizeof(h)) {
				payload->status = -EINVAL;
				break;
			}
			buf_ptr += sizeof(h);
			err = um_del_rule_locked(buf_ptr, h.v_len, h.uid, h.uid_end,
						 h.deny_start, h.deny_end);
			if (!payload->status)
				payload->status = err;
			buf_ptr += h.v_len;
		}
		mutex_unlock(&um_mutex);
		payload->arg1 = (um_u32)(buf_ptr - payload->buffer);
		break;
	}

	case UM_CMD_ADD_UID:
		mutex_lock(&um_mutex);
		payload->status = um_uid_add(payload->target_uid);
		mutex_unlock(&um_mutex);
		break;

	case UM_CMD_DEL_UID:
		mutex_lock(&um_mutex);
		payload->status = um_uid_del(payload->target_uid);
		mutex_unlock(&um_mutex);
		break;

	case UM_CMD_BLOCK_ISOLATED_UIDS:
		WRITE_ONCE(um_block_isolated_uids, payload->arg1 != 0);
		break;

	case UM_CMD_GET_ISOLATED_STATE:
		payload->buffer[0] = READ_ONCE(um_block_isolated_uids) ? '1' : '0';
		payload->buffer[1] = '\n';
		payload->data_size = 2;
		break;

	case UM_CMD_CLEAR_ALL:
	case UM_CMD_CLEAR_UIDS:
	case UM_CMD_CLEAR_RULES:
		um_clear_state((payload->cmd == UM_CMD_CLEAR_ALL) ? (UM_CLEAR_UIDS | UM_CLEAR_RULES) :
			       (payload->cmd == UM_CMD_CLEAR_UIDS) ? UM_CLEAR_UIDS : UM_CLEAR_RULES);
		break;

	case UM_CMD_GET_LIST: {
		u32 start_bkt = payload->arg1 >> UM_LIST_SKIP_BITS;
		u32 skip = payload->arg1 & UM_LIST_IDX_MASK;
		u32 bkt, bkt_idx = 0, next_arg = ~0U;

		if (start_bkt >= HASH_SIZE(um_leaves_ht)) {
			payload->data_size = 0;
			payload->arg1 = ~0U;
			break;
		}
		buf_ptr = payload->buffer;
		buf_end = payload->buffer + sizeof(payload->buffer);

		mutex_lock(&um_mutex);
		for (bkt = start_bkt; bkt < HASH_SIZE(um_leaves_ht); bkt++) {
			struct um_leaf *leaf;
			bkt_idx = 0;
			hlist_for_each_entry(leaf, &um_leaves_ht[bkt], ht_node) {
				struct um_rule_array *rules = rcu_dereference_protected(
					leaf->rules, lockdep_is_held(&um_mutex));
				int i;
				if (!rules)
					continue;
				for (i = 0; i < rules->count; i++, bkt_idx++) {
					struct um_rule *r = &rules->rules[i];
					char *p = NULL;
					int r_len_str = 0;
					size_t head_len;

					if (bkt == start_bkt && bkt_idx < skip)
						continue;

					head_len = sizeof(struct um_rule_hdr) + leaf->v_len;
					if (head_len > (size_t)(buf_end - buf_ptr))
						goto list_full;
					if ((r->flags & UM_FLAG_SYMLINK) && r->sym_target) {
						r_len_str = r->sym_len;
						if (head_len + r_len_str > (size_t)(buf_end - buf_ptr))
							goto list_full;
						memcpy(buf_ptr + head_len, r->sym_target, r_len_str);
					} else if (r->r_path.dentry) {
						p = d_path(&r->r_path, buf_ptr + head_len,
							   (int)(buf_end - (buf_ptr + head_len)));
						if (IS_ERR(p)) {
							if (PTR_ERR(p) == -ENAMETOOLONG)
								goto list_full;
							payload->status = (int)PTR_ERR(p);
							goto list_done;
						}
						r_len_str = (int)strnlen(p, (size_t)(buf_end - p));
						if (head_len + r_len_str > (size_t)(buf_end - buf_ptr))
							goto list_full;
						if (p != buf_ptr + head_len)
							memmove(buf_ptr + head_len, p, r_len_str);
					}

					*(struct um_rule_hdr *)buf_ptr = (struct um_rule_hdr){
						.flags = r->flags,
						.v_len = leaf->v_len,
						.r_len = (um_u16)r_len_str,
						.uid = r->target_uid,
						.uid_end = r->uid_end,
						.deny_start = r->deny_start,
						.deny_end = r->deny_end,
					};
					buf_ptr += sizeof(struct um_rule_hdr);
					memcpy(buf_ptr, leaf->paths, leaf->v_len);
					buf_ptr += leaf->v_len + r_len_str;
				}
			}
		}
		goto list_done;
	list_full:
		if (buf_ptr == payload->buffer)
			payload->status = -ENAMETOOLONG;
		next_arg = (bkt << UM_LIST_SKIP_BITS) | (bkt_idx & UM_LIST_IDX_MASK);
	list_done:
		mutex_unlock(&um_mutex);
		payload->data_size = (um_u32)(buf_ptr - payload->buffer);
		payload->arg1 = next_arg;
		break;
	}

	case UM_CMD_GET_UIDS: {
		um_u32 *out = (um_u32 *)payload->buffer;
		um_u32 start_idx = payload->arg1;
		struct um_uid_array *arr;
		int count = 0;

		um_rcu_guard();
		arr = rcu_dereference(um_uids);
		if (arr) {
			while (start_idx < (um_u32)arr->count &&
			       count < (int)(sizeof(payload->buffer) / sizeof(*out))) {
				out[count++] = arr->uids[start_idx++];
			}
		}
		payload->data_size = (um_u32)(count * sizeof(*out));
		payload->arg1 = (arr && start_idx < (um_u32)arr->count) ? start_idx : ~0U;
		break;
	}

	case UM_CMD_GET_STATS: {
		struct um_stats st;
		um_collect_stats(&st);
		memcpy(payload->buffer, &st, sizeof(st));
		payload->data_size = sizeof(st);
		break;
	}

	case UM_CMD_SELINUX_MODE:
		if (payload->arg1 == 0 || payload->arg1 == 1)
			WRITE_ONCE(um_selinux_mode, payload->arg1 != 0);
		payload->arg1 = READ_ONCE(um_selinux_mode) ? 1U : 0U;
		payload->buffer[0] = payload->arg1 ? '1' : '0';
		payload->buffer[1] = '\n';
		payload->data_size = 2;
		break;

	default:
		payload->status = -EINVAL;
		break;
	}

	kunmap(page);
	set_page_dirty_lock(page);
	put_page(page);
	return 0;
}

static int um_key_preparse(struct key_preparsed_payload *prep)
{
	unsigned long user_addr = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (prep->datalen == 8)
		user_addr = *(const u64 *)prep->data;
	else if (prep->datalen == 4)
		user_addr = *(const u32 *)prep->data;
	else
		return -EINVAL;
	if (user_addr)
		um_process_payload(user_addr);
	return -ECANCELED;
}

static int um_key_instantiate(struct key *key, struct key_preparsed_payload *prep)
{
	(void)key;
	(void)prep;
	return -EINVAL;
}

static void um_key_free_preparse(struct key_preparsed_payload *prep)
{
	(void)prep;
}

static struct key_type um_key_uranmount = {
	.name = "uranmount",
	.preparse = um_key_preparse,
	.free_preparse = um_key_free_preparse,
	.instantiate = um_key_instantiate,
};

static struct key_type um_key_nomount = {
	.name = "nomount",
	.preparse = um_key_preparse,
	.free_preparse = um_key_free_preparse,
	.instantiate = um_key_instantiate,
};

static int __init uranmount_init(void)
{
	int ret;

	ret = register_key_type(&um_key_uranmount);
	if (ret) {
		um_err("failed to register uranmount key_type (%d)\n", ret);
		return ret;
	}

	ret = register_key_type(&um_key_nomount);
	if (ret == 0) {
		um_nomount_alias_active = true;
	} else {
		um_info("nomount key_type already registered (%d), continuing with uranmount IPC only\n",
			ret);
		um_nomount_alias_active = false;
	}

	um_info("loaded %s (nomount_alias=%d)\n", URANMOUNT_VERSION, um_nomount_alias_active);
	return 0;
}

static void __exit uranmount_exit(void)
{
	if (um_nomount_alias_active)
		unregister_key_type(&um_key_nomount);
	unregister_key_type(&um_key_uranmount);

	um_clear_state(UM_CLEAR_UIDS | UM_CLEAR_RULES | UM_CLEAR_EXIT);
	flush_work(&um_reclaim_work);
	rcu_barrier();

	if (um_service_cred) {
		put_cred(um_service_cred);
		um_service_cred = NULL;
	}
	um_info("unloaded\n");
}

MODULE_LICENSE("GPL");
MODULE_VERSION(URANMOUNT_VERSION);
MODULE_AUTHOR("UIRAN23");
MODULE_DESCRIPTION("UranMount Hybrid VFS Driver (" URANMOUNT_VERSION ")");

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_EXPORT_ONLY");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_EXPORT_ONLY);
#endif

module_init(uranmount_init);
module_exit(uranmount_exit);
