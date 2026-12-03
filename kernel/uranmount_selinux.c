// SPDX-License-Identifier: GPL-2.0
/*
 * UranMount kernel SELinux xattr resolver.
 * Inherits stock anchor/parent contexts or falls back to partition-appropriate
 * SELinux labels when module backing files carry adb_data_file / unlabeled.
 */
#include "uranmount_core.h"

static bool um_selinux_ctx_usable(const char *ctx, size_t len)
{
	if (!ctx || len < 11)
		return false;
	if (strncmp(ctx, "u:object_r:", 11) != 0)
		return false;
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
		return false;
	return true;
}

static const char *um_partition_fallback_ctx(const char *vpath)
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

static int um_read_dentry_selinux(struct dentry *d, char *out, size_t out_sz)
{
	ssize_t n;
	size_t raw_len;

	if (!d || d_is_negative(d))
		return -ENODATA;

	n = um_vfs_getxattr(d, d_backing_inode(d), "security.selinux", out, out_sz - 1);
	if (n <= 0 || n >= (ssize_t)out_sz)
		return -ENODATA;

	raw_len = out[n - 1] ? (size_t)n : (size_t)(n - 1);
	if (!raw_len)
		return -ENODATA;
	out[raw_len] = '\0';
	if (!um_selinux_ctx_usable(out, raw_len))
		return -ENODATA;
	return (int)(raw_len + 1);
}

static int um_copy_ctx_out(const char *ctx, size_t len, void *buffer, size_t size)
{
	if (!size)
		return (int)len;
	if (size < len)
		return -ERANGE;
	memcpy(buffer, ctx, len);
	return (int)len;
}

int um_resolve_selinux_xattr(struct inode *v_inode, struct dentry *v_dentry,
			     void *buffer, size_t size)
{
	struct um_inode_info *info = READ_ONCE(v_inode->i_private);
	struct um_leaf *leaf = NULL;
	const char *vpath = NULL;
	const char *def;
	size_t dlen;
	char sbuf[256];
	int len;

	if (unlikely(!info))
		return -ENODATA;

	if (v_inode->i_op == &um_file_iops || v_inode->i_op == &um_lnk_iops)
		leaf = info->leaf;
	else if (v_inode->i_op == &um_dir_iops && info->dir_node)
		leaf = READ_ONCE(info->dir_node->owner);

	if (leaf)
		vpath = leaf->paths;

	/* 1. Try explicit/usable label on backing file first */
	if (info->r_path.dentry) {
		ssize_t n = um_vfs_getxattr(info->r_path.dentry,
					    d_inode(info->r_path.dentry),
					    "security.selinux",
					    size ? buffer : NULL, size);
		if (!READ_ONCE(um_selinux_mode))
			return (int)n;

		len = um_read_dentry_selinux(info->r_path.dentry, sbuf, sizeof(sbuf));
		if (len > 0) {
			if (n >= 0 && size == 0)
				return (int)n;
			return um_copy_ctx_out(sbuf, (size_t)len, buffer, size);
		}
	} else if (!READ_ONCE(um_selinux_mode)) {
		return -ENODATA;
	}

	/* 2. Inherit from stock replaced anchor directory */
	if (leaf && leaf->anchor.dentry) {
		len = um_read_dentry_selinux(leaf->anchor.dentry, sbuf, sizeof(sbuf));
		if (len > 0) {
			atomic64_inc(&um_stat_selinux_fallbacks);
			return um_copy_ctx_out(sbuf, (size_t)len, buffer, size);
		}
	}

	/* 3. Inherit from non-virtual parent directory on target mount */
	if (v_dentry) {
		struct dentry *parent = dget_parent(v_dentry);
		if (parent) {
			struct inode *p_inode = d_backing_inode(parent);
			if (p_inode && !um_inode_is_virtual(p_inode)) {
				len = um_read_dentry_selinux(parent, sbuf, sizeof(sbuf));
				if (len > 0) {
					dput(parent);
					atomic64_inc(&um_stat_selinux_fallbacks);
					return um_copy_ctx_out(sbuf, (size_t)len, buffer, size);
				}
			}
			dput(parent);
		}
	}

	/* 4. Partition-level fallback context */
	def = um_partition_fallback_ctx(vpath);
	dlen = strlen(def) + 1;
	atomic64_inc(&um_stat_selinux_fallbacks);
	return um_copy_ctx_out(def, dlen, buffer, size);
}
