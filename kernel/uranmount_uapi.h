/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _URANMOUNT_UAPI_H
#define _URANMOUNT_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef __u64 um_u64;
typedef __u32 um_u32;
typedef __u16 um_u16;
#else
#include <stdint.h>
typedef uint64_t um_u64;
typedef uint32_t um_u32;
typedef uint16_t um_u16;
#endif

/* Wire-compatible with NoMount 4KB single-page key_type IPC */
#define UM_MAGIC_SIG 0x4E4F4D4F554E54ULL /* "NOMOUNT" */

#define UM_FLAG_IS_DIR      (1U << 0)
#define UM_FLAG_VIRTUAL_DIR (1U << 1)
#define UM_FLAG_WHITEOUT    (1U << 2)
#define UM_FLAG_OPAQUE      (1U << 3)
#define UM_FLAG_SYMLINK     (1U << 4)

enum um_cmd {
	UM_CMD_UNSPEC = 0,
	UM_CMD_GET_VERSION = 1,
	UM_CMD_ADD_RULE = 2,
	UM_CMD_DEL_RULE = 3,
	UM_CMD_ADD_UID = 4,
	UM_CMD_DEL_UID = 5,
	UM_CMD_CLEAR_ALL = 6,
	UM_CMD_CLEAR_RULES = 7,
	UM_CMD_CLEAR_UIDS = 8,
	UM_CMD_GET_LIST = 9,
	UM_CMD_GET_UIDS = 10,
	UM_CMD_BLOCK_ISOLATED_UIDS = 11,
	UM_CMD_GET_ISOLATED_STATE = 12,

	/* UranMount extensions */
	UM_CMD_GET_STATS = 32,
	UM_CMD_SELINUX_MODE = 33,
};

struct um_payload {
	um_u64 magic;
	um_u32 cmd;
	um_u32 target_uid;
	int status;
	um_u32 arg1;
	um_u32 data_size;
	char buffer[4068];
} __attribute__((packed));

struct um_rule_hdr {
	um_u32 flags;
	um_u32 uid;
	um_u32 uid_end;
	um_u32 deny_start;
	um_u32 deny_end;
	um_u16 v_len;
	um_u16 r_len;
} __attribute__((packed));

struct um_del_hdr {
	um_u32 uid;
	um_u32 uid_end;
	um_u32 deny_start;
	um_u32 deny_end;
	um_u16 v_len;
} __attribute__((packed));

struct um_stats {
	um_u64 lookup_hits;
	um_u64 open_hits;
	um_u64 selinux_fallbacks;
	um_u32 rules_count;
	um_u32 opaque_count;
	um_u32 whiteout_count;
	um_u32 symlink_count;
	um_u32 uid_count;
	um_u32 block_isolated;
	um_u32 selinux_mode;
	um_u32 nomount_alias;
} __attribute__((packed));

#endif /* _URANMOUNT_UAPI_H */
