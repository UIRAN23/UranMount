#!/system/bin/sh
# Shared runtime helpers for UranMount metamodule scripts.

UM_DATA="/data/adb/uranmount"
UM_BIN="$MODDIR/bin/uranmount"
LOADER="$UM_BIN"
BOOT_SEMAPHORE="$UM_DATA/.booting"
LKM_LOG="$UM_DATA/lkm_load.log"
PROP_FILE="$MODDIR/module.prop"
BASE_DESC="Hybrid VFS + OverlayFS Metamodule powered by UranMount Kernel Engine."

klog()     { echo "<6>uranmount: $*" > /dev/kmsg 2>/dev/null || true; }
klogwarn() { echo "<4>uranmount: $*" > /dev/kmsg 2>/dev/null || true; }
klogerr()  { echo "<3>uranmount: $*" > /dev/kmsg 2>/dev/null || true; }

set_desc() {
    [ -f "$PROP_FILE" ] || return 0
    local safe
    safe=$(printf '%s' "$1" | tr -d '#\r\n' | sed 's/&/\\&/g')
    sed -i "s#^description=.*#description=${safe}#" "$PROP_FILE" 2>/dev/null || true
}

_lock_acquire() {
    local n=0
    [ -x "$UM_BIN" ] || return 1
    command exec 9>>"$1" || return 1
    until "$UM_BIN" --try-lock <&9; do
        if [ "$?" -ne 1 ] || [ "$((n += 1))" -ge "$2" ]; then
            _lock_release
            return 1
        fi
        sleep 1
    done
}

_lock_release() {
    exec 9>&- 2>/dev/null || true
}

cfg_get() {
    [ -f "$UM_DATA/config.prop" ] || return 0
    sed -n "s/^$1=//p" "$UM_DATA/config.prop" | head -n 1 | tr -d ' \r\n'
}

susfs_hide_self() {
    [ -e /proc/susfs_hide_modules ] || return 0
    [ "$(cfg_get susfs_hide)" = "0" ] && return 0
    printf 'add uranmount\n' > /proc/susfs_hide_modules 2>/dev/null || true
}

bootloop_check() {
    [ -d "$UM_DATA" ] || mkdir -p "$UM_DATA"
    if ! _lock_acquire "$UM_DATA/.boot.flock" 15; then
        klogwarn "failed to acquire boot lock"
        return 0
    fi

    local current prev
    current=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    [ -z "$current" ] && current="fallback-$(date +%s)"

    if [ -f "$BOOT_SEMAPHORE" ] && [ -s "$BOOT_SEMAPHORE" ]; then
        prev=$(cat "$BOOT_SEMAPHORE" 2>/dev/null || echo "MISSING")
        if [ "$prev" != "$current" ]; then
            klogerr "Interrupted boot detected (prev=$prev current=$current); switching VFS to safe fallback"
            touch "$UM_DATA/vfs_disabled"
            rm -f "$BOOT_SEMAPHORE"
            _lock_release
            set_desc "[Bootloop Guard -> OverlayFS] $BASE_DESC"
            return 1
        fi
    else
        echo "$current" > "$BOOT_SEMAPHORE" 2>/dev/null || true
    fi

    _lock_release
    return 0
}

_find_root_insmod_cmd() {
    local cand=""
    for cand in /data/adb/ksud /data/adb/ksu/bin/ksud "$(command -v ksud 2>/dev/null)" \
                /data/adb/apd /data/adb/ap/bin/apd "$(command -v apd 2>/dev/null)"; do
        [ -n "$cand" ] && [ -x "$cand" ] || continue
        if "$cand" -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}

_log_lkm_init() {
    mkdir -p "$UM_DATA" 2>/dev/null || true
    {
        echo "=== UranMount LKM Load ($(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo boot)) ==="
        echo "kernel: $(uname -r 2>/dev/null)"
        echo "phase: ${1:-boot}"
    } > "$LKM_LOG" 2>/dev/null || true
}

_log_lkm_append() {
    printf '%s\n' "$*" >> "$LKM_LOG" 2>/dev/null || true
}

load_ko() {
    local ko_path="$1" out="" rc=1 root_cmd=""
    [ -f "$ko_path" ] || {
        _log_lkm_append "error: missing $ko_path"
        return 1
    }
    _log_lkm_append "module: $ko_path"

    if root_cmd=$(_find_root_insmod_cmd); then
        out=$("$root_cmd" insmod "$ko_path" 2>&1)
        rc=$?
        _log_lkm_append "try $root_cmd insmod (rc=$rc): ${out:-ok}"
        if "$UM_BIN" version >/dev/null 2>&1; then
            _log_lkm_append "status: active via $root_cmd ($("$UM_BIN" version 2>/dev/null))"
            return 0
        fi
        case "$out" in
            *"File exists"*) ;;
            *) rmmod uranmount 2>/dev/null || true ;;
        esac
        klogwarn "$root_cmd insmod failed, trying lkm_loader"
    fi

    if [ -x "$MODDIR/lkm/lkm_loader" ]; then
        out=$("$MODDIR/lkm/lkm_loader" "$ko_path" 2>&1)
        rc=$?
        _log_lkm_append "try lkm_loader (rc=$rc): ${out:-ok}"
        if "$UM_BIN" version >/dev/null 2>&1; then
            _log_lkm_append "status: active via lkm_loader ($("$UM_BIN" version 2>/dev/null))"
            return 0
        fi
        klogerr "lkm_loader failed (rc=$rc): $out"
    fi

    if [ -x /system/bin/insmod ]; then
        out=$(/system/bin/insmod "$ko_path" 2>&1)
        rc=$?
        _log_lkm_append "try /system/bin/insmod (rc=$rc): ${out:-ok}"
        if "$UM_BIN" version >/dev/null 2>&1; then
            _log_lkm_append "status: active via insmod ($("$UM_BIN" version 2>/dev/null))"
            return 0
        fi
    fi

    _log_lkm_append "status: unavailable (falling back to OverlayFS ext4 image)"
    return 1
}

ensure_lkm_loaded() {
    [ -d "$UM_DATA" ] || mkdir -p "$UM_DATA"
    if [ -f "$UM_DATA/vfs_disabled" ] || [ "$(cfg_get default_mode)" = "overlay" ]; then
        _log_lkm_init "boot"
        _log_lkm_append "skipped: vfs disabled or default_mode=overlay"
        return 1
    fi

    if ! _lock_acquire "$UM_DATA/.lkm.flock" 60; then
        klogerr "failed to acquire LKM lock"
        return 1
    fi

    if "$UM_BIN" version >/dev/null 2>&1; then
        susfs_hide_self
        _lock_release
        return 0
    fi

    _log_lkm_init "boot"
    if load_ko "$MODDIR/lkm/uranmount.ko"; then
        klog "VFS LKM loaded successfully"
        susfs_hide_self
        _lock_release
        return 0
    fi

    klogwarn "VFS LKM unavailable; OverlayFS .img fallback active"
    _lock_release
    return 1
}

apply_vfs_exclusions() {
    [ -x "$UM_BIN" ] || return 0
    "$UM_BIN" version >/dev/null 2>&1 || return 0

    if [ -f "$UM_DATA/exclusions.json" ]; then
        local uids
        uids=$(grep -o '"uid"[[:space:]]*:[[:space:]]*[0-9"]*' "$UM_DATA/exclusions.json" 2>/dev/null | grep -o '[0-9]\+')
        if [ -n "$uids" ]; then
            set -f
            "$UM_BIN" uid add $uids >/dev/null 2>&1 || true
            set +f
        fi
    fi

    if [ -f "$UM_DATA/.block_isolated_uids" ] || [ "$(cfg_get block_isolated)" = "1" ]; then
        "$UM_BIN" uid block_isolated on >/dev/null 2>&1 || true
    fi

    if [ "$(cfg_get selinux_fallback)" = "0" ]; then
        "$UM_BIN" selinux off >/dev/null 2>&1 || true
    else
        "$UM_BIN" selinux on >/dev/null 2>&1 || true
    fi
}

dump_all_rules_logcat() {
    log -t uranmount -p i "rules dump started (triggered $*)"
    "$UM_BIN" rule list 2>&1 | {
        buf=""
        n=0
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            if [ -n "$buf" ] && [ $(( ${#buf} + ${#line} + 3 )) -gt 900 ]; then
                log -t uranmount -p i "$buf"
                buf="$line"
            else
                buf="${buf:+$buf ; }$line"
            fi
            n=$((n + 1))
        done
        [ -n "$buf" ] && log -t uranmount -p i "$buf"
        log -t uranmount -p i "rules dump end (total $n rules)"
    }
}
