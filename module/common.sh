#!/system/bin/sh
# Shared runtime helpers for UranMount metamodule scripts.

UM_DATA="/data/adb/uranmount"
UM_BIN="$MODDIR/bin/uranmount"
LOADER="$UM_BIN"
BOOT_SEMAPHORE="$UM_DATA/.booting"
PROP_FILE="$MODDIR/module.prop"
BASE_DESC="Hybrid VFS + OverlayFS Metamodule powered by UranMount Kernel Engine."

klog()     { echo "<6>uranmount: $*" > /dev/kmsg 2>/dev/null || true; }
klogwarn() { echo "<4>uranmount: $*" > /dev/kmsg 2>/dev/null || true; }
klogerr()  { echo "<3>uranmount: $*" > /dev/kmsg 2>/dev/null || true; }

set_desc() {
    [ -f "$PROP_FILE" ] || return 0
    local safe
    safe=$(printf '%s' "$1" | tr -d '#\r\n')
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
    echo "uranmount" > /proc/susfs_hide_modules 2>/dev/null || true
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

load_ko() {
    local ko_path="$1" out="" root_cmd=""
    [ -f "$ko_path" ] || return 1

    if command -v ksud >/dev/null 2>&1 && ksud -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
        root_cmd="ksud"
    elif command -v apd >/dev/null 2>&1 && apd -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
        root_cmd="apd"
    fi

    if [ -n "$root_cmd" ]; then
        out=$("$root_cmd" insmod "$ko_path" 2>&1)
        if "$UM_BIN" version >/dev/null 2>&1; then
            return 0
        fi
        klogwarn "$root_cmd insmod failed ($out), trying lkm_loader"
        rmmod uranmount 2>/dev/null || true
    fi

    if [ -x "$MODDIR/lkm/lkm_loader" ]; then
        out=$("$MODDIR/lkm/lkm_loader" "$ko_path" 2>&1)
        if "$UM_BIN" version >/dev/null 2>&1; then
            return 0
        fi
        klogerr "lkm_loader failed: $out"
    fi

    return 1
}

ensure_lkm_loaded() {
    [ -d "$UM_DATA" ] || mkdir -p "$UM_DATA"
    if [ -f "$UM_DATA/vfs_disabled" ] || [ "$(cfg_get default_mode)" = "overlay" ]; then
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

    if load_ko "$MODDIR/lkm/uranmount.ko"; then
        klog "VFS LKM loaded successfully"
        susfs_hide_self
        _lock_release
        return 0
    fi

    klogwarn "VFS LKM unavailable; OverlayFS fallback remains active"
    _lock_release
    return 1
}
