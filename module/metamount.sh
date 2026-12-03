#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/common.sh"

[ -d "$UM_DATA" ] || mkdir -p "$UM_DATA"

if [ -f "$UM_DATA/disable" ]; then
    klog "Mounting skipped: safe mode active"
    set_desc "[Safe Mode] $BASE_DESC"
    exit 0
fi

bootloop_check || true
ensure_lkm_loaded || true
susfs_hide_self

if ! _lock_acquire "$UM_DATA/.inject.flock" 120; then
    klogerr "failed to acquire mount lock"
    exit 1
fi
trap '_lock_release; exit 1' INT TERM

klog "Starting hybrid mount-all"
"$UM_BIN" mount-all
rc=$?

status_json=$("$UM_BIN" status --json 2>/dev/null || true)
vfs_ok=$(printf '%s\n' "$status_json" | sed -n 's/.*"vfs_ready": \(true\|false\).*/\1/p' | head -n 1)
rules_n=$(printf '%s\n' "$status_json" | sed -n 's/.*"rules_count": \([0-9]*\).*/\1/p' | head -n 1)
ovl_n=$(printf '%s\n' "$status_json" | sed -n 's/.*"overlay_module_count": \([0-9]*\).*/\1/p' | head -n 1)

if [ "$rc" -eq 0 ]; then
    if [ "$vfs_ok" = "true" ]; then
        set_desc "[VFS: ${rules_n:-0} rules | OverlayFS: ${ovl_n:-0} mods] $BASE_DESC"
    else
        set_desc "[OverlayFS Fallback: ${ovl_n:-0} mods] $BASE_DESC"
    fi
    klog "Hybrid mount completed (vfs=$vfs_ok rules=${rules_n:-0} overlay_mods=${ovl_n:-0})"
else
    set_desc "[Mount Error] $BASE_DESC"
    klogerr "Hybrid mount finished with errors (rc=$rc)"
fi

_lock_release
exit "$rc"
