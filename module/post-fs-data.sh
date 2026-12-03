#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/common.sh"

[ -d "$UM_DATA" ] || mkdir -p "$UM_DATA"

if [ -f "$UM_DATA/disable" ]; then
    klog "Safe mode active (data disable flag)"
    exit 0
fi

bootloop_check || true
ensure_lkm_loaded || true
susfs_hide_self

exit 0
