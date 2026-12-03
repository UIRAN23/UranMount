#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/common.sh"

EXCLUSION_JSON="$UM_DATA/exclusions.json"
[ -x "$UM_BIN" ] || exit 0
[ -f "$UM_DATA/disable" ] && exit 0

if "$UM_BIN" version >/dev/null 2>&1; then
    if [ -f "$EXCLUSION_JSON" ]; then
        uids=$(grep -o '"uid"[[:space:]]*:[[:space:]]*[0-9"]*' "$EXCLUSION_JSON" | grep -o '[0-9]\+')
        if [ -n "$uids" ]; then
            set -f
            "$UM_BIN" uid add $uids >/dev/null 2>&1 || true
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

    if [ -f "$UM_DATA/dump_rules" ]; then
        dump_all_rules_logcat "at boot" >/dev/null 2>&1 || true
    fi
fi

susfs_hide_self

# Clear boot semaphore after Android reaches boot_completed and retry SusFS hide if SusFS loaded late
(
    n=0
    while [ "$n" -lt 60 ]; do
        susfs_hide_self
        if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
            rm -f "$BOOT_SEMAPHORE" 2>/dev/null || true
            break
        fi
        sleep 2
        n=$((n + 1))
    done
) &

exit 0
