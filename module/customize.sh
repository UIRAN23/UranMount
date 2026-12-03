#!/system/bin/sh
ui_print " "
ui_print "=========================================="
ui_print "               UranMount                  "
ui_print "   Hybrid VFS + OverlayFS Metamodule      "
ui_print "=========================================="
ui_print " "

if [ "$KSU" = "true" ] || command -v ksud >/dev/null 2>&1 || [ -x /data/adb/ksu/bin/ksud ]; then
    ROOT_IMP=ksu
    ui_print "- Root manager: KernelSU family"
elif [ "$APATCH" = "true" ] || command -v apd >/dev/null 2>&1 || [ -x /data/adb/ap/bin/apd ]; then
    ROOT_IMP=ap
    ui_print "- Root manager: APatch"
else
    abort "! KernelSU / APatch compatible manager required."
fi

[ "$ARCH" = "arm64" ] || abort "! arm64 / aarch64 devices only (got $ARCH)."
ui_print "- Architecture: $ARCH"

[ -f "$MODPATH/bin/uranmount" ] || abort "! Missing bin/uranmount binary"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/uranmount" 0 0 0755
[ -f "$MODPATH/lkm/lkm_loader" ] && set_perm "$MODPATH/lkm/lkm_loader" 0 0 0755
ln -sf uranmount "$MODPATH/bin/nm" 2>/dev/null || cp -f "$MODPATH/bin/uranmount" "$MODPATH/bin/nm"
set_perm "$MODPATH/bin/nm" 0 0 0755

for s in common.sh customize.sh metainstall.sh metamount.sh post-fs-data.sh service.sh uninstall.sh; do
    [ -f "$MODPATH/$s" ] && set_perm "$MODPATH/$s" 0 0 0755
done

UM_DATA="/data/adb/uranmount"
INSTALLED="/data/adb/modules/nomount"
LKM_LOG="$UM_DATA/lkm_load.log"
mkdir -p "$UM_DATA" 2>/dev/null
if [ ! -f "$UM_DATA/config.prop" ]; then
    cat > "$UM_DATA/config.prop" << 'EOF'
default_mode=auto
selinux_fallback=1
susfs_hide=1
EOF
    chmod 0644 "$UM_DATA/config.prop" 2>/dev/null
fi

{
    echo "=== UranMount Install LKM Load ($(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo install)) ==="
    echo "kernel: $(uname -r 2>/dev/null)"
} > "$LKM_LOG" 2>/dev/null || true

log_ins() {
    printf '%s\n' "$*" >> "$LKM_LOG" 2>/dev/null || true
}

find_root_insmod() {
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

try_load_ko() {
    local ko="$1" out="" rc=1 root_cmd=""
    log_ins "module: $ko"

    if root_cmd=$(find_root_insmod); then
        out=$("$root_cmd" insmod "$ko" 2>&1)
        rc=$?
        log_ins "try $root_cmd insmod (rc=$rc): ${out:-ok}"
        if "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
            log_ins "status: active via $root_cmd ($("$MODPATH/bin/uranmount" version 2>/dev/null))"
            return 0
        fi
        case "$out" in
            *"File exists"*) return 0 ;;
            *) rmmod uranmount 2>/dev/null || true ;;
        esac
    fi

    if [ -x "$MODPATH/lkm/lkm_loader" ]; then
        out=$("$MODPATH/lkm/lkm_loader" "$ko" 2>&1)
        rc=$?
        log_ins "try lkm_loader (rc=$rc): ${out:-ok}"
        if "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
            log_ins "status: active via lkm_loader ($("$MODPATH/bin/uranmount" version 2>/dev/null))"
            return 0
        fi
        case "$out" in
            *"File exists"*) return 0 ;;
        esac
        ui_print "  [!] lkm_loader: $out"
    fi

    if [ -x /system/bin/insmod ]; then
        out=$(/system/bin/insmod "$ko" 2>&1)
        rc=$?
        log_ins "try /system/bin/insmod (rc=$rc): ${out:-ok}"
        if "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
            log_ins "status: active via insmod ($("$MODPATH/bin/uranmount" version 2>/dev/null))"
            return 0
        fi
    fi

    return 1
}

select_ko() {
    local kver="$1" akver="$2"
    local exact="$MODPATH/lkm/uranmount-${akver}-${kver}.ko"
    local mod=""

    if [ -n "$akver" ] && [ -f "$exact" ]; then
        echo "$exact"
        return 0
    fi
    for mod in "$MODPATH"/lkm/uranmount*-${kver}.ko; do
        [ -f "$mod" ] && { echo "$mod"; return 0; }
    done
    return 1
}

hide_with_susfs() {
    [ -e /proc/susfs_hide_modules ] || return 0
    [ "$(sed -n 's/^susfs_hide=//p' "$UM_DATA/config.prop" 2>/dev/null | head -n 1 | tr -d ' \r\n')" != "0" ] || return 0
    printf 'add uranmount\n' > /proc/susfs_hide_modules 2>/dev/null || true
}

KVER=$(uname -r | cut -d'.' -f1,2)
AKVER=$(uname -r | grep -oE 'android[0-9]+' | head -n 1)
ui_print "- Kernel: $(uname -r) (${AKVER:-custom} / $KVER)"

NEW_KO=$(select_ko "$KVER" "$AKVER" || true)
LKM_ACTIVE=false
if "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
    LKM_ACTIVE=true
fi

if [ "$LKM_ACTIVE" = true ]; then
    ui_print "- Active VFS driver detected: $("$MODPATH/bin/uranmount" version 2>/dev/null)"
    log_ins "status: already active ($("$MODPATH/bin/uranmount" version 2>/dev/null))"
    if [ -n "$NEW_KO" ] && [ -f "$NEW_KO" ]; then
        mv -f "$NEW_KO" "$MODPATH/lkm/uranmount.ko"
        chmod 0644 "$MODPATH/lkm/uranmount.ko" 2>/dev/null
        ui_print "- Updated uranmount.ko staged for next reboot"
    fi
else
    ui_print "- Attempting live VFS LKM load..."
    if [ -n "$NEW_KO" ] && [ -f "$NEW_KO" ] && try_load_ko "$NEW_KO"; then
        mv -f "$NEW_KO" "$MODPATH/lkm/uranmount.ko"
        chmod 0644 "$MODPATH/lkm/uranmount.ko" 2>/dev/null
        LKM_ACTIVE=true
        hide_with_susfs
        ui_print "- [OK] UranMount VFS LKM loaded live!"
    else
        for mod in "$MODPATH"/lkm/uranmount*-${KVER}.ko; do
            [ -f "$mod" ] || continue
            [ "$mod" = "$NEW_KO" ] && continue
            if try_load_ko "$mod"; then
                mv -f "$mod" "$MODPATH/lkm/uranmount.ko"
                chmod 0644 "$MODPATH/lkm/uranmount.ko" 2>/dev/null
                LKM_ACTIVE=true
                hide_with_susfs
                ui_print "- [OK] Loaded via fallback KMI: ${mod##*/}"
                break
            fi
        done
        if [ "$LKM_ACTIVE" != true ] && ! "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
            if [ -n "$NEW_KO" ] && [ -f "$NEW_KO" ]; then
                mv -f "$NEW_KO" "$MODPATH/lkm/uranmount.ko"
            fi
            log_ins "status: fallback OverlayFS (.img) active"
            ui_print "- [!] VFS LKM not loaded on this kernel; OverlayFS (.img) fallback active."
            ui_print "      See $LKM_LOG or WebUI diagnostics for details."
        fi
    fi
fi

rm -f "$MODPATH"/lkm/uranmount-*.ko 2>/dev/null || true
hide_with_susfs

# Create 'nm' compatibility symlink in root manager bin directory
mkdir -p "/data/adb/$ROOT_IMP/bin" 2>/dev/null || true
if ln -sf "/data/adb/modules/nomount/bin/nm" "/data/adb/$ROOT_IMP/bin/nm" 2>/dev/null; then
    ui_print "- Created /data/adb/$ROOT_IMP/bin/nm symlink"
fi

# Cross-manager WebUI, bin, and loader hot-apply when updating an active installation
if [ -d "$INSTALLED" ] && [ -f "$INSTALLED/module.prop" ]; then
    KO_SAME=false
    if [ -f "$INSTALLED/lkm/uranmount.ko" ] && [ -f "$MODPATH/lkm/uranmount.ko" ] && \
       cmp -s "$INSTALLED/lkm/uranmount.ko" "$MODPATH/lkm/uranmount.ko"; then
        KO_SAME=true
    fi
    if [ "$KSU_HAS_HOT_INSTALL" = "true" ] && [ "$KO_SAME" = "true" ]; then
        export MODULE_HOT_INSTALL_REQUEST=true
        ui_print "- Hot install requested (no reboot required)"
    else
        # Always hot-sync bin/uranmount, bin/nm, lkm/lkm_loader, and common.sh
        mkdir -p "$INSTALLED/bin" "$INSTALLED/lkm" 2>/dev/null || true
        cp -f "$MODPATH/bin/uranmount" "$INSTALLED/bin/uranmount.tmp" 2>/dev/null && \
            chmod 0755 "$INSTALLED/bin/uranmount.tmp" && \
            mv -f "$INSTALLED/bin/uranmount.tmp" "$INSTALLED/bin/uranmount" && \
            ln -sf uranmount "$INSTALLED/bin/nm" 2>/dev/null || true
        [ -f "$MODPATH/lkm/lkm_loader" ] && \
            cp -f "$MODPATH/lkm/lkm_loader" "$INSTALLED/lkm/lkm_loader.tmp" 2>/dev/null && \
            chmod 0755 "$INSTALLED/lkm/lkm_loader.tmp" && \
            mv -f "$INSTALLED/lkm/lkm_loader.tmp" "$INSTALLED/lkm/lkm_loader" || true
        cp -f "$MODPATH/common.sh" "$INSTALLED/common.sh.tmp" 2>/dev/null && \
            chmod 0755 "$INSTALLED/common.sh.tmp" && \
            mv -f "$INSTALLED/common.sh.tmp" "$INSTALLED/common.sh" || true

        if [ -d "$MODPATH/webroot" ]; then
            if rm -rf "$INSTALLED/webroot.tmp" "$INSTALLED/webroot.old" && \
               cp -r "$MODPATH/webroot" "$INSTALLED/webroot.tmp" && \
               set_perm_recursive "$INSTALLED/webroot.tmp" 0 0 0755 0644; then
                [ ! -d "$INSTALLED/webroot" ] || mv -f "$INSTALLED/webroot" "$INSTALLED/webroot.old"
                if mv -f "$INSTALLED/webroot.tmp" "$INSTALLED/webroot"; then
                    rm -rf "$INSTALLED/webroot.old"
                    ui_print "- WebUI & CLI hot-applied immediately"
                else
                    [ ! -d "$INSTALLED/webroot.old" ] || mv -f "$INSTALLED/webroot.old" "$INSTALLED/webroot"
                    rm -rf "$INSTALLED/webroot.tmp"
                fi
            else
                rm -rf "$INSTALLED/webroot.tmp"
            fi
        fi
    fi
fi

ui_print "- UranMount installation complete"
