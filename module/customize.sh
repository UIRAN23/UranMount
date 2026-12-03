#!/system/bin/sh
ui_print " "
ui_print "=========================================="
ui_print "               UranMount                  "
ui_print "   Hybrid VFS + OverlayFS Metamodule      "
ui_print "=========================================="
ui_print " "

[ "$KSU" = "true" ] || [ "$APATCH" = "true" ] || \
    command -v ksud >/dev/null 2>&1 || command -v apd >/dev/null 2>&1 || \
    abort "! KernelSU / APatch compatible manager required."

[ "$ARCH" = "arm64" ] || abort "! arm64 / aarch64 devices only (got $ARCH)."

ui_print "- Architecture: $ARCH"
if [ "$KSU" = "true" ] || command -v ksud >/dev/null 2>&1 || [ -x /data/adb/ksu/bin/ksud ]; then
    ui_print "- Root manager: KernelSU family"
else
    ui_print "- Root manager: APatch"
fi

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
mkdir -p "$UM_DATA" 2>/dev/null
if [ ! -f "$UM_DATA/config.prop" ]; then
    cat > "$UM_DATA/config.prop" << 'EOF'
default_mode=auto
selinux_fallback=1
susfs_hide=1
EOF
    chmod 0644 "$UM_DATA/config.prop" 2>/dev/null
fi

try_load_ko() {
    local ko="$1" out="" root_cmd=""
    if command -v ksud >/dev/null 2>&1 && ksud -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
        root_cmd="ksud"
    elif command -v apd >/dev/null 2>&1 && apd -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
        root_cmd="apd"
    fi

    if [ -n "$root_cmd" ]; then
        out=$("$root_cmd" insmod "$ko" 2>&1)
        if "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
            return 0
        fi
        rmmod uranmount 2>/dev/null || true
    fi

    if [ -x "$MODPATH/lkm/lkm_loader" ]; then
        out=$("$MODPATH/lkm/lkm_loader" "$ko" 2>&1)
        if "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
            return 0
        fi
        ui_print "  [!] lkm_loader: $out"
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
        [ -e /proc/susfs_hide_modules ] && [ "$(sed -n 's/^susfs_hide=//p' "$UM_DATA/config.prop" | head -n 1 | tr -d ' \r\n')" != "0" ] && \
            echo "uranmount" > /proc/susfs_hide_modules 2>/dev/null || true
        ui_print "- [OK] UranMount VFS LKM loaded live!"
    else
        for mod in "$MODPATH"/lkm/uranmount*-${KVER}.ko; do
            [ -f "$mod" ] || continue
            [ "$mod" = "$NEW_KO" ] && continue
            if try_load_ko "$mod"; then
                mv -f "$mod" "$MODPATH/lkm/uranmount.ko"
                chmod 0644 "$MODPATH/lkm/uranmount.ko" 2>/dev/null
                LKM_ACTIVE=true
                [ -e /proc/susfs_hide_modules ] && echo "uranmount" > /proc/susfs_hide_modules 2>/dev/null || true
                ui_print "- [OK] Loaded via fallback KMI: ${mod##*/}"
                break
            fi
        done
        if [ "$LKM_ACTIVE" != true ] && ! "$MODPATH/bin/uranmount" version >/dev/null 2>&1; then
            if [ -n "$NEW_KO" ] && [ -f "$NEW_KO" ]; then
                mv -f "$NEW_KO" "$MODPATH/lkm/uranmount.ko"
            fi
            ui_print "- [!] VFS LKM not loaded on this kernel; OverlayFS fallback is active."
        fi
    fi
fi

rm -f "$MODPATH"/lkm/uranmount-*.ko 2>/dev/null || true
[ -e /proc/susfs_hide_modules ] && echo "uranmount" > /proc/susfs_hide_modules 2>/dev/null || true

# Cross-manager WebUI & bin hot-apply when updating an active installation
if [ -d "$INSTALLED" ] && [ -f "$INSTALLED/module.prop" ]; then
    KO_SAME=false
    if [ -f "$INSTALLED/lkm/uranmount.ko" ] && [ -f "$MODPATH/lkm/uranmount.ko" ] && \
       cmp -s "$INSTALLED/lkm/uranmount.ko" "$MODPATH/lkm/uranmount.ko"; then
        KO_SAME=true
    fi
    if [ "$KSU_HAS_HOT_INSTALL" = "true" ] && [ "$KO_SAME" = "true" ]; then
        export MODULE_HOT_INSTALL_REQUEST=true
        ui_print "- Hot install requested (no reboot required)"
    elif [ -d "$MODPATH/webroot" ]; then
        if rm -rf "$INSTALLED/webroot.tmp" "$INSTALLED/webroot.old" && \
           cp -r "$MODPATH/webroot" "$INSTALLED/webroot.tmp" && \
           set_perm_recursive "$INSTALLED/webroot.tmp" 0 0 0755 0644; then
            [ ! -d "$INSTALLED/webroot" ] || mv -f "$INSTALLED/webroot" "$INSTALLED/webroot.old"
            if mv -f "$INSTALLED/webroot.tmp" "$INSTALLED/webroot"; then
                rm -rf "$INSTALLED/webroot.old"
                ui_print "- WebUI hot-applied immediately"
            else
                [ ! -d "$INSTALLED/webroot.old" ] || mv -f "$INSTALLED/webroot.old" "$INSTALLED/webroot"
                rm -rf "$INSTALLED/webroot.tmp"
            fi
        else
            rm -rf "$INSTALLED/webroot.tmp"
        fi
    fi
fi

ui_print "- UranMount installation complete"
