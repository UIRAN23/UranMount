#!/system/bin/sh
# UranMount metainstall.sh - Compatible with standard modules, ColorOS/OPLUS my_*,
# MasterBuilder_FixModule (NoMount layout), and Hot Install.

if [ "$KSU" = "true" ]; then
    export KSU_HAS_METAMODULE="true"
    export KSU_METAMODULE="nomount"
fi

if [ "$APATCH" = "true" ]; then
    export APATCH_HAS_METAMODULE="true"
    export APATCH_METAMODULE="nomount"
fi

export URANMOUNT="true"

MANAGED_PARTITIONS="odm product system_ext vendor apex oem optics prism mi_ext \
my_bigball my_carrier my_company my_engineering my_heytap my_manifest \
my_preload my_product my_region my_reserve my_stock"

ui_print "- Using UranMount metainstall"

handle_partition() {
    :
}

mark_replace() {
    replace_target="$1"
    mkdir -p "$replace_target" || return 1
    setfattr -n trusted.overlay.opaque -v y "$replace_target" 2>/dev/null || true
    touch "$replace_target/.replace" 2>/dev/null || true
}

install_module

# Promote /system/<part> to ./<part> only when /<part> is a real root dir and /system/<part> is a symlink
for partition in $MANAGED_PARTITIONS; do
    if [ -e "$MODPATH/$partition" ] || [ -L "$MODPATH/$partition" ]; then
        continue
    fi
    if [ ! -d "$MODPATH/system/$partition" ]; then
        continue
    fi
    if [ -d "/$partition" ] && [ -L "/system/$partition" ]; then
        ln -sf "./system/$partition" "$MODPATH/$partition"
    fi
done

if [ -d "$MODPATH/system" ] && [ -z "$(ls -A "$MODPATH/system" 2>/dev/null)" ]; then
    rmdir "$MODPATH/system" 2>/dev/null || true
fi

metamodule_hot_install() {
    [ "$KSU" = "true" ] || [ "$APATCH" = "true" ] || return 0
    [ -n "$MODID" ] || return 0

    MODDIR_INTERNAL="/data/adb/modules/$MODID"
    MODPATH_INTERNAL="/data/adb/modules_update/$MODID"

    [ -d "$MODDIR_INTERNAL" ] && [ -d "$MODPATH_INTERNAL" ] || return 0

    busybox rm -rf "$MODDIR_INTERNAL"
    busybox mv "$MODPATH_INTERNAL" "$MODDIR_INTERNAL"

    if [ -n "$MODULE_HOT_RUN_SCRIPT" ] && [ -f "$MODDIR_INTERNAL/$MODULE_HOT_RUN_SCRIPT" ]; then
        sh "$MODDIR_INTERNAL/$MODULE_HOT_RUN_SCRIPT"
    fi

    mkdir -p "$MODPATH_INTERNAL"
    cat "$MODDIR_INTERNAL/module.prop" > "$MODPATH_INTERNAL/module.prop" 2>/dev/null || true

    (
        sleep 3
        rm -rf "$MODDIR_INTERNAL/update" "$MODPATH_INTERNAL"
    ) &

    ui_print "- Hot install completed (no reboot required)"
}

if [ "$KSU_HAS_HOT_INSTALL" != "true" ] && [ "$MODULE_HOT_INSTALL_REQUEST" = "true" ]; then
    metamodule_hot_install
fi
