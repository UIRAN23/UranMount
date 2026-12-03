[English](README.md) | [Русский](README_RU.md)

# UranMount

**UranMount** is a next-generation hybrid metamodule (**In-RAM VFS + Image-Backed OverlayFS**) for KernelSU, SukiSU-Nova, FinaSU, BakaSU, and APatch (`id=nomount`, `metamodule=true`).

## Key Features

- **Custom Modular VFS Kernel Driver (`uranmount.ko`, GKI 5.10 – 6.18 arm64):**
  - Lockless RCU VFS path redirection with zero `/proc/mounts` entries and zero conflicts with `SusFS LKM`.
  - Native virtual symlinks (`UM_FLAG_SYMLINK`), opaque directories (`.replace`, `.wh..wh..opq`, `trusted.overlay.opaque=y`), and whiteouts (`.remove`, `.wh.<name>`, char `0:0`).
  - Kernel-level SELinux context inheritance & partition fallback (`vendor_file`, `vendor_configs_file`, `system_file`).
  - Static AArch64 `lkm_loader` with `memfd_create` `.modinfo` tail relocation (arbitrary-length `vermagic`), `.llvm.` / `$` symbol stripping, `finit_module` fallback, and DDK `page_pinner`/`.BTF` stripping.
  - Full `NoMount` & `MasterBuilder_FixModule` protocol compatibility (`nomount` keyring alias + `bin/nm` symlink).
  - Automatic module hiding via `/proc/susfs_hide_modules` (`add uranmount`) when `SusFS LKM` is present.

- **Hybrid VFS + Image-Backed OverlayFS Engine:**
  - By default (`Auto`), injectable modules mount cleanly via fast In-RAM VFS.
  - Modules configured for `OverlayFS`—or all injectable modules automatically when the LKM cannot load—are staged into a journal-less ext4 loop image (`/data/adb/uranmount/modules.img`, created via `/system/bin/mke2fs` + `e2fsck`, signature-cached for fast boots) with proper `0:0` ownership, OverlayFS xattrs/whiteouts, SELinux labels, child submount preservation, and clean `MNT_DETACH` staging unmount.
  - Only modules with actual injectable partition entries or `uranmount.conf` / `vfs.conf` are mounted and shown (utility modules such as Zygisk Next, Tricky Store OSS, or SusFS LKM are automatically ignored).
  - Full ColorOS/OPLUS `my_*` dynamic partition support and custom `[mount]` / `[redirect]` / `[opaque]` config rules.

- **Material Design 3 WebUI (13 Languages):**
  - Built directly on NoMount's MD3 design with Material You wallpaper theming, Light/Dark/AMOLED/Custom Color picker, and 13 locales with automatic Android system language detection.
  - Live hybrid status, ext4 image inspection/rebuild, `lkm_load.log` diagnostics dialog, per-module `Auto / VFS / Overlay` switching with Hot Reload, app UID exclusions, and isolated process blocking (`90000–99999`).

## CLI Quick Reference

```sh
uranmount status [--json]
uranmount module list [--json]
uranmount module mode <mod_id> [auto|vfs|overlay|skip]
uranmount module reload <mod_id>
uranmount img [status|rebuild] [--json]
uranmount selinux [on|off|status]
uranmount config get|set <key> [<value>]
```

## License

See [LICENSE](LICENSE).
