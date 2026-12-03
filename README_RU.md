[English](README.md) | [Русский](README_RU.md)

# UranMount

**UranMount** — гибридный метамодуль нового поколения (**In-RAM VFS + OverlayFS через ext4-образ**) для KernelSU, SukiSU-Nova, FinaSU, BakaSU и APatch (`id=nomount`, `metamodule=true`).

## Основные возможности

- **Собственный модульный VFS-драйвер ядра (`uranmount.ko`, GKI 5.10 – 6.18 arm64):**
  - Lockless RCU перенаправление путей в ядре без записей в `/proc/mounts` и без конфликтов с `SusFS LKM`.
  - Нативные виртуальные симлинки (`UM_FLAG_SYMLINK`), opaque-директории (`.replace`, `.wh..wh..opq`, `trusted.overlay.opaque=y`) и whiteout (`.remove`, `.wh.<name>`, char `0:0`).
  - Ядерное наследование и fallback контекстов SELinux (`vendor_file`, `vendor_configs_file`, `system_file`).
  - Статический AArch64-загрузчик `lkm_loader` с релокацией `.modinfo` без обрезки длинных `vermagic`, поддержкой `.llvm.`/`$` символов `/proc/kallsyms` и fallback на `finit_module`.
  - Полная совместимость протокола с `NoMount` и `MasterBuilder_FixModule` (`nomount` key_type + симлинк `bin/nm`).
  - Автоматическое скрытие имени модуля через `/proc/susfs_hide_modules` (`add uranmount`) при наличии `SusFS LKM`.

- **Гибридный движок VFS + OverlayFS через `.img` образ:**
  - По умолчанию (`Авто`) модули с файлами разделов инжектируются через быстрый In-RAM VFS.
  - Модули в режиме `OverlayFS` (или все модули при недоступности LKM) автоматически упаковываются в ext4-образ `/data/adb/uranmount/modules.img` (`/system/bin/mke2fs` + `e2fsck`, кэш подписи для мгновенной загрузки, корректные права `0:0`, `trusted.overlay.opaque=y`, метки SELinux и сохранение дочерних точек монтирования).
  - Немoнтируемые модули без файлов разделов и `uranmount.conf`/`vfs.conf` (Zygisk Next, Tricky Store OSS, SusFS LKM и т.д.) автоматически игнорируются и не отображаются в списке монтирования.
  - Поддержка динамических разделов ColorOS/OPLUS (`my_*`) и правил `[mount]` / `[redirect]` / `[opaque]` через `uranmount.conf` / `vfs.conf`.

- **Material Design 3 WebUI (13 языков):**
  - Интерфейс в стиле NoMount MD3 с Material You, темами (Системная/Светлая/Тёмная/AMOLED/Свой цвет) и автоопределением языка системы.
  - Просмотр статуса VFS / `.img` образа / SusFS-скрытия, кнопка пересборки `modules.img`, журнал `lkm_load.log`, переключатель режимов (`Авто / VFS / Overlay`) для каждого модуля + Hot Reload, исключения приложений по UID и блокировка изолированных процессов (`90000–99999`).

## Лицензия

См. [LICENSE](LICENSE).
