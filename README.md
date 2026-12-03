# UranMount

**UranMount** — гибридный метамодуль нового поколения (**In-RAM VFS + OverlayFS fallback**) для KernelSU, SukiSU-Nova, FinaSU, BakaSU и APatch.

## Основные возможности

- **Собственное модульное ядро `uranmount.ko` (GKI 5.10 – 6.18 arm64):**
  - Lockless RCU VFS-перенаправление без записей в `/proc/mounts` и без конфликтов с `SusFS LKM`.
  - Нативная поддержка виртуальных симлинков (`UM_FLAG_SYMLINK`), opaque (`.replace`, `.wh..wh..opq`, `trusted.overlay.opaque=y`) и whiteout (`.remove`, `.wh.<name>`, char `0:0`).
  - Ядерное наследование и fallback SELinux-контекстов для `/odm`, `/vendor`, `/system` (не требует ручного `chcon` для модулей).
  - Совместимость протокола с `NoMount` (`id=nomount`, ключ `nomount`, `bin/nm` симлинк) для полной поддержки сторонних модулей из коробки.
  - Автоматическое скрытие имени модуля через `/proc/susfs_hide_modules`, если рядом установлен `SusFS LKM`.
- **Гибридный бэкенд `VFS + OverlayFS`:**
  - По умолчанию модули инжектируются через быстрый VFS без монтирования разделов.
  - Если LKM не может загрузиться на нестандартном ядре или для выбранного модуля указан режим `OverlayFS`, запускается нативный C-движок OverlayFS с сохранением дочерних подмонтирований и автоматическим разделением/промоутом разделов (включая ColorOS/OPLUS `my_*`).
  - Поддержка кастомных правил `[mount]` / `[redirect]` / `[opaque]` через `uranmount.conf` или `vfs.conf`.
- **Material Design 3 WebUI:**
  - Автоопределение системного языка (`RU` / `EN`), поддержка Material You, светлой/тёмной/AMOLED-темы.
  - Переключение режима (`Auto / VFS / OverlayFS / Skip`) для каждого модуля и **Hot Reload** VFS-правил без перезагрузки.
  - Управление исключениями приложений по UID и изоляцией процессов (`90000-99999`).
