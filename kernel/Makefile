obj-m += uranmount.o
uranmount-y := uranmount_main.o uranmount_vfs.o uranmount_selinux.o

ccflags-y += -std=gnu11 -Wno-declaration-after-statement -O2 -fno-stack-protector

ifneq ($(URANMOUNT_BUILD_VERSION),)
ccflags-y += -DURANMOUNT_VERSION=\"$(URANMOUNT_BUILD_VERSION)\"
endif

ifeq ($(shell grep -qE '\(\*[[:space:]]*__get\)' $(srctree)/include/linux/xattr.h 2>/dev/null && echo 1 || echo 0),1)
ccflags-y += -DUM_HAS_XATTR__GET
endif
