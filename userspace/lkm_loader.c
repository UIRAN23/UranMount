// SPDX-License-Identifier: GPL-2.0
/*
 * lkm_loader - Freestanding AArch64 kernel module loader for UranMount.
 * Zero libc dependencies, zero dynamic relocations:
 *  1. Relaxes /proc/sys/kernel/kptr_restrict temporarily (restored on exit).
 *  2. Resolves SHN_UNDEF symbols from /proc/kallsyms -> SHN_ABS.
 *  3. Calls init_module(2) directly.
 *  4. On vermagic mismatch in /dev/kmsg, patches .modinfo vermagic= in-place
 *     and retries once.
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long s64;
typedef __INTPTR_TYPE__ sysarg;

#define SYS_openat      56
#define SYS_close       57
#define SYS_lseek       62
#define SYS_read        63
#define SYS_write       64
#define SYS_exit        93
#define SYS_init_module 105
#define SYS_mmap        222

#define AT_FDCWD   (-100)
#define O_RDONLY   0
#define O_WRONLY   1
#define O_NONBLOCK 0x800
#define SEEK_END   2
#define PROT_READ  1
#define PROT_WRITE 2
#define MAP_PRIVATE 2

#define ELFCLASS64   2
#define ELFDATA2LSB  1
#define EM_AARCH64   183
#define SHT_PROGBITS 1
#define SHT_SYMTAB   2
#define SHT_STRTAB   3
#define SHT_NOBITS   8
#define SHN_UNDEF    0
#define SHN_ABS      0xfff1

struct elf64_ehdr {
	u8  e_ident[16];
	u16 e_type;
	u16 e_machine;
	u32 e_version;
	u64 e_entry;
	u64 e_phoff;
	u64 e_shoff;
	u32 e_flags;
	u16 e_ehsize;
	u16 e_phentsize;
	u16 e_phnum;
	u16 e_shentsize;
	u16 e_shnum;
	u16 e_shstrndx;
};

struct elf64_shdr {
	u32 sh_name;
	u32 sh_type;
	u64 sh_flags;
	u64 sh_addr;
	u64 sh_offset;
	u64 sh_size;
	u32 sh_link;
	u32 sh_info;
	u64 sh_addralign;
	u64 sh_entsize;
};

struct elf64_sym {
	u32 st_name;
	u8  st_info;
	u8  st_other;
	u16 st_shndx;
	u64 st_value;
	u64 st_size;
};

static sysarg sys6(sysarg n, sysarg a, sysarg b, sysarg c, sysarg d, sysarg e, sysarg f)
{
	register sysarg x0 __asm__("x0") = a;
	register sysarg x1 __asm__("x1") = b;
	register sysarg x2 __asm__("x2") = c;
	register sysarg x3 __asm__("x3") = d;
	register sysarg x4 __asm__("x4") = e;
	register sysarg x5 __asm__("x5") = f;
	register sysarg x8 __asm__("x8") = n;

	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
			 : "memory", "cc");
	return x0;
}

static char kptr_orig[16];
static u64 kptr_orig_len;
static int kptr_saved;

static void kptr_restore(void)
{
	sysarg fd;
	if (!kptr_saved || !kptr_orig_len)
		return;
	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/sys/kernel/kptr_restrict",
		  O_WRONLY, 0, 0, 0);
	if (fd >= 0) {
		sys6(SYS_write, fd, (sysarg)kptr_orig, (sysarg)kptr_orig_len, 0, 0, 0);
		sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	}
	kptr_saved = 0;
}

static void finish(int code)
{
	kptr_restore();
	sys6(SYS_exit, (sysarg)code, 0, 0, 0, 0, 0);
	for (;;) {}
}

static u64 s_len(const char *s)
{
	u64 n = 0;
	while (s[n])
		n++;
	return n;
}

static int s_eq_n(const char *a, const char *b, u64 n)
{
	u64 i;
	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return 0;
	return 1;
}

static void copy_n(char *dst, const char *src, u64 n)
{
	u64 i;
	for (i = 0; i < n; i++)
		dst[i] = src[i];
}

static s64 find_sub(const char *hay, u64 hlen, const char *needle, u64 nlen)
{
	u64 i;
	if (!nlen || nlen > hlen)
		return -1;
	for (i = 0; i <= hlen - nlen; i++)
		if (s_eq_n(hay + i, needle, nlen))
			return (s64)i;
	return -1;
}

static void write_err(const char *msg)
{
	sys6(SYS_write, 2, (sysarg)msg, (sysarg)s_len(msg), 0, 0, 0);
}

static void kptr_relax(void)
{
	sysarg fd, n;
	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/sys/kernel/kptr_restrict",
		  O_RDONLY, 0, 0, 0);
	if (fd < 0)
		return;
	n = sys6(SYS_read, fd, (sysarg)kptr_orig, (sysarg)sizeof(kptr_orig) - 1, 0, 0, 0);
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	if (n <= 0)
		return;
	kptr_orig_len = (u64)n;
	kptr_orig[n] = 0;
	kptr_saved = 1;

	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/sys/kernel/kptr_restrict",
		  O_WRONLY, 0, 0, 0);
	if (fd >= 0) {
		sys6(SYS_write, fd, (sysarg)"0", 1, 0, 0, 0);
		sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	}
}

#define MAX_UNDEF 4096
struct undef_sym {
	const char *name;
	struct elf64_sym *sym;
	u32 len;
	u8 resolved;
};

static struct undef_sym undefs[MAX_UNDEF];
static u32 nundef;
static u64 ks_addr_cnt;

static void ks_record(const char *s, u64 len)
{
	u64 i = 0, addr = 0, nlen, j;
	u32 digits = 0;
	char type;

	while (i < len && (s[i] == ' ' || s[i] == '\t'))
		i++;
	for (; i < len; i++) {
		char c = s[i];
		u64 d;
		if (c >= '0' && c <= '9') d = (u64)(c - '0');
		else if (c >= 'a' && c <= 'f') d = (u64)(c - 'a') + 10;
		else if (c >= 'A' && c <= 'F') d = (u64)(c - 'A') + 10;
		else break;
		addr = (addr << 4) | d;
		digits++;
	}
	if (!digits || digits > 16 || i >= len || s[i] != ' ')
		return;
	while (i < len && s[i] == ' ')
		i++;
	if (i >= len)
		return;
	type = s[i++];
	while (i < len && s[i] == ' ')
		i++;
	if (i >= len)
		return;

	nlen = len - i;
	while (nlen && (s[i + nlen - 1] == ' ' || s[i + nlen - 1] == '\t' ||
			s[i + nlen - 1] == '\r'))
		nlen--;
	for (j = 0; j < nlen; j++)
		if (s[i + j] == ' ' || s[i + j] == '\t')
			return;
	if (!nlen || addr == 0)
		return;
	if (type != 'a' && type != 'A')
		ks_addr_cnt++;
	else
		return;
	for (j = 0; j < nlen; j++)
		if (s[i + j] == '.')
			return;

	for (j = 0; j < nundef; j++) {
		struct undef_sym *u = &undefs[j];
		if (u->len == nlen && u->name[0] == s[i] && s_eq_n(u->name, s + i, nlen)) {
			u->sym->st_shndx = SHN_ABS;
			u->sym->st_value = addr;
			u->resolved = 1;
		}
	}
}

static int resolve_kallsyms(void)
{
	static char rbuf[65536];
	static char line[512];
	u64 llen = 0, i;
	sysarg fd, n;

	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/kallsyms", O_RDONLY, 0, 0, 0);
	if (fd < 0)
		return (int)fd;
	for (;;) {
		n = sys6(SYS_read, fd, (sysarg)rbuf, (sysarg)sizeof(rbuf), 0, 0, 0);
		if (n <= 0)
			break;
		for (i = 0; i < (u64)n; i++) {
			char c = rbuf[i];
			if (c == '\n') {
				ks_record(line, llen);
				llen = 0;
			} else if (llen < sizeof(line) - 1) {
				line[llen++] = c;
			} else {
				llen = 0;
			}
		}
	}
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	return 0;
}

#define KMSG_MAX 32768
static char kbuf[KMSG_MAX];
static u64 kbuf_len;

static const char *kmsg_required_vermagic(sysarg kmsg_fd, u64 *out_len)
{
	static const char pfx[] = "version magic '";
	static const char sep[] = "' should be '";
	const char *end, *p, *hit = 0;
	sysarg n, off;

	kbuf_len = 0;
	if (kmsg_fd < 0)
		return 0;
	for (;;) {
		n = sys6(SYS_read, kmsg_fd, (sysarg)(kbuf + kbuf_len),
			 (sysarg)(KMSG_MAX - kbuf_len - 1), 0, 0, 0);
		if (n <= 0)
			break;
		kbuf_len += (u64)n;
		if (kbuf_len >= KMSG_MAX - 1)
			break;
	}
	kbuf[kbuf_len] = 0;
	end = kbuf + kbuf_len;
	p = kbuf;
	while (p < end) {
		off = find_sub(p, (u64)(end - p), pfx, sizeof(pfx) - 1);
		if (off < 0)
			break;
		hit = p + off + (sizeof(pfx) - 1);
		p = hit;
	}
	if (!hit)
		return 0;
	off = find_sub(hit, (u64)(end - hit), sep, sizeof(sep) - 1);
	if (off < 0)
		return 0;
	hit += off + (sizeof(sep) - 1);
	off = find_sub(hit, (u64)(end - hit), "'", 1);
	if (off <= 0)
		return 0;
	*out_len = (u64)off;
	return hit;
}

static int modinfo_lookup(char *base, u64 size, const char *key, char **val, u64 *vlen)
{
	u64 klen = s_len(key), pos = 0;
	while (pos < size) {
		u64 end = pos, len;
		while (end < size && base[end])
			end++;
		len = end - pos;
		if (len > klen && s_eq_n(base + pos, key, klen) && base[pos + klen] == '=') {
			*val = base + pos + klen + 1;
			*vlen = len - klen - 1;
			return 0;
		}
		if (end >= size)
			break;
		pos = end + 1;
	}
	return -1;
}

static int sec_in_image(const struct elf64_shdr *s, u64 size)
{
	return s->sh_offset <= size && s->sh_size <= size - s->sh_offset;
}

void loader_main(long argc, char **argv)
{
	static char params[4096];
	struct elf64_ehdr *eh;
	struct elf64_shdr *shdrs, *symtab = 0, *strtab = 0, *modinfo = 0;
	const char *shstr = 0, *path;
	char *img;
	sysarg size, img_ret, fd, ret, kmsg_fd;
	u64 shstr_size = 0, plen = 0, u, nsyms, i;

	if (argc < 2) {
		write_err("usage: lkm_loader <module.ko> [params ...]\n");
		finish(2);
	}
	path = argv[1];
	for (u = 2; u < (u64)argc; u++) {
		u64 alen = s_len(argv[u]);
		if (plen + (plen ? 1 : 0) + alen >= sizeof(params))
			finish(7);
		if (plen)
			params[plen++] = ' ';
		copy_n(params + plen, argv[u], alen);
		plen += alen;
	}
	params[plen] = 0;

	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)path, O_RDONLY, 0, 0, 0);
	if (fd < 0) {
		write_err("lkm_loader: cannot open .ko\n");
		finish((int)(-fd));
	}
	size = sys6(SYS_lseek, fd, 0, SEEK_END, 0, 0, 0);
	if (size <= 0) {
		sys6(SYS_close, fd, 0, 0, 0, 0, 0);
		finish(22);
	}
	img_ret = sys6(SYS_mmap, 0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	if (img_ret < 0)
		finish((int)(-img_ret));
	img = (char *)img_ret;

	eh = (struct elf64_ehdr *)img;
	if (size < (sysarg)sizeof(*eh) || eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' ||
	    eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F' ||
	    eh->e_ident[4] != ELFCLASS64 || eh->e_ident[5] != ELFDATA2LSB ||
	    eh->e_machine != EM_AARCH64 || eh->e_shentsize != sizeof(struct elf64_shdr) ||
	    !eh->e_shnum || !eh->e_shoff || eh->e_shoff > (u64)size ||
	    (u64)eh->e_shnum > ((u64)size - eh->e_shoff) / sizeof(struct elf64_shdr)) {
		write_err("lkm_loader: invalid ELF64 aarch64 module\n");
		finish(8);
	}

	shdrs = (struct elf64_shdr *)(img + eh->e_shoff);
	if (eh->e_shstrndx < eh->e_shnum && sec_in_image(&shdrs[eh->e_shstrndx], (u64)size)) {
		shstr = img + shdrs[eh->e_shstrndx].sh_offset;
		shstr_size = shdrs[eh->e_shstrndx].sh_size;
	}
	if (!shstr_size)
		finish(8);

	for (i = 0; i < eh->e_shnum; i++) {
		struct elf64_shdr *s = &shdrs[i];
		if (s->sh_name >= shstr_size)
			continue;
		if (s->sh_type == SHT_SYMTAB && !symtab)
			symtab = s;
		if (s->sh_type == SHT_PROGBITS && !modinfo &&
		    s_eq_n(shstr + s->sh_name, ".modinfo", 9))
			modinfo = s;
	}
	if (!symtab || symtab->sh_link >= eh->e_shnum)
		finish(8);
	strtab = &shdrs[symtab->sh_link];
	if (strtab->sh_type != SHT_STRTAB || !sec_in_image(strtab, (u64)size) ||
	    !sec_in_image(symtab, (u64)size))
		finish(8);
	if (modinfo && !sec_in_image(modinfo, (u64)size))
		finish(8);

	nsyms = symtab->sh_size / sizeof(struct elf64_sym);
	for (i = 1; i < nsyms; i++) {
		struct elf64_sym *sym = (struct elf64_sym *)(img + symtab->sh_offset) + i;
		const char *name;
		u64 nlen = 0;
		if (sym->st_shndx != SHN_UNDEF || !sym->st_name ||
		    sym->st_name >= strtab->sh_size)
			continue;
		name = img + strtab->sh_offset + sym->st_name;
		while (nlen < strtab->sh_size - sym->st_name && name[nlen])
			nlen++;
		if (!nlen || nundef >= MAX_UNDEF)
			continue;
		undefs[nundef].name = name;
		undefs[nundef].sym = sym;
		undefs[nundef].len = (u32)nlen;
		undefs[nundef].resolved = 0;
		nundef++;
	}

	kptr_relax();
	if (nundef) {
		if (resolve_kallsyms() < 0)
			finish(2);
		if (!ks_addr_cnt) {
			write_err("lkm_loader: kptr_restrict blocks kernel addresses\n");
			finish(13);
		}
	}

	kmsg_fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/dev/kmsg",
		       O_RDONLY | O_NONBLOCK, 0, 0, 0);
	if (kmsg_fd >= 0)
		sys6(SYS_lseek, kmsg_fd, 0, SEEK_END, 0, 0, 0);

	ret = sys6(SYS_init_module, (sysarg)img, (sysarg)size, (sysarg)params, 0, 0, 0);
	if (ret < 0) {
		u64 vlen = 0, vlen_old = 0;
		const char *req = kmsg_required_vermagic(kmsg_fd, &vlen);
		char *val = 0;
		if (req && modinfo &&
		    modinfo_lookup(img + modinfo->sh_offset, modinfo->sh_size,
				   "vermagic", &val, &vlen_old) == 0 && val) {
			u64 j;
			if (vlen <= vlen_old) {
				copy_n(val, req, vlen);
				for (j = vlen; j < vlen_old; j++)
					val[j] = 0;
			} else {
				copy_n(val, req + (vlen - vlen_old), vlen_old);
			}
			ret = sys6(SYS_init_module, (sysarg)img, (sysarg)size,
				   (sysarg)params, 0, 0, 0);
		}
	}

	if (kmsg_fd >= 0)
		sys6(SYS_close, kmsg_fd, 0, 0, 0, 0, 0);
	if (ret < 0) {
		write_err("lkm_loader: init_module failed\n");
		finish((int)(-ret));
	}
	finish(0);
}

__asm__(
".text\n"
".global _start\n"
".type _start,%function\n"
"_start:\n"
"	mov	x29, #0\n"
"	ldr	x0, [sp]\n"
"	add	x1, sp, #8\n"
"	bl	loader_main\n"
"	mov	x8, #93\n"
"	svc	#0\n"
);
