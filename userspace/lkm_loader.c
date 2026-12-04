// SPDX-License-Identifier: GPL-2.0
/*
 * lkm_loader.c - Static AArch64 kernel module loader for UranMount.
 * Features:
 *  - Allocates a writable memfd (+8 KiB headroom) for safe ELF/modinfo relocation
 *  - Temporarily relaxes /proc/sys/kernel/kptr_restrict (always restored on exit)
 *  - Resolves SHN_UNDEF symbols from core /proc/kallsyms with .llvm./$ stripping,
 *    prioritizing exact symbol matches and rejecting ambiguous core matches
 *  - Calls init_module(2) with automatic finit_module(2) fallback on ENOSYS/EPERM
 *  - Relocates .modinfo to the buffer tail on vermagic mismatch without truncation
 *  - Emits clear /dev/kmsg and unresolved symbol diagnostics on failure
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef SYS_memfd_create
#define SYS_memfd_create 279
#endif
#ifndef SYS_init_module
#define SYS_init_module 105
#endif
#ifndef SYS_finit_module
#define SYS_finit_module 273
#endif

#define HASH_SIZE      1024
#define MAX_UNDEF_SYMS 4096
#define MODINFO_HEADROOM 8192

enum match_state {
	MATCH_NONE = 0,
	MATCH_CANONICAL = 1,
	MATCH_EXACT = 2,
	MATCH_AMBIGUOUS = 3,
};

struct undef_sym {
	Elf64_Sym *sym;
	const char *name;
	uint64_t hash;
	size_t len;
	uint64_t addr;
	enum match_state state;
	int next;
};

static char kptr_orig_buf[16];
static size_t kptr_orig_len;
static int kptr_dirty;

static void kptr_restore(void)
{
	int fd;
	if (!kptr_dirty || !kptr_orig_len)
		return;
	fd = open("/proc/sys/kernel/kptr_restrict", O_WRONLY);
	if (fd >= 0) {
		ssize_t unused = write(fd, kptr_orig_buf, kptr_orig_len);
		(void)unused;
		close(fd);
	}
	kptr_dirty = 0;
}

static void kptr_relax(void)
{
	int fd = open("/proc/sys/kernel/kptr_restrict", O_RDWR);
	ssize_t n;

	if (fd < 0)
		return;
	n = read(fd, kptr_orig_buf, sizeof(kptr_orig_buf) - 1);
	if (n > 0) {
		kptr_orig_len = (size_t)n;
		kptr_orig_buf[n] = '\0';
		if (kptr_orig_buf[0] != '0') {
			lseek(fd, 0, SEEK_SET);
			if (write(fd, "0\n", 2) > 0)
				kptr_dirty = 1;
		}
	}
	close(fd);
}

static uint64_t hash_strn(const char *s, size_t len)
{
	uint64_t h = 5381;
	for (size_t i = 0; i < len; i++)
		h = ((h << 5) + h) + (unsigned char)s[i];
	return h;
}

static int sec_in_image(const Elf64_Shdr *s, size_t size)
{
	return s->sh_offset <= size && s->sh_size <= size - s->sh_offset;
}

static size_t canonical_len(const char *name, size_t full_len)
{
	size_t clen = full_len;
	const char *dollar = memchr(name, '$', full_len);
	const char *llvm = NULL;

	for (size_t i = 0; i + 6 <= full_len; i++) {
		if (!memcmp(name + i, ".llvm.", 6)) {
			llvm = name + i;
			break;
		}
	}
	if (dollar && (size_t)(dollar - name) < clen)
		clen = (size_t)(dollar - name);
	if (llvm && (size_t)(llvm - name) < clen)
		clen = (size_t)(llvm - name);
	return clen;
}

static void resolve_undef_symbols(unsigned char *buf, size_t mod_sz,
				  struct undef_sym *undefs, int *out_count,
				  uint64_t *out_nonzero_addrs)
{
	Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
	Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
	Elf64_Sym *syms = NULL;
	const char *strtab = NULL;
	size_t str_sz = 0, num_syms = 0;
	int head[HASH_SIZE];
	int count = 0;

	*out_count = 0;
	*out_nonzero_addrs = 0;

	for (int i = 0; i < HASH_SIZE; i++)
		head[i] = -1;

	for (uint16_t i = 0; i < eh->e_shnum; i++) {
		if (sh[i].sh_type == SHT_SYMTAB) {
			if (!sec_in_image(&sh[i], mod_sz) || sh[i].sh_link >= eh->e_shnum)
				return;
			if (sh[sh[i].sh_link].sh_type != SHT_STRTAB ||
			    !sec_in_image(&sh[sh[i].sh_link], mod_sz))
				return;
			syms = (Elf64_Sym *)(buf + sh[i].sh_offset);
			num_syms = sh[i].sh_size / sizeof(Elf64_Sym);
			strtab = (const char *)(buf + sh[sh[i].sh_link].sh_offset);
			str_sz = sh[sh[i].sh_link].sh_size;
			break;
		}
	}
	if (!syms || !strtab)
		return;

	for (size_t i = 1; i < num_syms; i++) {
		const char *name;
		size_t max_len, len = 0;
		uint64_t h;

		if (syms[i].st_shndx != SHN_UNDEF || !syms[i].st_name ||
		    syms[i].st_name >= str_sz)
			continue;
		name = strtab + syms[i].st_name;
		max_len = str_sz - syms[i].st_name;
		while (len < max_len && name[len])
			len++;
		if (!len || count >= MAX_UNDEF_SYMS)
			continue;

		h = hash_strn(name, len);
		undefs[count] = (struct undef_sym){
			.sym = &syms[i],
			.name = name,
			.hash = h,
			.len = len,
			.addr = 0,
			.state = MATCH_NONE,
			.next = head[h % HASH_SIZE],
		};
		head[h % HASH_SIZE] = count++;
	}

	*out_count = count;
	if (!count)
		return;

	kptr_relax();
	FILE *fp = fopen("/proc/kallsyms", "r");
	if (fp) {
		static char kbuf[65536];
		char line[1024];

		setvbuf(fp, kbuf, _IOFBF, sizeof(kbuf));
		while (fgets(line, sizeof(line), fp)) {
			char *p = line;
			char *endptr;
			uint64_t addr;
			const char *sym_name;
			size_t full_len, clen;
			uint64_t h_full, h_canon;

			while (*p == ' ' || *p == '\t')
				p++;
			addr = strtoull(p, &endptr, 16);
			if (endptr == p || (*endptr != ' ' && *endptr != '\t'))
				continue;

			p = endptr;
			while (*p == ' ' || *p == '\t')
				p++;
			if (!*p)
				continue;
			p++; /* symbol type */
			while (*p == ' ' || *p == '\t')
				p++;
			if (!*p || *p == '\n' || *p == '\r')
				continue;

			sym_name = p;
			while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
				p++;
			full_len = (size_t)(p - sym_name);

			/* Skip symbols with a 4th field ([module]) so we only resolve core kernel symbols */
			while (*p == ' ' || *p == '\t')
				p++;
			if (*p && *p != '\r' && *p != '\n')
				continue;

			if (addr == 0)
				continue;
			(*out_nonzero_addrs)++;

			h_full = hash_strn(sym_name, full_len);
			for (int idx = head[h_full % HASH_SIZE]; idx != -1; idx = undefs[idx].next) {
				struct undef_sym *u = &undefs[idx];
				if (u->hash == h_full && u->len == full_len &&
				    !memcmp(u->name, sym_name, full_len)) {
					if (u->state == MATCH_NONE || u->state == MATCH_CANONICAL) {
						u->state = MATCH_EXACT;
						u->addr = addr;
					} else if (u->state == MATCH_EXACT && u->addr != addr) {
						u->state = MATCH_AMBIGUOUS;
						u->addr = 0;
					}
				}
			}

			clen = canonical_len(sym_name, full_len);
			if (clen != full_len && clen > 0) {
				h_canon = hash_strn(sym_name, clen);
				for (int idx = head[h_canon % HASH_SIZE]; idx != -1; idx = undefs[idx].next) {
					struct undef_sym *u = &undefs[idx];
					if (u->hash == h_canon && u->len == clen &&
					    !memcmp(u->name, sym_name, clen)) {
						if (u->state == MATCH_NONE) {
							u->state = MATCH_CANONICAL;
							u->addr = addr;
						} else if (u->state == MATCH_CANONICAL && u->addr != addr) {
							u->state = MATCH_AMBIGUOUS;
							u->addr = 0;
						}
					}
				}
			}
		}
		fclose(fp);
	}

	for (int i = 0; i < count; i++) {
		if ((undefs[i].state == MATCH_EXACT || undefs[i].state == MATCH_CANONICAL) &&
		    undefs[i].addr != 0) {
			undefs[i].sym->st_shndx = SHN_ABS;
			undefs[i].sym->st_value = undefs[i].addr;
		}
	}
}

static Elf64_Shdr *find_modinfo_shdr(unsigned char *buf, size_t mod_sz)
{
	Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
	Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
	const char *shstr;
	size_t shstr_sz;

	if (eh->e_shstrndx >= eh->e_shnum || !sec_in_image(&sh[eh->e_shstrndx], mod_sz))
		return NULL;
	shstr = (const char *)(buf + sh[eh->e_shstrndx].sh_offset);
	shstr_sz = sh[eh->e_shstrndx].sh_size;

	for (uint16_t i = 0; i < eh->e_shnum; i++) {
		if (sh[i].sh_type == SHT_PROGBITS && sh[i].sh_name + 9 <= shstr_sz &&
		    !memcmp(shstr + sh[i].sh_name, ".modinfo", 9) &&
		    sec_in_image(&sh[i], mod_sz))
			return &sh[i];
	}
	return NULL;
}

static int patch_vermagic(unsigned char *buf, size_t *sz_out, size_t buf_cap, const char *req)
{
	Elf64_Shdr *mod = find_modinfo_shdr(buf, *sz_out);
	size_t req_len = strlen(req);
	size_t align, noff, pos = 0, len = 0;
	unsigned char *old_mod, *new_mod;
	int replaced = 0;

	if (!mod || !req_len || req_len > 512)
		return 0;

	align = (mod->sh_addralign && (mod->sh_addralign & (mod->sh_addralign - 1)) == 0)
		? (size_t)mod->sh_addralign : 8;
	if (align > 4096)
		align = 4096;

	noff = (*sz_out + align - 1) & ~(align - 1);
	if (noff >= buf_cap)
		return 0;

	old_mod = buf + mod->sh_offset;
	new_mod = buf + noff;

	while (pos < mod->sh_size) {
		const unsigned char *entry = old_mod + pos;
		size_t elen = strnlen((const char *)entry, mod->sh_size - pos);

		if (elen == 0) {
			pos++;
			continue;
		}
		if (elen >= 9 && !memcmp(entry, "vermagic=", 9)) {
			if (!replaced) {
				if (noff + len + 9 + req_len + 1 > buf_cap)
					return 0;
				memcpy(new_mod + len, "vermagic=", 9);
				len += 9;
				memcpy(new_mod + len, req, req_len);
				len += req_len;
				new_mod[len++] = '\0';
				replaced = 1;
			}
		} else {
			if (noff + len + elen + 1 > buf_cap)
				return 0;
			memcpy(new_mod + len, entry, elen);
			len += elen;
			new_mod[len++] = '\0';
		}
		pos += elen + 1;
	}

	if (!replaced) {
		if (noff + len + 9 + req_len + 1 > buf_cap)
			return 0;
		memcpy(new_mod + len, "vermagic=", 9);
		len += 9;
		memcpy(new_mod + len, req, req_len);
		len += req_len;
		new_mod[len++] = '\0';
	}

	memset(buf + *sz_out, 0, noff - *sz_out);
	mod->sh_offset = noff;
	mod->sh_size = len;
	*sz_out = noff + len;
	return 1;
}

static void drain_kmsg(int kfd, char *req_ver, size_t req_cap,
		       char *diag_buf, size_t diag_cap)
{
	char rec[2048];
	size_t dlen = strlen(diag_buf);

	if (req_cap)
		req_ver[0] = '\0';
	if (kfd < 0)
		return;

	for (;;) {
		ssize_t n = read(kfd, rec, sizeof(rec) - 1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EPIPE)
				continue; /* kmsg record overwritten */
			break;
		}
		if (n == 0)
			break;
		rec[n] = '\0';

		const char *msg = strchr(rec, ';');
		msg = msg ? msg + 1 : rec;

		const char *vm = strstr(msg, "version magic '");
		if (vm && req_cap) {
			const char *sep = strstr(vm + 15, "' should be '");
			if (sep) {
				const char *vstart = sep + 13;
				const char *vend = strchr(vstart, '\'');
				if (vend && vend > vstart && (size_t)(vend - vstart) < req_cap) {
					size_t vlen = (size_t)(vend - vstart);
					memcpy(req_ver, vstart, vlen);
					req_ver[vlen] = '\0';
				}
			}
		}

		if (strstr(msg, "uranmount") || strstr(msg, "nomount") ||
		    strstr(msg, "version magic") || strstr(msg, "Unknown symbol") ||
		    strstr(msg, "disagrees about version") || strstr(msg, "BPF") ||
		    strstr(msg, "BTF") || strstr(msg, "Invalid")) {
			size_t mlen = strcspn(msg, "\r\n");
			if (mlen > 0 && dlen + mlen + 4 < diag_cap) {
				if (dlen)
					diag_buf[dlen++] = '\n';
				memcpy(diag_buf + dlen, msg, mlen);
				dlen += mlen;
				diag_buf[dlen] = '\0';
			}
		}
	}
}

int main(int argc, char **argv)
{
	static struct undef_sym undefs[MAX_UNDEF_SYMS];
	static char params[4096];
	static char diag_buf[4096];
	int fd, mfd = -1, kfd = -1;
	struct stat st;
	size_t mod_sz, map_sz, plen = 0, total = 0;
	unsigned char *mod_buf;
	Elf64_Ehdr *eh;
	int nundef = 0;
	uint64_t nonzero_addrs = 0;
	int retries = 5, last_err = 0;
	long ret = -1;
	char last_req_ver[256] = {0};

	if (argc < 2) {
		fprintf(stderr, "Usage: %s <module.ko> [params...]\n", argv[0]);
		return 2;
	}

	atexit(kptr_restore);

	for (int i = 2; i < argc; i++) {
		size_t alen = strlen(argv[i]);
		if (plen + (plen ? 1 : 0) + alen >= sizeof(params)) {
			fprintf(stderr, "lkm_loader: module parameters too long\n");
			return 2;
		}
		if (plen)
			params[plen++] = ' ';
		memcpy(params + plen, argv[i], alen);
		plen += alen;
	}
	params[plen] = '\0';

	fd = open(argv[1], O_RDONLY);
	if (fd < 0 || fstat(fd, &st) < 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
		fprintf(stderr, "lkm_loader: cannot open %s: %s\n",
			argv[1], strerror(errno));
		if (fd >= 0) close(fd);
		return 1;
	}

	mod_sz = (size_t)st.st_size;
	map_sz = mod_sz + MODINFO_HEADROOM;
	mfd = (int)syscall(SYS_memfd_create, "ko", MFD_CLOEXEC);
	if (mfd < 0) {
		fprintf(stderr, "lkm_loader: memfd_create failed: %s\n", strerror(errno));
		close(fd);
		return 1;
	}
	if (ftruncate(mfd, (off_t)map_sz) < 0) {
		fprintf(stderr, "lkm_loader: ftruncate failed: %s\n", strerror(errno));
		close(mfd);
		close(fd);
		return 1;
	}
	mod_buf = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	if (mod_buf == MAP_FAILED) {
		fprintf(stderr, "lkm_loader: mmap failed: %s\n", strerror(errno));
		close(mfd);
		close(fd);
		return 1;
	}

	while (total < mod_sz) {
		ssize_t rn = read(fd, mod_buf + total, mod_sz - total);
		if (rn > 0)
			total += (size_t)rn;
		else if (rn < 0 && errno == EINTR)
			continue;
		else {
			fprintf(stderr, "lkm_loader: short read on %s\n", argv[1]);
			munmap(mod_buf, map_sz);
			close(mfd);
			close(fd);
			return 1;
		}
	}
	close(fd);

	eh = (Elf64_Ehdr *)mod_buf;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_ident[EI_DATA] != ELFDATA2LSB ||
	    eh->e_type != ET_REL ||
	    eh->e_machine != EM_AARCH64 ||
	    eh->e_shentsize != sizeof(Elf64_Shdr) ||
	    !eh->e_shnum || !eh->e_shoff || eh->e_shoff > mod_sz ||
	    (size_t)eh->e_shnum > (mod_sz - eh->e_shoff) / sizeof(Elf64_Shdr)) {
		fprintf(stderr, "lkm_loader: invalid ELF64 AArch64 ET_REL image: %s\n", argv[1]);
		munmap(mod_buf, map_sz);
		close(mfd);
		return 1;
	}

	resolve_undef_symbols(mod_buf, mod_sz, undefs, &nundef, &nonzero_addrs);
	kptr_restore();

	if (nundef > 0 && nonzero_addrs == 0) {
		fprintf(stderr, "lkm_loader: /proc/kallsyms addresses hidden (kptr_restrict)\n");
		munmap(mod_buf, map_sz);
		close(mfd);
		return 1;
	}

	kfd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	if (kfd < 0)
		kfd = open("/kmsg", O_RDONLY | O_NONBLOCK);
	if (kfd >= 0)
		lseek(kfd, 0, SEEK_END);

	while (retries-- > 0) {
		char req_ver[256] = {0};

		ret = syscall(SYS_init_module, mod_buf, mod_sz, params);
		if (ret != 0 && (errno == ENOSYS || errno == EPERM)) {
			if (ftruncate(mfd, (off_t)mod_sz) == 0)
				ret = syscall(SYS_finit_module, mfd, params, 0);
		}
		if (ret == 0 || errno == EEXIST) {
			int existed = (ret != 0 && errno == EEXIST);
			if (kfd >= 0) close(kfd);
			munmap(mod_buf, map_sz);
			close(mfd);
			printf("[+] %s: %s\n", existed ? "Already loaded" : "Loaded", argv[1]);
			return 0;
		}

		last_err = errno;
		usleep(50000);
		drain_kmsg(kfd, req_ver, sizeof(req_ver), diag_buf, sizeof(diag_buf));

		if (req_ver[0] && strcmp(req_ver, last_req_ver) != 0) {
			snprintf(last_req_ver, sizeof(last_req_ver), "%s", req_ver);
			if (patch_vermagic(mod_buf, &mod_sz, map_sz, req_ver)) {
				fprintf(stderr, "[!] Vermagic patched to '%s'\n", req_ver);
				continue;
			}
			fprintf(stderr, "[-] Vermagic patch failed (headroom exhausted)\n");
		}
		break;
	}

	if (kfd >= 0)
		close(kfd);
	munmap(mod_buf, map_sz);
	close(mfd);

	fprintf(stderr, "[-] Failed to load %s: %s (errno=%d)\n",
		argv[1], strerror(last_err), last_err);
	if (nundef > 0) {
		int shown = 0;
		for (int i = 0; i < nundef; i++) {
			if (undefs[i].state == MATCH_NONE || undefs[i].state == MATCH_AMBIGUOUS) {
				if (shown == 0)
					fprintf(stderr, "[-] Unresolved/ambiguous symbols:");
				if (shown < 16)
					fprintf(stderr, " %s(%s)", undefs[i].name,
						undefs[i].state == MATCH_AMBIGUOUS ? "ambig" : "miss");
				shown++;
			}
		}
		if (shown > 0)
			fprintf(stderr, shown > 16 ? " (+%d more)\n" : "\n", shown - 16);
	}
	if (diag_buf[0])
		fprintf(stderr, "[-] kmsg:\n%s\n", diag_buf);
	return 1;
}
