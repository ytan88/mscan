// SPDX-License-Identifier: GPL-2.0-only
/*
 * victim.c - a test program that tampers with itself in known ways, for pmscan.
 *
 * Copyright (C) 2026 Yiping Tan
 *
 * Usage: victim MODE [ARG]. Prints "ready PID" when done, then idles. Every
 * mode changes only this process.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef STATIC
#include <dlfcn.h>
#endif

#define PAGE 4096UL
#define PG(p) ((void *)((unsigned long)(p) & ~(PAGE - 1)))

static void die(const char *what)
{
	perror(what);
	exit(2);
}

/* The protection of the page holding @p, from /proc/self/maps. */
static int page_prot(void *p)
{
	unsigned long a = (unsigned long)p, lo, hi;
	char perms[5], line[512];
	FILE *f = fopen("/proc/self/maps", "r");
	int prot = -1;

	if (!f)
		die("/proc/self/maps");
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "%lx-%lx %4s", &lo, &hi, perms) == 3 && lo <= a && a < hi) {
			prot = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) |
			       (perms[2] == 'x' ? PROT_EXEC : 0);
			break;
		}
	fclose(f);
	if (prot < 0) {
		fprintf(stderr, "%p is not mapped\n", p);
		exit(2);
	}
	return prot;
}

/* Write @n bytes at @dst whatever the page protection is, then restore it (@src may overlap @dst). */
static void poke(void *dst, const void *src, size_t n)
{
	int prot = page_prot(dst);

	if (mprotect(PG(dst), PAGE, prot | PROT_WRITE))
		die("mprotect");
	memmove(dst, src, n);
	if (mprotect(PG(dst), PAGE, prot))
		die("mprotect");
}

/* An executable anonymous page holding @code. */
static void *anon_code(const unsigned char *code, size_t n)
{
	unsigned char *p = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		die("mmap");
	memcpy(p, code, n);
	if (mprotect(p, PAGE, PROT_READ | PROT_EXEC))
		die("mprotect");
	return p;
}

static const unsigned char RET0[] = { 0x31, 0xc0, 0xc3 };	/* xor eax,eax; ret */
/* mov eax, SYS_pause; syscall; jmp back: a thread that sleeps in foreign code */
static const unsigned char PAUSE_LOOP[] = { 0xb8, 0x22, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xf7 };

/* RELRO data of this program: a function pointer the "relro" mode redirects */
static pid_t my_getppid(void) { return getppid(); }
struct ops { pid_t (*get)(void); };
static const struct ops ops_tab = { my_getppid };
static const struct ops *volatile ops_ptr = &ops_tab;

#ifndef STATIC
/* "gotself": a function of this program that is not its PLT */
static pid_t own_stub(void) { return 0; }

/* This program's GOT slot for @name (JUMP_SLOT or GLOB_DAT). */
static void **got_slot(const char *name)
{
	struct link_map *lm = dlopen(NULL, RTLD_NOW);
	ElfW(Dyn) *d;
	ElfW(Sym) *sym = 0;
	const char *str = 0;
	ElfW(Rela) *jr = 0, *ra = 0;
	size_t jrsz = 0, rasz = 0, i;

	dlinfo(lm, RTLD_DI_LINKMAP, &lm);
	for (d = lm->l_ld; d->d_tag; d++) {
		if (d->d_tag == DT_SYMTAB) sym = (void *)d->d_un.d_ptr;
		if (d->d_tag == DT_STRTAB) str = (void *)d->d_un.d_ptr;
		if (d->d_tag == DT_JMPREL) jr = (void *)d->d_un.d_ptr;
		if (d->d_tag == DT_PLTRELSZ) jrsz = d->d_un.d_val;
		if (d->d_tag == DT_RELA) ra = (void *)d->d_un.d_ptr;
		if (d->d_tag == DT_RELASZ) rasz = d->d_un.d_val;
	}
	for (i = 0; jr && i < jrsz / sizeof(*jr); i++)
		if (!strcmp(str + sym[ELF64_R_SYM(jr[i].r_info)].st_name, name))
			return (void **)(lm->l_addr + jr[i].r_offset);
	for (i = 0; ra && i < rasz / sizeof(*ra); i++)
		if (ELF64_R_TYPE(ra[i].r_info) == R_X86_64_GLOB_DAT &&
		    !strcmp(str + sym[ELF64_R_SYM(ra[i].r_info)].st_name, name))
			return (void **)(lm->l_addr + ra[i].r_offset);
	fprintf(stderr, "no GOT slot for %s\n", name);
	exit(2);
}

static void set_got(const char *name, void *v)
{
	poke(got_slot(name), &v, sizeof(v));
}

/* The page ranges of every PT_LOAD of the library whose name contains @name. */
static unsigned long seg_lo[16], seg_hi[16];
static int nseg;

static int find_segs(struct dl_phdr_info *info, size_t size, void *name)
{
	int i;

	(void)size;
	if (!strstr(info->dlpi_name, name))
		return 0;
	for (i = 0; i < info->dlpi_phnum && nseg < 16; i++) {
		const ElfW(Phdr) *p = &info->dlpi_phdr[i];

		if (p->p_type != PT_LOAD)
			continue;
		seg_lo[nseg] = (info->dlpi_addr + p->p_vaddr) & ~(PAGE - 1);
		seg_hi[nseg++] = (info->dlpi_addr + p->p_vaddr + p->p_memsz + PAGE - 1) & ~(PAGE - 1);
	}
	return 1;
}

static void *open_lib(const char *path, int flags)
{
	void *h = dlopen(path, flags);

	if (!h) {
		fprintf(stderr, "dlopen %s: %s\n", path, dlerror());
		exit(2);
	}
	return h;
}
#endif

static int tamper(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "clean";
	const char *arg = argc > 2 ? argv[2] : "";

	if (!strcmp(mode, "clean")) {
		return 0;
	} else if (!strcmp(mode, "rename")) {		/* ps: a comm that looks like a kernel thread */
		prctl(PR_SET_NAME, arg[0] ? arg : "kworker/0:1");
	} else if (!strcmp(mode, "relro")) {		/* function pointer in .data.rel.ro */
		void *stub = anon_code(RET0, sizeof(RET0));

		/*
		 * Writes a const object on purpose (undefined behaviour in C): RELRO tampering is
		 * what this mode simulates. ops_ptr is volatile, so the compiler still loads
		 * ops_tab.get at run time, after poke() made the page writable for the write.
		 */
		poke((void *)&ops_tab.get, &stub, sizeof(stub));
	} else if (!strcmp(mode, "initarray")) {	/* .init_array entry -> foreign code */
		extern void (*__init_array_start[])(void);
		void *stub = anon_code(RET0, sizeof(RET0));
		poke(&__init_array_start[0], &stub, sizeof(stub));
	} else if (!strcmp(mode, "vdso")) {		/* one byte of our own vDSO */
		unsigned char *v = (unsigned char *)getauxval(AT_SYSINFO_EHDR) + 0x800, b = *v ^ 0xff;
		int fd = open("/proc/self/mem", O_RDWR);

		if (fd < 0 || pwrite(fd, &b, 1, (off_t)(unsigned long)v) != 1)
			die("/proc/self/mem");
		close(fd);
	} else if (!strcmp(mode, "anon-thread")) {	/* a thread sleeping in anonymous code */
		pthread_t t;

		if (pthread_create(&t, 0, (void *(*)(void *))anon_code(PAUSE_LOOP, sizeof(PAUSE_LOOP)), 0))
			die("pthread_create");
		usleep(100000);
	} else if (!strcmp(mode, "elf-anon")) {	/* an ELF image in executable anonymous memory */
		int fd = open(arg[0] ? arg : "/proc/self/exe", O_RDONLY);
		unsigned char *p = mmap(0, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (fd < 0 || p == MAP_FAILED || read(fd, p, 16 * PAGE) < 64 ||
		    mprotect(p, 16 * PAGE, PROT_READ | PROT_EXEC))
			die("elf-anon");
		close(fd);
	} else if (!strcmp(mode, "memfd-exec")) {	/* re-run ourselves from a memfd */
		int in = open("/proc/self/exe", O_RDONLY | O_CLOEXEC), fd = memfd_create("victim", MFD_CLOEXEC);
		char buf[65536];
		ssize_t n;
		char *const av[] = { "victim", "clean", 0 };
		extern char **environ;

		if (in < 0 || fd < 0)
			die("memfd-exec");
		while ((n = read(in, buf, sizeof(buf))) > 0)
			if (write(fd, buf, n) != n)
				die("write");
		if (n < 0)
			die("read");
		fexecve(fd, av, environ);
		die("fexecve");
#ifndef STATIC
	} else if (!strcmp(mode, "patch") || !strcmp(mode, "patch-same") || !strcmp(mode, "pageout")) {
		unsigned char *p = dlsym(RTLD_DEFAULT, "strfry");	/* libc code nobody calls */
		unsigned char nops[2] = { 0x90, 0x90 };

		poke(p, !strcmp(mode, "patch-same") ? p : nops, 2);
		if (!strcmp(mode, "pageout") && madvise(PG(p), PAGE, MADV_PAGEOUT))
			die("madvise");
	} else if (!strcmp(mode, "gothijack")) {	/* GOT slot -> anonymous stub */
		set_got("getppid", anon_code(RET0, sizeof(RET0)));
	} else if (!strcmp(mode, "gotsame")) {	/* GOT slot -> another function of the right library */
		set_got("getppid", dlsym(RTLD_DEFAULT, "getpid"));
	} else if (!strcmp(mode, "gotdlopen")) {	/* GOT slot -> an RTLD_LOCAL library */
		set_got("getppid", dlsym(open_lib(arg, RTLD_NOW | RTLD_LOCAL), "getppid"));
	} else if (!strcmp(mode, "dlopen")) {		/* a plugin from a normal directory */
		open_lib("libz.so.1", RTLD_NOW);
	} else if (!strcmp(mode, "unlink")) {		/* a link_map entry unlinked to hide */
		struct link_map *lm;

		dlinfo(open_lib("libz.so.1", RTLD_NOW), RTLD_DI_LINKMAP, &lm);
		if (lm->l_prev)
			lm->l_prev->l_next = lm->l_next;
		if (lm->l_next)
			lm->l_next->l_prev = lm->l_prev;
	} else if (!strcmp(mode, "dangling")) {	/* a link_map entry whose object was unmapped */
		int i;

		open_lib("libz.so.1", RTLD_NOW);
		dl_iterate_phdr(find_segs, "libz.so");	/* unmap after: the headers are in there */
		for (i = 0; i < nseg; i++)
			munmap((void *)seg_lo[i], seg_hi[i] - seg_lo[i]);
	} else if (!strcmp(mode, "manual")) {		/* a library mapped by hand, without ld.so */
		/* ARG: the library (default: Debian's libz); its header page, and up to 4 pages of its code */
		int fd = open(arg[0] ? arg : "/usr/lib/x86_64-linux-gnu/libz.so.1", O_RDONLY);
		ElfW(Ehdr) eh;
		ElfW(Phdr) ph;
		unsigned long off = 0, len = 0;
		int i;

		if (fd < 0 || pread(fd, &eh, sizeof(eh), 0) != sizeof(eh) || memcmp(eh.e_ident, ELFMAG, SELFMAG))
			die("manual");
		for (i = 0; i < eh.e_phnum && !len; i++) {
			if (pread(fd, &ph, sizeof(ph), eh.e_phoff + (off_t)i * eh.e_phentsize) != sizeof(ph))
				die("manual: program headers");
			if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X) && ph.p_filesz) {
				off = ph.p_offset & ~(PAGE - 1);
				len = ((ph.p_offset + ph.p_filesz + PAGE - 1) & ~(PAGE - 1)) - off;
			}
		}
		if (!len) {
			fprintf(stderr, "manual: no executable PT_LOAD\n");
			exit(2);
		}
		if (mmap(0, PAGE, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED ||
		    mmap(0, len < 4 * PAGE ? len : 4 * PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, off) == MAP_FAILED)
			die("manual");
	} else if (!strcmp(mode, "memfd-lib")) {	/* a library loaded from a memfd */
		int in = open(arg, O_RDONLY), fd = memfd_create("libcase", 0);
		char buf[65536], path[64];
		ssize_t n;

		if (in < 0 || fd < 0)
			die("memfd-lib");
		while ((n = read(in, buf, sizeof(buf))) > 0)
			if (write(fd, buf, n) != n)
				die("write");
		if (n < 0)
			die("read");
		snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
		open_lib(path, RTLD_NOW);
	} else if (!strcmp(mode, "hollow")) {		/* our code replaced by anonymous memory */
		extern char etext;
		int (*hollow)(void *, size_t) = dlsym(open_lib(arg, RTLD_NOW | RTLD_LOCAL), "hollow");
		unsigned long lo = (unsigned long)PG(&tamper), hi = ((unsigned long)&etext + PAGE - 1) & ~(PAGE - 1);

		if (hollow((void *)lo, hi - lo))
			die("hollow");
	} else if (!strcmp(mode, "gotself")) {	/* GOT slot -> our own code, outside the PLT */
		set_got("getppid", (void *)own_stub);
	} else if (!strcmp(mode, "jit-overlap")) {	/* hollowing in a JIT process (R4) */
		int (*hollow)(void *, size_t) = dlsym(open_lib(arg, RTLD_NOW | RTLD_LOCAL), "hollow");
		void *z;

		open_lib("liborc-0.4.so.0", RTLD_NOW);	/* a JIT engine: anonymous code is a note now */
		z = dlsym(open_lib("libz.so.1", RTLD_NOW), "zlibVersion");
		if (!z || hollow(PG(z), PAGE))	/* ...but not inside libz's image */
			die("hollow");
#endif
	} else {
		fprintf(stderr, "unknown mode %s\n", mode);
		return 2;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (tamper(argc, argv))
		return 2;
	printf("ready %d\n", getpid());
	fflush(stdout);
	for (;;) {
		ops_ptr->get();
		sleep(1);
	}
}
