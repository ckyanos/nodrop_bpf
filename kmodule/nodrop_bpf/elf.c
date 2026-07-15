#include <linux/kernel.h>
#include <linux/elf.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/mman.h>
#include <linux/namei.h>
#include <linux/uaccess.h>
#include <linux/binfmts.h>
#include <linux/ptrace.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>

#include "nodrop.h"


#if ELF_EXEC_PAGESIZE > PAGE_SIZE
#define ELF_MIN_ALIGN	ELF_EXEC_PAGESIZE
#else
#define ELF_MIN_ALIGN	PAGE_SIZE
#endif

#define ELF_PAGESTART(_v) ((_v) & ~(unsigned long)(ELF_MIN_ALIGN-1))
#define ELF_PAGEOFFSET(_v) ((_v) & (ELF_MIN_ALIGN-1))
#define ELF_PAGEALIGN(_v) (((_v) + ELF_MIN_ALIGN - 1) & ~(ELF_MIN_ALIGN - 1))

/* We need to explicitly zero any fractional pages
   after the data section (i.e. bss).  This would
   contain the junk from the file that should not
   be in memory
 */
static int
padzero(unsigned long elf_bss) {
    unsigned long nbyte;

    nbyte = ELF_PAGEOFFSET(elf_bss);
    if (nbyte) {
        nbyte = ELF_MIN_ALIGN - nbyte;
        if (clear_user((void __user *) elf_bss, nbyte)) {
            return -EFAULT;
        }
    }
    return 0;
}

static int
elf_mapping_bounds(const struct elf_phdr *phdr, int nr,
                   unsigned long *min_addr, unsigned long *mapping_size)
{
    unsigned long first = ULONG_MAX;
    unsigned long last = 0;
    bool pt_load = false;
    int i;

    for (i = 0; i < nr; i++) {
        if (phdr[i].p_type == PT_LOAD) {
            unsigned long start;
            unsigned long end;

            if (phdr[i].p_filesz > phdr[i].p_memsz ||
                phdr[i].p_vaddr >= TASK_SIZE ||
                phdr[i].p_memsz > TASK_SIZE - phdr[i].p_vaddr)
                return -EINVAL;

            start = ELF_PAGESTART(phdr[i].p_vaddr);
            end = ELF_PAGEALIGN(phdr[i].p_vaddr + phdr[i].p_memsz);
            first = MIN(first, start);
            last = MAX(last, end);
            pt_load = true;
        }
    }

    if (!pt_load || last <= first)
        return -EINVAL;

    *min_addr = first;
    *mapping_size = last - first;
    return 0;
}

static unsigned long
total_mapping_size(const struct elf_phdr *phdr, int nr)
{
    unsigned long min_addr;
    unsigned long mapping_size;

    if (elf_mapping_bounds(phdr, nr, &min_addr, &mapping_size) != 0)
        return 0;
    return mapping_size;
}

static int
elf_map_reserved_segment(struct file *filep, unsigned long load_bias,
                         const struct elf_phdr *eppnt, int prot)
{
    unsigned long page_addr;
    unsigned long file_map_size;
    unsigned long file_offset;
    unsigned long zero_start;
    unsigned long zero_end;
    unsigned long anon_start;
    unsigned long anon_end;
    unsigned long map_addr;

    page_addr = ELF_PAGESTART(load_bias + eppnt->p_vaddr);
    zero_start = load_bias + eppnt->p_vaddr + eppnt->p_filesz;
    zero_end = load_bias + eppnt->p_vaddr + eppnt->p_memsz;

    if (eppnt->p_filesz) {
        if (eppnt->p_offset < ELF_PAGEOFFSET(eppnt->p_vaddr))
            return -EINVAL;

        file_offset = eppnt->p_offset - ELF_PAGEOFFSET(eppnt->p_vaddr);
        file_map_size = ELF_PAGEALIGN(eppnt->p_filesz +
                                      ELF_PAGEOFFSET(eppnt->p_vaddr));
        map_addr = vm_mmap(filep, page_addr, file_map_size, prot,
                           MAP_PRIVATE | MAP_FIXED, file_offset);
        if (BAD_ADDR(map_addr))
            return (int)map_addr;
        if (map_addr != page_addr)
            return -EFAULT;

        if (eppnt->p_memsz > eppnt->p_filesz) {
            /*
             * Zero the end of the last file-backed page. Keep compatibility
             * with non-writable segments where this may legitimately fail.
             */
            if (padzero(zero_start) && (prot & PROT_WRITE))
                return -EFAULT;
        }
    } else {
        zero_start = page_addr;
    }

    if (eppnt->p_memsz > eppnt->p_filesz) {
        anon_start = eppnt->p_filesz ? ELF_PAGEALIGN(zero_start) : zero_start;
        anon_end = ELF_PAGEALIGN(zero_end);
        if (anon_end > anon_start) {
            map_addr = vm_mmap(NULL, anon_start, anon_end - anon_start, prot,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, 0);
            if (BAD_ADDR(map_addr))
                return (int)map_addr;
            if (map_addr != anon_start)
                return -EFAULT;
        }
    }

    return 0;
}

int
elf_load_phdrs(struct elfhdr *elf_ex,
               struct file *elf_file,
               struct elf_phdr **elf_phdrs)
{
    struct elf_phdr *elf_phdata;
    int retval, size, err = -1;
    loff_t pos = elf_ex->e_phoff;

    /*
     * If the size of this structure has changed, then punt, since
     * we will be doing the wrong thing.
     */
    if (elf_ex->e_phentsize != sizeof(struct elf_phdr))
        goto out;

    /* Sanity check the number of program headers... */
    if (elf_ex->e_phnum < 1 ||
        elf_ex->e_phnum > 65536U / sizeof(struct elf_phdr))
        goto out;

    /* ...and their total size. */
    size = sizeof(struct elf_phdr) * elf_ex->e_phnum;
    if (size > ELF_MIN_ALIGN)
        goto out;

    elf_phdata = vmalloc(size);
    if (!elf_phdata)
        goto out;

    /* Read in the program headers */
    retval = kernel_read(elf_file, elf_phdata, size, &pos);
    if (retval != size) {
        err = (retval < 0) ? retval : -EIO;
        goto out;
    }

    /* Success! */
    err = 0;
out:
    if (err) {
        vfree(elf_phdata);
        elf_phdata = NULL;
    }
    *elf_phdrs = elf_phdata;
    return err;
}

int
elf_load_shdrs(struct elfhdr *elf_ex,
               struct file *elf_file,
               struct elf_shdr **elf_shdrs)
{
    struct elf_shdr *elf_shdata;
    int retval, size, err = -1;
    loff_t pos = elf_ex->e_shoff;

    /*
     * If the size of this structure has changed, then punt, since
     * we will be doing the wrong thing.
     */
    if (elf_ex->e_shentsize != sizeof(struct elf_shdr))
        goto out;

    /* Sanity check the number of section headers... */
    if (elf_ex->e_shnum < 1 ||
        elf_ex->e_shnum > 65536U / sizeof(struct elf_shdr))
        goto out;

    /* ...and their total size. */
    size = sizeof(struct elf_shdr) * elf_ex->e_shnum;
    if (size > ELF_MIN_ALIGN)
        goto out;

    elf_shdata = vmalloc(size);
    if (!elf_shdata)
        goto out;
    /* Read in the section headers */
    retval = kernel_read(elf_file, elf_shdata, size, &pos);
    if (retval != size) {
        err = (retval < 0) ? retval : -EIO;
        goto out;
    }

    /* Success! */
    err = 0;
out:
    if (err) {
        vfree(elf_shdata);
        elf_shdata = NULL;
    }
    *elf_shdrs = elf_shdata;
    return err;
}

int
elf_load_shstrtab(struct elfhdr *elf_ex,
                  struct elf_shdr *elf_shdrs,
                  struct file *elf_file,
                  char **elf_shstrtab)
{
    int retval, size, err = -1;
    char *elf_shstrdata;
    loff_t pos;
    struct elf_shdr *str_shdr = &elf_shdrs[elf_ex->e_shstrndx];

    if (elf_ex->e_shstrndx < 1 || elf_ex->e_shstrndx >= elf_ex->e_shnum)
        goto out;

    size = str_shdr->sh_size;
    pos = str_shdr->sh_offset;

    elf_shstrdata = vmalloc(size);
    if (!elf_shstrdata)
        goto out;

    retval = kernel_read(elf_file, elf_shstrdata, size, &pos);
    if (retval != size) {
        err = (retval < 0) ? retval : -EIO;
        goto out;
    }

    err = 0;

out:
    if (err) {
        vfree(elf_shstrdata);
        elf_shstrdata = NULL;
    }
    *elf_shstrtab = elf_shstrdata;
    return err;
}

unsigned long
elf_load_binary(struct elfhdr *elf_ex,
        struct file *binary, uint64_t *map_addr, unsigned long *map_len,
        unsigned long no_base, struct elf_phdr *elf_phdrs) {
    int i;
    int reserve_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    unsigned long min_addr;
    unsigned long total_size;
    unsigned long reserve_addr = 0;
    unsigned long base;
    unsigned long load_bias;
    int error;

    if (map_addr)
        *map_addr = 0;
    if (map_len)
        *map_len = 0;

    /* First of all, some simple consistency checks */
    if (elf_ex->e_type != ET_EXEC &&
        elf_ex->e_type != ET_DYN)
        return -ENOEXEC;

    error = elf_mapping_bounds(elf_phdrs, elf_ex->e_phnum,
                               &min_addr, &total_size);
    if (error)
        return error;

    if (elf_ex->e_type == ET_EXEC) {
        reserve_addr = min_addr;
        reserve_flags |= MAP_FIXED_NOREPLACE;
    } else if (no_base) {
        if (no_base >= TASK_SIZE || min_addr > TASK_SIZE - no_base)
            return -EINVAL;
        reserve_addr = ELF_PAGESTART(no_base + min_addr);
        reserve_flags |= MAP_FIXED_NOREPLACE;
    }

    /*
     * Keep the entire monitor image reserved while replacing individual
     * PT_LOAD ranges.  In a shared mm this prevents a concurrently-starting
     * thread from allocating one image in another image's ELF holes.
     */
    base = vm_mmap(NULL, reserve_addr, total_size, PROT_NONE,
                   reserve_flags, 0);
    if (BAD_ADDR(base))
        return base;
    if (reserve_addr && base != reserve_addr) {
        vm_munmap(base, total_size);
        return -EFAULT;
    }

    load_bias = base - min_addr;
    for (i = 0; i < elf_ex->e_phnum; i++) {
        const struct elf_phdr *eppnt = &elf_phdrs[i];
        int elf_prot = 0;

        if (eppnt->p_type != PT_LOAD)
            continue;
        if (eppnt->p_flags & PF_R)
            elf_prot |= PROT_READ;
        if (eppnt->p_flags & PF_W)
            elf_prot |= PROT_WRITE;
        if (eppnt->p_flags & PF_X)
            elf_prot |= PROT_EXEC;

        error = elf_map_reserved_segment(binary, load_bias, eppnt, elf_prot);
        if (error) {
            vpr_err("elf map failed target=%lx vaddr=%llx filesz=%llx memsz=%llx prot=0x%x reserve=%lx+%lx ret=%d\n",
                    load_bias + (unsigned long)eppnt->p_vaddr,
                    (unsigned long long)eppnt->p_vaddr,
                    (unsigned long long)eppnt->p_filesz,
                    (unsigned long long)eppnt->p_memsz,
                    elf_prot, base, total_size, error);
            vm_munmap(base, total_size);
            return error;
        }
    }

    if (map_addr)
        *map_addr = base;
    if (map_len)
        *map_len = total_size;
    return load_bias;
}

unsigned long
elf_load_binary_anon(struct elfhdr *elf_ex,
        struct file *binary, uint64_t *map_addr,
        unsigned long no_base, struct elf_phdr *elf_phdrs)
{
    int i;
    elf_addr_t min_addr = -1;
    unsigned long total_size;
    unsigned long base;
    unsigned long load_addr;
    char *kbuf = NULL;

    if (elf_ex->e_type != ET_EXEC && elf_ex->e_type != ET_DYN)
        return -ENOEXEC;

    total_size = total_mapping_size(elf_phdrs, elf_ex->e_phnum);
    if (!total_size)
        return -EINVAL;

    for (i = 0; i < elf_ex->e_phnum; i++) {
        if (elf_phdrs[i].p_type == PT_LOAD)
            min_addr = MIN(min_addr, ELF_PAGESTART(elf_phdrs[i].p_vaddr));
    }

    total_size = ELF_PAGEALIGN(total_size);
    if (no_base) {
        base = vm_mmap(NULL, ELF_PAGESTART(no_base + min_addr), total_size,
                       PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, 0);
    } else {
        base = vm_mmap(NULL, 0, total_size,
                       PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, 0);
    }
    if (BAD_ADDR(base))
        return base;

    load_addr = base - min_addr;
    if (map_addr)
        *map_addr = base;

    for (i = 0; i < elf_ex->e_phnum; i++) {
        struct elf_phdr *eppnt = &elf_phdrs[i];
        unsigned long seg_addr;
        loff_t pos;
        ssize_t nread;

        if (eppnt->p_type != PT_LOAD)
            continue;
        if (eppnt->p_filesz > eppnt->p_memsz ||
            eppnt->p_memsz > TASK_SIZE ||
            TASK_SIZE - eppnt->p_memsz < eppnt->p_vaddr) {
            vm_munmap(base, total_size);
            return -EINVAL;
        }
        if (!eppnt->p_filesz)
            continue;

        if (!kbuf) {
            kbuf = vmalloc(PAGE_SIZE);
            if (!kbuf) {
                vm_munmap(base, total_size);
                return -ENOMEM;
            }
        }

        seg_addr = load_addr + eppnt->p_vaddr;
        pos = eppnt->p_offset;
        while (pos < (loff_t)(eppnt->p_offset + eppnt->p_filesz)) {
            loff_t dst_pos = pos;
            size_t chunk = MIN((size_t)PAGE_SIZE,
                               (size_t)(eppnt->p_offset + eppnt->p_filesz - pos));

            nread = kernel_read(binary, kbuf, chunk, &pos);
            if (nread != (ssize_t)chunk ||
                copy_to_user((void __user *)(seg_addr + dst_pos - eppnt->p_offset),
                             kbuf, chunk)) {
                vfree(kbuf);
                vm_munmap(base, total_size);
                return nread < 0 ? nread : -EFAULT;
            }
        }
    }

    if (kbuf)
        vfree(kbuf);
    return load_addr;
}

void elf_reg_init(struct thread_struct *t,
				   struct pt_regs *regs, const u16 ds)
{
	/* ax gets execve's return value. */
	/*regs->ax = */ regs->bx = regs->cx = regs->dx = 0;
	regs->si = regs->di = regs->bp = 0;
	regs->r8 = regs->r9 = regs->r10 = regs->r11 = 0;
	regs->r12 = regs->r13 = regs->r14 = regs->r15 = 0;
	t->fsbase = t->gsbase = 0;
	t->fsindex = t->gsindex = 0;
	t->ds = t->es = ds;
}
