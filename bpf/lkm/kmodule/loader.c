#include <linux/elf.h>
#include <linux/file.h>
#include <linux/ptrace.h>
#include <linux/binfmts.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/ktime.h>
#include <linux/fs_struct.h>
#include <linux/delay.h>
#include <linux/mman.h>
#include <linux/vmalloc.h>

#include "nodrop.h"
#include "syscall.h"
#include "procinfo.h"

#include "common.h"
#include "events.h"
#include "config.h"

static struct elf_phdr *monitor_elf_phdata, *interp_elf_phdata;
static struct elf_shdr *monitor_elf_shdata;
static struct elfhdr   monitor_elf_ex, interp_elf_ex;
static struct file *filp_monitor, *filp_interpreter;

static unsigned long monitor_info_off;
static uint64_t monitor_phdr_vaddr;

#define NOD_MONITOR_STACK_SIZE (1024UL * 1024UL)

#define MAPPING_OK          0 
#define MAPPING_NEXT        1
#define MAPPING_FINISH      2
#define MAPPING_NOTFOUND    3

static int
get_monitor_addr(struct vm_area_struct const * const vma, void *arg)
{
    unsigned long addr = ((unsigned long *)arg)[0];
    unsigned long end = addr + ((unsigned long *)arg)[1];

    if (end < vma->vm_start)
        return MAPPING_FINISH;
    else if (MAX(vma->vm_start, addr) < MIN(vma->vm_end, end))
        return MAPPING_OK;
    return MAPPING_NEXT;
}

static int
check_mapping(int (*resolve) (struct vm_area_struct const * const vma, void *arg),
              void *arg)
{
    int retval;
    struct mm_struct *mm;
    struct vm_area_struct *vma;

    mm = current->mm;
    mmap_read_lock(mm);
    VMA_ITERATOR(vmi, mm, 0);
    for_each_vma(vmi, vma) {
        if (vma->vm_file == filp_monitor) {
            retval = (*resolve)((struct vm_area_struct const * const)vma, arg);
            switch(retval) {
            case MAPPING_OK:
            case MAPPING_FINISH:
                goto out;
            case MAPPING_NEXT:
                break;
            default:
                    mmap_read_unlock(mm);
                ASSERT(false);
            }
        }
    }

    retval = MAPPING_NOTFOUND;

out:
    mmap_read_unlock(mm);
    return retval;
}

int
nod_mmap_check(unsigned long addr, unsigned long length) 
{
    unsigned long arg[2] = {addr, length};
    return check_mapping(get_monitor_addr, (void *)arg) == MAPPING_OK ? 1 : 0;
}

static uint64_t
calc_phdr_addr(const struct elfhdr *exec,
               const struct elf_phdr *phdrs,
               uint64_t load_addr)
{
    int i;

    for (i = 0; i < exec->e_phnum; i++) {
        const struct elf_phdr *p = &phdrs[i];

        if (p->p_type != PT_LOAD)
            continue;

        if (p->p_offset <= exec->e_phoff &&
            exec->e_phoff < p->p_offset + p->p_filesz) {
            return load_addr + (exec->e_phoff - p->p_offset + p->p_vaddr);
        }
    }

    return load_addr + exec->e_phoff;
}

static unsigned long
create_stack_with_red_zone(unsigned long addr, unsigned long size)
{
    unsigned long stack_begin;
    unsigned long prefer_addr = addr;

    if (prefer_addr > PAGE_SIZE)
        prefer_addr -= PAGE_SIZE;

    stack_begin = vm_mmap(NULL, prefer_addr, size + PAGE_SIZE + PAGE_SIZE,
                          0, MAP_PRIVATE | MAP_ANONYMOUS, 0);
    if (BAD_ADDR(stack_begin))
        return stack_begin;

    addr = stack_begin + PAGE_SIZE;
    vm_munmap(addr, size);

    addr = vm_mmap(NULL, addr, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, 0);
    return addr;
}

static int
count_current_envc(void)
{
    int envc = 0;
    uint64_t env_start = current->mm->env_start;

    while (env_start < current->mm->env_end) {
        size_t len = strnlen_user((void __user *)env_start, MAX_ARG_STRLEN);

        if (!len || len > MAX_ARG_STRLEN)
            return -EFAULT;

        env_start += len;
        envc++;
    }

    return envc;
}

static int
plan_separated_stack(struct nod_stack_info *stack_info,
                     uint64_t *stack_info_addr,
                     uint64_t *target_sp,
                     int argc,
                     char *argv[])
{
#define STACK_ROUND_LOCAL(sp, items)  ((elf_addr_t __user *)(((uint64_t)((sp) - (items))) & ~15UL))
#define STACK_ADD_LOCAL(sp, items)    ((elf_addr_t __user *)(sp) - (items))
#define STACK_ALLOC_LOCAL(sp, len)    ({ (sp) -= (len); sp; })
    const int aux_items = 11 * 2;
    int envc, i, items;
    uint64_t p;

    p = create_stack_with_red_zone(0, NOD_MONITOR_STACK_SIZE);
    if (BAD_ADDR(p))
        return (int)p;

    stack_info->stack_start = p;
    stack_info->stack_end = p + NOD_MONITOR_STACK_SIZE;
    p = stack_info->stack_end - sizeof(void *);

    p = STACK_ALLOC_LOCAL(p, 16);
    *stack_info_addr = p = STACK_ALLOC_LOCAL(p, sizeof(*stack_info));

    for (i = argc - 1; i >= 0; --i)
        p = STACK_ALLOC_LOCAL(p, strlen(argv[i]) + 1);

    envc = count_current_envc();
    if (envc < 0)
        return envc;

    items = (argc + 1) + (envc + 1) + 1 + 1;
    *target_sp = (uint64_t)STACK_ROUND_LOCAL(STACK_ADD_LOCAL(p, aux_items), items);
    return 0;
}

static int
create_bootstrap_tbls(struct elfhdr *exec,
                      uint64_t load_addr,
                      uint64_t phdr_addr,
                      uint64_t interp_load_addr,
                      const struct pt_regs *regs,
                      const struct nod_stack_info *stack_info,
                      uint64_t *bootstrap_stack_info_addr,
                      uint64_t *target_sp,
                      int argc,
                      char *argv[])
{
#define STACK_ROUND_BOOT(sp, items)  ((elf_addr_t __user *)(((uint64_t)((sp) - (items))) & ~15UL))
#define STACK_ADD_BOOT(sp, items)    ((elf_addr_t __user *)(sp) - (items))
#define STACK_ALLOC_BOOT(sp, len)    ({ (sp) -= (len); sp; })
    int i, envc, elf_info_idx, items;
    uint64_t p, arg_start, original_rsp;
    unsigned char k_rand_bytes[16];
    elf_addr_t __user *sp;
    elf_addr_t __user *u_rand_bytes;
    elf_addr_t *elf_info = NULL;

    p = original_rsp = regs->sp;

    get_random_bytes(k_rand_bytes, sizeof(k_rand_bytes));
    u_rand_bytes = (elf_addr_t __user *)STACK_ALLOC_BOOT(p, sizeof(k_rand_bytes));
    if (copy_to_user(u_rand_bytes, k_rand_bytes, sizeof(k_rand_bytes)))
        goto err;

    *bootstrap_stack_info_addr = p = STACK_ALLOC_BOOT(p, sizeof(*stack_info));
    if (copy_to_user((char __user *)p, stack_info, sizeof(*stack_info)))
        goto err;

    for (i = argc - 1; i >= 0; --i) {
        int len = strlen(argv[i]) + 1;
        p = STACK_ALLOC_BOOT(p, len);
        if (copy_to_user((char __user *)p, argv[i], len))
            goto err;
    }
    arg_start = p;

#define INSERT_BOOT_AUX(id, val) \
    do { \
        elf_info[elf_info_idx++] = id; \
        elf_info[elf_info_idx++] = val; \
    } while (0)

    elf_info_idx = 0;
    elf_info = vmalloc(sizeof(elf_addr_t) * 11 * 2);
    if (!elf_info)
        goto err;
    INSERT_BOOT_AUX(AT_HWCAP, ELF_HWCAP);
    INSERT_BOOT_AUX(AT_PAGESZ, ELF_EXEC_PAGESIZE);
    INSERT_BOOT_AUX(AT_CLKTCK, CLOCKS_PER_SEC);
    INSERT_BOOT_AUX(AT_PHDR, phdr_addr);
    INSERT_BOOT_AUX(AT_PHENT, sizeof(struct elf_phdr));
    INSERT_BOOT_AUX(AT_PHNUM, exec->e_phnum);
    INSERT_BOOT_AUX(AT_BASE, interp_load_addr);
    INSERT_BOOT_AUX(AT_FLAGS, 0);
    INSERT_BOOT_AUX(AT_ENTRY, load_addr + exec->e_entry);
    INSERT_BOOT_AUX(AT_RANDOM, (elf_addr_t)(unsigned long)u_rand_bytes);
    INSERT_BOOT_AUX(AT_NULL, 0);

    envc = 0;

    items = (argc + 1) + (envc + 1) + 1 + 1;
    sp = STACK_ADD_BOOT(p, elf_info_idx);
    sp = STACK_ROUND_BOOT(sp, items);
    *target_sp = (unsigned long)sp;

    if (__put_user(argc + 1, sp++))
        goto err;

    for (i = 0; i < argc; ++i) {
        if (put_user((elf_addr_t)arg_start, sp++))
            goto err;
        arg_start += strlen(argv[i]) + 1;
    }

    if (put_user((elf_addr_t)*bootstrap_stack_info_addr, sp++))
        goto err;

    if (put_user(0, sp++))
        goto err;

    if (__put_user(0, sp++))
        goto err;

    if (copy_to_user(sp, elf_info, elf_info_idx * sizeof(elf_addr_t)))
        goto err;

    vfree(elf_info);
    return NOD_SUCCESS;

err:
    *target_sp = original_rsp;
    if (elf_info)
        vfree(elf_info);
    return -EFAULT;
}

static int
update_stack_info(const struct nod_stack_info *stack_info, uint64_t stack_info_addr)
{
    return copy_to_user((char __user *)stack_info_addr, stack_info, sizeof(*stack_info));
}

static int resolve_phdr_vaddr(const struct elfhdr *elf_ex,
                              const struct elf_phdr *elf_phdrs,
                              uint64_t *phdr_vaddr)
{
    int i;
    const struct elf_phdr *phdr = elf_phdrs;

    for (i = 0; i < elf_ex->e_phnum; i++, phdr++) {
        if (phdr->p_type != PT_LOAD)
            continue;

        if (phdr->p_offset <= elf_ex->e_phoff &&
            elf_ex->e_phoff < phdr->p_offset + phdr->p_filesz) {
            *phdr_vaddr = elf_ex->e_phoff - phdr->p_offset + phdr->p_vaddr;
            return 0;
        }
    }

    return -ENOEXEC;
}

static int __maybe_unused
create_elf_tbls(struct elfhdr *exec,
                uint64_t load_addr,
                uint64_t exec_phdr_addr,
                uint64_t interp_load_addr,
                const struct pt_regs *regs,
                const struct nod_stack_info *stack,
                uint64_t *target_sp,
                char *argv[]) {

#define STACK_ROUND(sp, items) 	((elf_addr_t __user *)(((uint64_t) ((sp) - (items))) &~ 15UL))
#define STACK_ADD(sp, items) ((elf_addr_t __user *)(sp) - (items))
#define STACK_ALLOC(sp, len) ({(sp) -= (len); sp;})

    int i, argc, envc;
    int elf_info_idx;
    int items;
    uint64_t p;
    uint64_t arg_start, original_rsp;
    int err_stage = 0;

    elf_addr_t __user *sp;
    elf_addr_t __user *u_rand_bytes;
    elf_addr_t *elf_info = NULL;
    unsigned char k_rand_bytes[16];

    p = original_rsp = regs->sp;

    if (exec) {
        /*
        * Generate 16 random bytes for userspace PRNG seeding.
        */
        i = sizeof(k_rand_bytes);
    } else {
        /*
         * Put randomly-sized (8~15) bytes for stack randomization
         */
        i = (get_random_long() % 8) + 8;
    }

    get_random_bytes(k_rand_bytes, i);
    u_rand_bytes = (elf_addr_t __user *)STACK_ALLOC(p, i);
    err_stage = 1;
    if (copy_to_user(u_rand_bytes, k_rand_bytes, i))
        goto err;

    // get the number of arg vector and env vector
    for (argc = 0; argv[argc]; argc++);

    // put nod_stack_info into Runtime stack
    p = STACK_ALLOC(p, sizeof(*stack));
    err_stage = 2;
    if (copy_to_user((char __user *)p, stack, sizeof(*stack)))
        goto err;
    argv[argc] = (char *)p;

    for(i = argc - 1; i >= 0; --i) {
        int len = strlen(argv[i]) + 1;
        p = STACK_ALLOC(p, len);
        err_stage = 3;
        if (copy_to_user((char __user *)p, argv[i], len))
            goto err;
    }
    arg_start = p;



#define INSERT_AUX_ENT(id, val) \
    do { \
        elf_info[elf_info_idx++] = id; \
        elf_info[elf_info_idx++] = val; \
    } while (0)

    /*
    * If we have mapped the collector before,
    * we do not need to create auxv for interpreter
    * so the arugment `load_addr`, `interp_load_addr` and `exec` is not required
    * we only need to put the argc, argv and env onto the stack
    */
    elf_info_idx = 0;
    if (exec) {
        elf_info = vmalloc(sizeof(elf_addr_t) * 11 * 2);
        if (!elf_info) goto err;
        INSERT_AUX_ENT(AT_HWCAP, ELF_HWCAP);
        INSERT_AUX_ENT(AT_PAGESZ, ELF_EXEC_PAGESIZE);
        INSERT_AUX_ENT(AT_CLKTCK, CLOCKS_PER_SEC);
        INSERT_AUX_ENT(AT_PHDR, exec_phdr_addr);
        INSERT_AUX_ENT(AT_PHENT, sizeof(struct elf_phdr));
        INSERT_AUX_ENT(AT_PHNUM, exec->e_phnum);
        INSERT_AUX_ENT(AT_BASE, interp_load_addr);
        INSERT_AUX_ENT(AT_FLAGS, 0);
        INSERT_AUX_ENT(AT_ENTRY, load_addr + exec->e_entry);
        INSERT_AUX_ENT(AT_RANDOM, (elf_addr_t)(unsigned long)u_rand_bytes);
        INSERT_AUX_ENT(AT_NULL, 0);
    }

#define INSERT_ENV_ENT(start, sp) \
    ({\
        size_t len; \
        if (put_user((elf_addr_t)start, (elf_addr_t *)sp++)) \
            goto err; \
        len = strnlen_user((void __user *)(start), MAX_ARG_STRLEN); \
        if (!len || len > MAX_ARG_STRLEN) \
            goto err; \
        len; \
    })

#define TRAVERSE_ENV_ENT(start) \
    ({\
        size_t len; \
        len = strnlen_user((void __user *)start, MAX_ARG_STRLEN); \
        if (!len || len > MAX_ARG_STRLEN) \
            goto err; \
        len; \
    })

    /*
     * The monitor only needs argv[0] and the nod_stack_info pointer. Rebuilding
     * the traced task's environ from mm->env_start/env_end is fragile on 6.8:
     * long-running programs may rewrite argv/environ for setproctitle(), leaving
     * NUL-filled ranges that make the bootstrap frame invalid.
     */
    envc = 0;

    // make stack 16-byte aligned
    items = (argc + 1) + (envc + 1) + 1 + 1; /* argc + argv + addr of nod_stack_info + 0 + envc + 0 */
    sp = STACK_ADD(p, elf_info_idx);
    sp = STACK_ROUND(sp, items);
    *target_sp = (unsigned long)sp;

    /* argc
     * argv[0]
     * argv[1]
     * ...
     * argv[argc - 1]
     * address of nod_stack_info
     * 0
     * env[0]
     * env[1]
     * ...
     * env[envc - 1]
     * 0
     * Aux
     */


    // put argc
    // We put argc + 1 here because the additional value of address of nod_stack_info
    err_stage = 5;
    if (__put_user(argc + 1, sp++))
        goto err;

    // put argv
    for (i = 0; i < argc; ++i) {
        err_stage = 6;
        if(put_user((elf_addr_t)arg_start, sp++))
            goto err;
        arg_start += strlen(argv[i]) + 1;
    }

    // put address of nod_stack_info
    err_stage = 7;
    if(put_user((elf_addr_t)argv[argc], sp++))
        goto err;
    
    // put NULL to mark the end of argv
    err_stage = 8;
    if (put_user(0, sp++))
        goto err;

    // put NULL to mark the end of env
    err_stage = 10;
    if (__put_user(0, sp++))
        goto err;

    // put AUXV
    err_stage = 11;
    if (exec && copy_to_user(sp, elf_info, elf_info_idx * sizeof(elf_addr_t))) {
        goto err;
    }

    if (elf_info) vfree(elf_info);
    return NOD_SUCCESS;

err:
    vpr_err("create_elf_tbls failed stage=%d original_rsp=%llx current_p=%llx target_sp=%px env_start=%llx env_end=%llx exec=%d\n",
            err_stage,
            (unsigned long long)original_rsp,
            (unsigned long long)p,
            sp,
            current->mm ? (unsigned long long)current->mm->env_start : 0,
            current->mm ? (unsigned long long)current->mm->env_end : 0,
            exec ? 1 : 0);
    *target_sp = original_rsp;
    if (elf_info) vfree(elf_info);
    return -EFAULT;
}

static int
do_load_monitor(const struct pt_regs *regs, uint64_t *entry, uint64_t *load,
                uint64_t *phdr_addr, uint64_t *interp_load)
{
    int retval;
    uint64_t load_addr = 0;
    uint64_t interp_load_addr = 0;
    uint64_t interp_map_addr = 0;
    uint64_t monitor_phdr_addr = 0;
    uint64_t load_entry;
    uint64_t monitor_map_addr;

    if (filp_interpreter) {
        interp_load_addr = elf_load_binary(&interp_elf_ex, filp_interpreter, &interp_map_addr,
                        ELF_ET_DYN_BASE, interp_elf_phdata);
        if (BAD_ADDR(interp_load_addr)) {
            interp_map_addr = 0;
            interp_load_addr = elf_load_binary(&interp_elf_ex, filp_interpreter,
                            &interp_map_addr, 0, interp_elf_phdata);
        }
        if (BAD_ADDR(interp_load_addr)) {
            retval = IS_ERR((void *)interp_load_addr) ?	
                     (int)interp_load_addr : -EINVAL;
            goto out;
        }
    }

    monitor_map_addr = 0;
    load_addr = elf_load_binary(&monitor_elf_ex, filp_monitor, &monitor_map_addr,
                    ELF_ET_DYN_BASE, monitor_elf_phdata);
    if (BAD_ADDR(load_addr)) {
        monitor_map_addr = 0;
        load_addr = elf_load_binary(&monitor_elf_ex, filp_monitor, &monitor_map_addr,
                        0, monitor_elf_phdata);
    }

    if (BAD_ADDR(load_addr)) {
        retval = IS_ERR((void *)load_addr) ?
                (int)load_addr : -EINVAL;
        goto out;
    }


    load_entry = filp_interpreter ? 
                interp_load_addr + interp_elf_ex.e_entry : 
                load_addr + monitor_elf_ex.e_entry;
    monitor_phdr_addr = load_addr + monitor_phdr_vaddr;

    vpr_dbg("load monitor at %llx\n"
            "load interp at %llx\n"
            "entry = %llx\n", load_addr, interp_load_addr, load_entry);

    if (entry)  *entry = load_entry;
    if (load)   *load = load_addr;
    if (phdr_addr) *phdr_addr = monitor_phdr_addr;
    if (interp_load) *interp_load = interp_load_addr;

    retval = NOD_SUCCESS;

out:
    return retval;
}

int
nod_load_monitor_regs(struct nod_proc_info *p, struct pt_regs *regs)
{
    int retval;
    uint64_t active_sp;
    uint64_t active_stack_info_addr;
    uint64_t phdr_addr = 0;
    // nanoseconds start1, end1;
    // nanoseconds start2, end2;

    char *argv[] = { MONITOR_PATH, NULL };
    const int argc = 1;

    if (!p || !regs || !current->mm || current->flags & PF_EXITING) {
        retval = -ESRCH;
        goto out;
    }
    if (p->mm && p->mm != current->mm) {
        retval = -ESRCH;
        goto out;
    }

    switch(p->status) {
    case NOD_CLONE:
        nod_copy_procinfo(current, p);
        break;
    case NOD_SHARE:
        nod_share_procinfo(current, p);
        break;
    default:
        break;
    }

    if (!p->entry_addr) {
        // start1 = nod_nsecs();
        retval = do_load_monitor(regs, &p->entry_addr, &p->load_addr, &phdr_addr, &p->interp_load_addr);
        // end1 = nod_nsecs();
        if (retval != NOD_SUCCESS) {
            goto out;
        }
    }

    phdr_addr = calc_phdr_addr(&monitor_elf_ex, monitor_elf_phdata, p->load_addr);
    p->stack.nr = syscall_get_nr(current, regs);
    syscall_get_arguments_deprecated(current, regs, 0, 1, &p->stack.code);

    if (!p->stack_addr || !p->stack_info_addr || !p->stack.fsbase) {
        if (!(p->stack.stack_start && p->stack.stack_end)) {
            retval = plan_separated_stack(&p->stack, &p->stack_info_addr,
                                          &p->stack_addr, argc, argv);
            if (retval != NOD_SUCCESS)
                goto out;
        }
        p->stack.stack_addr = p->stack_addr;
        p->stack.stack_info_addr = p->stack_info_addr;

        retval = create_bootstrap_tbls(&monitor_elf_ex, p->load_addr, phdr_addr,
                                       p->interp_load_addr, regs, &p->stack,
                                       &active_stack_info_addr, &active_sp,
                                       argc, argv);
        if (retval != NOD_SUCCESS)
            goto out;
    } else {
        active_sp = p->stack_addr;
        active_stack_info_addr = p->stack_info_addr;
        p->stack.stack_addr = p->stack_addr;
        p->stack.stack_info_addr = p->stack_info_addr;
        retval = update_stack_info(&p->stack, active_stack_info_addr);
        if (retval != 0)
            goto out;
    }

    nod_proc_set_in(p);


    // start1 = nod_nsecs();
    nod_prepare_security(p);
    nod_prepare_context(p, regs);
    // end1 = nod_nsecs();
    // pr_info("pre %llu\n", end1 - start1);

	elf_reg_init(&current->thread, regs, 0);
	regs->sp = active_sp;
	regs->cx = regs->ip = p->entry_addr;

	return NOD_SUCCESS_LOAD;

out:
    vpr_err("cannot transfer logging buffer (%d), tail=%u nevents=%llu flags=0x%lx status=%d\n",
            retval,
            (p && p->buffer.info) ? p->buffer.info->tail : 0,
            (p && p->buffer.info) ? (unsigned long long)p->buffer.info->nevents : 0,
            p ? p->bpf_flush_flags : 0,
            p ? p->status : -1);
    return retval;
}

int
nod_load_monitor(struct nod_proc_info *p)
{
    return nod_load_monitor_regs(p, current_pt_regs());
}

int loader_init(void)
{
    int i, retval;
    loff_t pos;
    char *elf_shstrtab = NULL;
    char *elf_interpreter = NULL;
    struct elf_phdr *elf_ppnt = NULL;
    struct elf_shdr *elf_spnt = NULL;

    filp_monitor = NULL;
    filp_interpreter = NULL;

    monitor_elf_shdata = NULL;
    monitor_elf_phdata = NULL;
    interp_elf_phdata = NULL;

    monitor_info_off = 0;
    monitor_phdr_vaddr = 0;

    filp_monitor = open_exec(MONITOR_PATH);
    retval = PTR_ERR(filp_monitor);
    if (IS_ERR(filp_monitor)) {
        filp_monitor = NULL;
        goto out;
    }

    pos = 0;
    retval = kernel_read(filp_monitor, &monitor_elf_ex, sizeof(monitor_elf_ex), &pos);
    if (retval != sizeof(monitor_elf_ex)) {
        if (retval >= 0)
            retval = -EIO;
        goto out_free_monitor;
    }

    retval = -ENOEXEC;
    /* First of all, some simple consistency checks */
    if (memcmp(monitor_elf_ex.e_ident, ELFMAG, SELFMAG) != 0)
        goto out_free_monitor;
    if (monitor_elf_ex.e_type != ET_DYN && monitor_elf_ex.e_type != ET_EXEC)
        goto out_free_monitor;
    if (!elf_check_arch(&monitor_elf_ex))
        goto out_free_monitor;
    if (!filp_monitor->f_op->mmap)
        goto out_free_monitor;
    /* Load Program Header Table */
    if (elf_load_phdrs(&monitor_elf_ex, filp_monitor, &monitor_elf_phdata))
        goto out_free_monitor;
    retval = resolve_phdr_vaddr(&monitor_elf_ex, monitor_elf_phdata, &monitor_phdr_vaddr);
    if (retval)
        goto out_free_monitor;
    /* Load Section Header Table */
    if (elf_load_shdrs(&monitor_elf_ex, filp_monitor, &monitor_elf_shdata))
        goto out_free_monitor;
    /* Load section str table */
    if (elf_load_shstrtab(&monitor_elf_ex, monitor_elf_shdata, filp_monitor, &elf_shstrtab))
        goto out_free_monitor;

    // Find .monitor.info Section
    elf_spnt = monitor_elf_shdata;
    for (i = 0; i < monitor_elf_ex.e_shnum; i++) {
        if (!strcmp(&elf_shstrtab[elf_spnt->sh_name], NOD_SECTION_NAME)) {
            monitor_info_off = elf_spnt->sh_addr;      
            break;
        }
        elf_spnt++;
    }

    if (monitor_info_off == 0) {
        retval = -EINVAL;
        pr_err("Can nod find " NOD_SECTION_NAME "\n");
        goto out_free_monitor;
    }

    // find INTERP segment
    elf_ppnt = monitor_elf_phdata;
    for (i = 0; i < monitor_elf_ex.e_phnum; i++) {
        if (elf_ppnt->p_type == PT_INTERP) {
            retval = 0;
            if (elf_ppnt->p_filesz > PATH_MAX ||
                elf_ppnt->p_filesz < 2)
                goto out_free_monitor;

            retval = -ENOMEM;
            elf_interpreter = vmalloc(elf_ppnt->p_filesz);
            if (!elf_interpreter)
                goto out_free_monitor;

            pos = elf_ppnt->p_offset;
            retval = kernel_read(filp_monitor, elf_interpreter, elf_ppnt->p_filesz, &pos);
            if (retval != elf_ppnt->p_filesz) {
                if (retval >= 0)
                    retval = -EIO;
                goto out_free_interp;
            }

            /* make sure path is NULL terminated */
            retval = -ENOEXEC;
            if (elf_interpreter[elf_ppnt->p_filesz - 1] != '\0')
                goto out_free_interp;

            filp_interpreter = open_exec(elf_interpreter);
            retval = PTR_ERR(filp_interpreter);
            if (IS_ERR(filp_interpreter)) {
                filp_interpreter = NULL;
                goto out_free_interp;
            }

            /* Get the exec headers */
            pos = 0;
            retval = kernel_read(filp_interpreter, &interp_elf_ex, sizeof(interp_elf_ex), &pos);
            if (retval != sizeof(interp_elf_ex)) {
                if (retval >= 0)
                    retval = -EIO;
                goto out_free_dentry;
            }

            break;
        }
        elf_ppnt++;
    }

    if (!elf_interpreter) {
        vpr_dbg("monitor has no PT_INTERP segment, treat as static-linked\n");
        goto success;
    }

    vfree(elf_interpreter);
    elf_interpreter = NULL;

    retval = -ELIBBAD;
    /* Not an ELF interpreter */
    if (memcmp(interp_elf_ex.e_ident, ELFMAG, SELFMAG) != 0)
        goto out_free_dentry;
    /* Verify the interpreter has a valid arch */
    if (!elf_check_arch(&interp_elf_ex))
        goto out_free_dentry;

    /* Load the interpreter program headers */
    if (elf_load_phdrs(&interp_elf_ex, filp_interpreter, &interp_elf_phdata))
        goto out_free_dentry;

success:

    retval = 0;

out:
    return retval;

out_free_dentry:
    if (filp_interpreter) {
        allow_write_access(filp_interpreter);
        fput(filp_interpreter);
        filp_interpreter = NULL;
    }
out_free_interp:
    if (elf_interpreter) {
        vfree(elf_interpreter);
        elf_interpreter = NULL;
    }
out_free_monitor:
    if (filp_monitor) {
        allow_write_access(filp_monitor);
        fput(filp_monitor);
        filp_monitor = NULL;
    }
    if (elf_shstrtab) {
        vfree(elf_shstrtab);
        elf_shstrtab = NULL;
    }
    goto out;
}

void loader_destory(void) {
    if (filp_interpreter) {
        allow_write_access(filp_interpreter);
        fput(filp_interpreter);
        filp_interpreter = NULL;
    }

    if (filp_monitor) {
        allow_write_access(filp_monitor);
        fput(filp_monitor);
        filp_monitor = NULL;
    }

    if (monitor_elf_phdata) {
        vfree(monitor_elf_phdata);
        monitor_elf_phdata = NULL;
    }
    if (monitor_elf_shdata) {
        vfree(monitor_elf_shdata);
        monitor_elf_shdata = NULL;
    }
    if (interp_elf_phdata) {
        vfree(interp_elf_phdata);
        interp_elf_phdata = NULL;
    }
}
