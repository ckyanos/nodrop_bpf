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
#include <linux/overflow.h>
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

struct nod_bootstrap_layout {
    uint64_t random_addr;
    uint64_t stack_info_addr;
    uint64_t arg_start;
    uint64_t initial_sp;
};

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
create_stack_with_red_zone(unsigned long addr, unsigned long size,
                           unsigned long *reservation_addr,
                           unsigned long *reservation_len)
{
    unsigned long stack_begin;
    unsigned long stack_addr;
    unsigned long total_size;
    unsigned long prefer_addr = addr;

    *reservation_addr = 0;
    *reservation_len = 0;
    if (check_add_overflow(size, PAGE_SIZE, &total_size) ||
        check_add_overflow(total_size, PAGE_SIZE, &total_size))
        return -EOVERFLOW;
    if (prefer_addr > PAGE_SIZE)
        prefer_addr -= PAGE_SIZE;

    stack_begin = vm_mmap(NULL, prefer_addr, total_size, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, 0);
    if (BAD_ADDR(stack_begin))
        return stack_begin;

    *reservation_addr = stack_begin;
    *reservation_len = total_size;

    stack_addr = stack_begin + PAGE_SIZE;
    addr = vm_mmap(NULL, stack_addr, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, 0);
    if (BAD_ADDR(addr) || addr != stack_addr) {
        int cleanup_ret = vm_munmap(stack_begin, total_size);
        unsigned long ret = BAD_ADDR(addr) ? addr : -EFAULT;

        if (!cleanup_ret) {
            *reservation_addr = 0;
            *reservation_len = 0;
        } else {
            ret = cleanup_ret;
        }
        return ret;
    }

    return stack_addr;
}

static bool stack_layout_sub(uint64_t *cursor, uint64_t stack_start,
                             uint64_t amount)
{
    if (!cursor || *cursor < stack_start || amount > *cursor - stack_start)
        return false;
    *cursor -= amount;
    return true;
}

static int calculate_bootstrap_layout(const struct nod_stack_info *stack_info,
                                      int argc, char *argv[],
                                      struct nod_bootstrap_layout *layout)
{
    const uint64_t aux_words = 11 * 2;
    const uint64_t envc = 0;
    uint64_t cursor;
    uint64_t frame_words;
    uint64_t frame_bytes;
    uint64_t aux_bytes;
    uint64_t frame_total;
    uint64_t frame_end;
    int i;

    if (!stack_info || !layout || !argv || argc < 1 || argc > 7 ||
        !stack_info->stack_start ||
        stack_info->stack_start >= stack_info->stack_end)
        return -EINVAL;

    cursor = stack_info->stack_end;
    if (!stack_layout_sub(&cursor, stack_info->stack_start,
                          sizeof(void *)) ||
        !stack_layout_sub(&cursor, stack_info->stack_start, 16))
        return -E2BIG;
    layout->random_addr = cursor;

    if (!stack_layout_sub(&cursor, stack_info->stack_start,
                          sizeof(*stack_info)))
        return -E2BIG;
    layout->stack_info_addr = cursor;

    for (i = argc - 1; i >= 0; --i) {
        size_t len;

        if (!argv[i])
            return -EINVAL;
        len = strlen(argv[i]) + 1;
        if (!stack_layout_sub(&cursor, stack_info->stack_start, len))
            return -E2BIG;
    }
    layout->arg_start = cursor;

    frame_words = (argc + 1) + (envc + 1) + 1 + 1;
    if (check_mul_overflow(aux_words, (uint64_t)sizeof(elf_addr_t),
                           &aux_bytes) ||
        check_mul_overflow(frame_words, (uint64_t)sizeof(elf_addr_t),
                           &frame_bytes) ||
        check_add_overflow(frame_bytes, aux_bytes, &frame_total) ||
        !stack_layout_sub(&cursor, stack_info->stack_start, aux_bytes) ||
        !stack_layout_sub(&cursor, stack_info->stack_start, frame_bytes))
        return -E2BIG;

    cursor &= ~15ULL;
    if (cursor < stack_info->stack_start ||
        check_add_overflow(cursor, frame_total, &frame_end) ||
        frame_end > layout->arg_start)
        return -E2BIG;

    layout->initial_sp = cursor;
    return 0;
}

static int
plan_separated_stack(struct nod_stack_info *stack_info,
                     uint64_t *stack_info_addr,
                     uint64_t *target_sp,
                     unsigned long *reservation_addr,
                     unsigned long *reservation_len,
                     int argc,
                     char *argv[])
{
    struct nod_bootstrap_layout layout;
    uint64_t stack_start;
    int ret;

    *stack_info_addr = 0;
    *target_sp = 0;
    stack_start = create_stack_with_red_zone(0, NOD_MONITOR_STACK_SIZE,
                                             reservation_addr,
                                             reservation_len);
    if (BAD_ADDR(stack_start))
        return (int)stack_start;

    stack_info->stack_start = stack_start;
    stack_info->stack_end = stack_start + NOD_MONITOR_STACK_SIZE;
    ret = calculate_bootstrap_layout(stack_info, argc, argv, &layout);
    if (ret) {
        int cleanup_ret = vm_munmap(*reservation_addr, *reservation_len);

        if (!cleanup_ret) {
            *reservation_addr = 0;
            *reservation_len = 0;
            stack_info->stack_start = 0;
            stack_info->stack_end = 0;
        }
        return ret;
    }

    *stack_info_addr = layout.stack_info_addr;
    *target_sp = layout.initial_sp;
    return 0;
}

static int
create_bootstrap_tbls(struct elfhdr *exec,
                      uint64_t load_addr,
                      uint64_t phdr_addr,
                      uint64_t interp_load_addr,
                      const struct nod_stack_info *stack_info,
                      uint64_t *bootstrap_stack_info_addr,
                      uint64_t *target_sp,
                      int argc,
                      char *argv[])
{
    struct nod_bootstrap_layout layout;
    int i, elf_info_idx;
    uint64_t p, arg_start;
    unsigned char k_rand_bytes[16];
    elf_addr_t __user *sp;
    elf_addr_t __user *u_rand_bytes;
    elf_addr_t *elf_info = NULL;
    int ret;

    *bootstrap_stack_info_addr = 0;
    *target_sp = 0;
    ret = calculate_bootstrap_layout(stack_info, argc, argv, &layout);
    if (ret)
        return ret;
    if (stack_info->stack_addr != layout.initial_sp ||
        stack_info->stack_info_addr != layout.stack_info_addr)
        return -ESTALE;

    get_random_bytes(k_rand_bytes, sizeof(k_rand_bytes));
    u_rand_bytes = (elf_addr_t __user *)(unsigned long)layout.random_addr;
    if (copy_to_user(u_rand_bytes, k_rand_bytes, sizeof(k_rand_bytes)))
        goto err;

    p = layout.stack_info_addr;
    if (copy_to_user((char __user *)p, stack_info, sizeof(*stack_info)))
        goto err;

    for (i = argc - 1; i >= 0; --i) {
        int len = strlen(argv[i]) + 1;

        p -= len;
        if (copy_to_user((char __user *)p, argv[i], len))
            goto err;
    }
    arg_start = layout.arg_start;
    if (p != arg_start)
        goto err;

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

    sp = (elf_addr_t __user *)(unsigned long)layout.initial_sp;

    if (__put_user(argc + 1, sp++))
        goto err;

    for (i = 0; i < argc; ++i) {
        if (put_user((elf_addr_t)arg_start, sp++))
            goto err;
        arg_start += strlen(argv[i]) + 1;
    }

    if (put_user((elf_addr_t)layout.stack_info_addr, sp++))
        goto err;

    if (put_user(0, sp++))
        goto err;

    if (__put_user(0, sp++))
        goto err;

    if (copy_to_user(sp, elf_info, elf_info_idx * sizeof(elf_addr_t)))
        goto err;

    *bootstrap_stack_info_addr = layout.stack_info_addr;
    *target_sp = layout.initial_sp;
    vfree(elf_info);
    return NOD_SUCCESS;

err:
    *bootstrap_stack_info_addr = 0;
    *target_sp = 0;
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
unmap_monitor_range(unsigned long addr, unsigned long len, const char *name)
{
    int ret;

    if (!addr || !len)
        return 0;
    ret = vm_munmap(addr, len);
    if (ret)
        vpr_warn("cannot unmap monitor %s at %lx+%lx (%d)\n",
                 name, addr, len, ret);
    return ret;
}

static bool monitor_range_owned(struct mm_struct *mm, unsigned long addr,
                                unsigned long len, struct file *image_file,
                                bool stack_range)
{
    struct vm_area_struct *vma;
    unsigned long cursor;
    unsigned long end;
    bool owned = true;

    if (!mm || !addr || !len || check_add_overflow(addr, len, &end))
        return false;
    mmap_read_lock(mm);
    cursor = addr;
    while (cursor < end) {
        vma = find_vma(mm, cursor);
        if (!vma || vma->vm_start > cursor || vma->vm_end <= cursor) {
            owned = false;
            break;
        }
        if (vma->vm_file && vma->vm_file != image_file) {
            owned = false;
            break;
        }
        if (stack_range && vma->vm_file) {
            owned = false;
            break;
        }
        if ((vma->vm_flags & VM_WRITE) && (vma->vm_flags & VM_EXEC)) {
            owned = false;
            break;
        }
        if (stack_range && (vma->vm_flags & VM_EXEC)) {
            owned = false;
            break;
        }
        cursor = min(end, vma->vm_end);
    }
    mmap_read_unlock(mm);
    return owned;
}

static bool monitor_stack_layout_owned(struct nod_proc_info *p)
{
    struct vm_area_struct *low_guard;
    struct vm_area_struct *stack;
    struct vm_area_struct *high_guard;
    unsigned long stack_start;
    unsigned long stack_end;
    unsigned long reservation_end;
    unsigned long expected_reservation_end;
    bool owned = false;

    if (!p || !p->mm || !p->monitor_stack_addr ||
        p->monitor_stack_len != NOD_MONITOR_STACK_SIZE + 2 * PAGE_SIZE ||
        check_add_overflow(p->monitor_stack_addr, p->monitor_stack_len,
                           &reservation_end) ||
        check_add_overflow(p->monitor_stack_addr, PAGE_SIZE, &stack_start) ||
        check_add_overflow(stack_start, NOD_MONITOR_STACK_SIZE, &stack_end) ||
        check_add_overflow(stack_end, PAGE_SIZE, &expected_reservation_end) ||
        expected_reservation_end != reservation_end)
        return false;

    mmap_read_lock(p->mm);
    low_guard = find_vma(p->mm, p->monitor_stack_addr);
    stack = find_vma(p->mm, stack_start);
    high_guard = find_vma(p->mm, stack_end);
    if (!low_guard || !stack || !high_guard ||
        low_guard->vm_start > p->monitor_stack_addr ||
        low_guard->vm_end != stack_start || low_guard->vm_file ||
        (low_guard->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)) ||
        stack->vm_start != stack_start || stack->vm_end != stack_end ||
        stack->vm_file || (stack->vm_flags & VM_SHARED) ||
        (stack->vm_flags & (VM_READ | VM_WRITE)) != (VM_READ | VM_WRITE) ||
        (stack->vm_flags & VM_EXEC) ||
        high_guard->vm_start != stack_end ||
        high_guard->vm_end < reservation_end || high_guard->vm_file ||
        (high_guard->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)))
        goto out;
    owned = true;

out:
    mmap_read_unlock(p->mm);
    return owned;
}

static bool monitor_entry_owned(struct mm_struct *mm, unsigned long entry)
{
    struct vm_area_struct *vma;
    bool owned = false;

    if (!mm || !entry)
        return false;
    mmap_read_lock(mm);
    vma = find_vma(mm, entry);
    if (vma && vma->vm_start <= entry && entry < vma->vm_end &&
        vma->vm_file == filp_monitor &&
        (vma->vm_flags & VM_EXEC) && !(vma->vm_flags & VM_WRITE))
        owned = true;
    mmap_read_unlock(mm);
    return owned;
}

static int nod_validate_monitor_mappings(struct nod_proc_info *p)
{
    if (!p || !current->mm || current->mm != p->mm)
        return -EXDEV;
    if (!monitor_range_owned(p->mm, p->monitor_image_addr,
                             p->monitor_image_len, filp_monitor, false) ||
        !monitor_entry_owned(p->mm, p->entry_addr) ||
        (p->monitor_interp_addr &&
         !monitor_range_owned(p->mm, p->monitor_interp_addr,
                              p->monitor_interp_len, filp_interpreter, false)) ||
        !monitor_stack_layout_owned(p) ||
        p->monitor_stack_len != NOD_MONITOR_STACK_SIZE + 2 * PAGE_SIZE ||
        p->stack.stack_start != p->monitor_stack_addr + PAGE_SIZE ||
        p->stack.stack_end != p->stack.stack_start + NOD_MONITOR_STACK_SIZE ||
        p->stack_addr < p->stack.stack_start ||
        p->stack_addr >= p->stack.stack_end ||
        (p->stack_addr & 15) != 0 ||
        p->stack_info_addr < p->stack.stack_start ||
        p->stack_info_addr >= p->stack.stack_end ||
        p->stack_info_addr > p->stack.stack_end - sizeof(p->stack)) {
        runtime_set_last_error(-ESTALE);
        runtime_set_invariant_violation(true);
        return -ESTALE;
    }
    return 0;
}

int
nod_unmap_monitor_mappings(struct nod_proc_info *p)
{
    int first_error = 0;
    int ret;

    if (!p)
        return -EINVAL;
    if (!current->mm || current->mm != p->mm)
        return -EXDEV;

    ret = 0;
    if (p->monitor_stack_addr &&
        ((p->stack.stack_start && !monitor_stack_layout_owned(p)) ||
         (!p->stack.stack_start &&
          !monitor_range_owned(p->mm, p->monitor_stack_addr,
                               p->monitor_stack_len, NULL, true)))) {
        ret = -ESTALE;
        vpr_warn("refusing to unmap replaced monitor stack at %lx+%lx\n",
                 p->monitor_stack_addr, p->monitor_stack_len);
    } else {
        ret = unmap_monitor_range(p->monitor_stack_addr,
                                  p->monitor_stack_len, "stack");
    }
    if (ret) {
        if (!first_error)
            first_error = ret;
    } else {
        p->monitor_stack_addr = 0;
        p->monitor_stack_len = 0;
        p->stack_addr = 0;
        p->stack_info_addr = 0;
        p->stack.stack_start = 0;
        p->stack.stack_end = 0;
        p->stack.stack_addr = 0;
        p->stack.stack_info_addr = 0;
    }
    if (p->monitor_interp_addr &&
        !monitor_range_owned(p->mm, p->monitor_interp_addr,
                             p->monitor_interp_len, filp_interpreter, false)) {
        ret = -ESTALE;
        vpr_warn("refusing to unmap replaced monitor interpreter at %lx+%lx\n",
                 p->monitor_interp_addr, p->monitor_interp_len);
    } else {
        ret = unmap_monitor_range(p->monitor_interp_addr,
                                  p->monitor_interp_len, "interpreter");
    }
    if (ret) {
        if (!first_error)
            first_error = ret;
    } else {
        p->monitor_interp_addr = 0;
        p->monitor_interp_len = 0;
        p->interp_load_addr = 0;
    }
    if (p->monitor_image_addr &&
        !monitor_range_owned(p->mm, p->monitor_image_addr,
                             p->monitor_image_len, filp_monitor, false)) {
        ret = -ESTALE;
        vpr_warn("refusing to unmap replaced monitor image at %lx+%lx\n",
                 p->monitor_image_addr, p->monitor_image_len);
    } else {
        ret = unmap_monitor_range(p->monitor_image_addr,
                                  p->monitor_image_len, "image");
    }
    if (ret) {
        if (!first_error)
            first_error = ret;
    } else {
        p->monitor_image_addr = 0;
        p->monitor_image_len = 0;
        p->entry_addr = 0;
        p->load_addr = 0;
    }
    if (!first_error) {
        p->stack.buffer = NULL;
        p->stack.buffer_info = NULL;
        p->stack.fsbase = 0;
        p->stack.ioctl_fd = -1;
    }
    return first_error;
}

static int
do_load_monitor(const struct pt_regs *regs, uint64_t *entry, uint64_t *load,
                uint64_t *phdr_addr, uint64_t *interp_load,
                unsigned long *image_addr, unsigned long *image_len,
                unsigned long *interp_addr, unsigned long *interp_len)
{
    int retval;
    uint64_t load_addr = 0;
    uint64_t interp_load_addr = 0;
    uint64_t interp_map_addr = 0;
    unsigned long interp_map_len = 0;
    uint64_t monitor_phdr_addr = 0;
    uint64_t load_entry;
    uint64_t monitor_map_addr = 0;
    unsigned long monitor_map_len = 0;

    (void)regs;

    if (filp_interpreter) {
        interp_load_addr = elf_load_binary(&interp_elf_ex, filp_interpreter,
                        &interp_map_addr, &interp_map_len,
                        ELF_ET_DYN_BASE, interp_elf_phdata);
        if (BAD_ADDR(interp_load_addr)) {
            interp_map_addr = 0;
            interp_map_len = 0;
            interp_load_addr = elf_load_binary(&interp_elf_ex, filp_interpreter,
                            &interp_map_addr, &interp_map_len, 0,
                            interp_elf_phdata);
        }
        if (BAD_ADDR(interp_load_addr)) {
            retval = IS_ERR((void *)interp_load_addr) ?	
                     (int)interp_load_addr : -EINVAL;
            goto out;
        }
    }

    load_addr = elf_load_binary(&monitor_elf_ex, filp_monitor,
                    &monitor_map_addr, &monitor_map_len,
                    ELF_ET_DYN_BASE, monitor_elf_phdata);
    if (BAD_ADDR(load_addr)) {
        monitor_map_addr = 0;
        monitor_map_len = 0;
        load_addr = elf_load_binary(&monitor_elf_ex, filp_monitor,
                        &monitor_map_addr, &monitor_map_len, 0,
                        monitor_elf_phdata);
    }

    if (BAD_ADDR(load_addr)) {
        retval = IS_ERR((void *)load_addr) ?
                (int)load_addr : -EINVAL;
        if (interp_map_addr)
            vm_munmap(interp_map_addr, interp_map_len);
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
    if (image_addr) *image_addr = monitor_map_addr;
    if (image_len) *image_len = monitor_map_len;
    if (interp_addr) *interp_addr = interp_map_addr;
    if (interp_len) *interp_len = interp_map_len;

    retval = NOD_SUCCESS;

out:
    return retval;
}

int
nod_load_monitor_regs(struct nod_proc_info *p, struct pt_regs *regs)
{
    int retval;
    bool image_created = false;
    bool output_installed = false;
    bool stack_created = false;
    uint64_t active_sp;
    uint64_t active_stack_info_addr;
    uint64_t phdr_addr = 0;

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

    retval = threadlet_install_monitor_output(p);
    if (retval != 0) {
        vpr_warn("cannot prepare trusted raw output pid=%d (%d)\n",
                 current->pid, retval);
        runtime_set_last_error(-EIO);
        runtime_set_invariant_violation(true);
        retval = -EIO;
        goto out;
    }
    output_installed = true;

    if (!p->entry_addr) {
        retval = do_load_monitor(regs, &p->entry_addr, &p->load_addr,
                                 &phdr_addr, &p->interp_load_addr,
                                 &p->monitor_image_addr,
                                 &p->monitor_image_len,
                                 &p->monitor_interp_addr,
                                 &p->monitor_interp_len);
        if (retval != NOD_SUCCESS) {
            goto out;
        }
        image_created = true;
    }

    phdr_addr = calc_phdr_addr(&monitor_elf_ex, monitor_elf_phdata, p->load_addr);
    p->stack.nr = syscall_get_nr(current, regs);
    if (p->stack.nr >= 0)
        syscall_get_arguments_deprecated(current, regs, 0, 1,
                                         &p->stack.code);
    else
        p->stack.code = 0;

    if (!p->stack_addr || !p->stack_info_addr || !p->stack.fsbase) {
        if (!(p->stack.stack_start && p->stack.stack_end)) {
            retval = plan_separated_stack(&p->stack, &p->stack_info_addr,
                                          &p->stack_addr,
                                          &p->monitor_stack_addr,
                                          &p->monitor_stack_len,
                                          argc, argv);
            stack_created = p->monitor_stack_addr && p->monitor_stack_len;
            if (retval != NOD_SUCCESS)
                goto out;
        }
        p->stack.stack_addr = p->stack_addr;
        p->stack.stack_info_addr = p->stack_info_addr;

        retval = nod_validate_monitor_mappings(p);
        if (retval != 0)
            goto out;

        retval = create_bootstrap_tbls(&monitor_elf_ex, p->load_addr, phdr_addr,
                                       p->interp_load_addr, &p->stack,
                                       &active_stack_info_addr, &active_sp,
                                       argc, argv);
        if (retval != NOD_SUCCESS)
            goto out;
    } else {
        active_sp = p->stack_addr;
        active_stack_info_addr = p->stack_info_addr;
        p->stack.stack_addr = p->stack_addr;
        p->stack.stack_info_addr = p->stack_info_addr;
        retval = nod_validate_monitor_mappings(p);
        if (retval != 0)
            goto out;
        retval = update_stack_info(&p->stack, active_stack_info_addr);
        if (retval != 0)
            goto out;
    }

    retval = nod_prepare_security(p);
    if (retval != 0)
        goto out;
    nod_prepare_context(p, regs);
    nod_proc_set_in(p);

	elf_reg_init(&current->thread, regs, 0);
	regs->sp = active_sp;
	regs->cx = regs->ip = p->entry_addr;

	return NOD_SUCCESS_LOAD;

out:
    if (output_installed) {
        threadlet_abort_monitor_output(p);
    }
    if (image_created) {
        int cleanup_ret = nod_unmap_monitor_mappings(p);

        if (cleanup_ret)
            vpr_warn("monitor initialization rollback incomplete (%d)\n",
                     cleanup_ret);
    } else if (stack_created) {
        int cleanup_ret = unmap_monitor_range(p->monitor_stack_addr,
                                              p->monitor_stack_len,
                                              "stack rollback");

        if (cleanup_ret) {
            vpr_warn("monitor stack rollback incomplete (%d)\n", cleanup_ret);
            runtime_set_invariant_violation(true);
        } else {
            p->monitor_stack_addr = 0;
            p->monitor_stack_len = 0;
            p->stack.stack_start = 0;
            p->stack.stack_end = 0;
            p->stack.stack_addr = 0;
            p->stack.stack_info_addr = 0;
            p->stack_addr = 0;
            p->stack_info_addr = 0;
        }
    }
    vpr_err("cannot transfer logging buffer (%d), tail=%u nevents=%llu flags=0x%lx status=%d\n",
            retval,
            p ? p->buffer.producer_tail : 0,
            p ? (unsigned long long)p->buffer.producer_nevents : 0,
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
