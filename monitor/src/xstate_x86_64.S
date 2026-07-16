/* SPDX-License-Identifier: GPL-2.0 */

#define NOD_XSTATE_AREA_SIZE 65536
#define NOD_XSTATE_MODE_XSAVE 1
#define NOD_XSTATE_MODE_FXSAVE 2

#define NOD_SYS_IOCTL 16
#define NOD_SYS_EXIT 60

	.section .monitor.xstate,"aw",@nobits
	.balign 64
	.globl __nod_xstate_area
	.hidden __nod_xstate_area
	.type __nod_xstate_area,@object
__nod_xstate_area:
	.skip NOD_XSTATE_AREA_SIZE
	.size __nod_xstate_area,.-__nod_xstate_area

	.balign 8
	.hidden __nod_xstate_mask
	.type __nod_xstate_mask,@object
__nod_xstate_mask:
	.skip 8
	.size __nod_xstate_mask,.-__nod_xstate_mask

	.hidden __nod_xstate_size
	.type __nod_xstate_size,@object
__nod_xstate_size:
	.skip 4
	.size __nod_xstate_size,.-__nod_xstate_size

	.hidden __nod_xstate_mode
	.type __nod_xstate_mode,@object
__nod_xstate_mode:
	.skip 4
	.size __nod_xstate_mode,.-__nod_xstate_mode

	.hidden __nod_xstate_active
	.type __nod_xstate_active,@object
__nod_xstate_active:
	.skip 4
	.size __nod_xstate_active,.-__nod_xstate_active

	.text
	.globl _start
	.type _start,@function
_start:
	/* Only general-register instructions may run before the user state save. */
	endbr64
	movl $1, %eax
	xchgl %eax, __nod_xstate_active(%rip)
	testl %eax, %eax
	jnz .Lentry_fail

	xorl %eax, %eax
	cpuid
	movl %eax, %r10d
	movl $1, %eax
	cpuid
	btl $24, %edx		/* FXSR is mandatory for the fallback. */
	jnc .Lentry_fail
	cmpl $0x0d, %r10d
	jb .Lentry_fxsave
	movl %ecx, %r11d
	andl $0x0c000000, %r11d	/* XSAVE and OSXSAVE. */
	cmpl $0x0c000000, %r11d
	jne .Lentry_fxsave

	xorl %ecx, %ecx
	xgetbv
	movl %eax, %r8d
	movl %edx, %r9d
	movl $0x0d, %eax
	xorl %ecx, %ecx
	cpuid
	andl %r8d, %eax
	andl %r9d, %edx
	cmpl $576, %ebx
	jb .Lentry_fail
	cmpl $NOD_XSTATE_AREA_SIZE, %ebx
	ja .Lentry_fail

	movl %ebx, __nod_xstate_size(%rip)
	movl $NOD_XSTATE_MODE_XSAVE, __nod_xstate_mode(%rip)
	movl %eax, %r8d
	movl %edx, %r9d
	shlq $32, %r9
	orq %r9, %r8
	movq %r8, __nod_xstate_mask(%rip)
	xsave64 __nod_xstate_area(%rip)
	jmp .Lentry_saved

.Lentry_fxsave:
	movq $0, __nod_xstate_mask(%rip)
	movl $512, __nod_xstate_size(%rip)
	movl $NOD_XSTATE_MODE_FXSAVE, __nod_xstate_mode(%rip)
	fxsave64 __nod_xstate_area(%rip)

.Lentry_saved:
	xorq %rbp, %rbp
	movq %rsp, %rdi
	.weak _DYNAMIC
	.hidden _DYNAMIC
	leaq _DYNAMIC(%rip), %rsi
	andq $-16, %rsp
	call _start_c

.Lentry_fail:
	movl $NOD_SYS_EXIT, %eax
	movq $-1, %rdi
	syscall
	ud2
	.size _start,.-_start

	.globl nod_xstate_restore_and_ioctl
	.hidden nod_xstate_restore_and_ioctl
	.type nod_xstate_restore_and_ioctl,@function
nod_xstate_restore_and_ioctl:
	endbr64
	/* Preload every post-restore syscall argument before touching XSTATE. */
	movq %rdi, %r8
	movl %esi, %r9d
	movq %rdx, %r10
	cmpl $1, __nod_xstate_active(%rip)
	jne .Lrestore_fail
	movl __nod_xstate_mode(%rip), %ecx
	cmpl $NOD_XSTATE_MODE_XSAVE, %ecx
	je .Lrestore_xsave
	cmpl $NOD_XSTATE_MODE_FXSAVE, %ecx
	jne .Lrestore_fail
	cmpl $512, __nod_xstate_size(%rip)
	jne .Lrestore_fail
	movl $0, __nod_xstate_active(%rip)
	fxrstor64 __nod_xstate_area(%rip)
	jmp .Lrestore_ioctl

.Lrestore_xsave:
	movl __nod_xstate_size(%rip), %ecx
	cmpl $576, %ecx
	jb .Lrestore_fail
	cmpl $NOD_XSTATE_AREA_SIZE, %ecx
	ja .Lrestore_fail
	movq __nod_xstate_mask(%rip), %rax
	testq %rax, %rax
	jz .Lrestore_fail
	/* XSAVE writes standard format: BV must be a subset and XCOMP_BV zero. */
	movq 512+__nod_xstate_area(%rip), %rcx
	movq %rax, %r11
	notq %r11
	testq %r11, %rcx
	jnz .Lrestore_fail
	cmpq $0, 520+__nod_xstate_area(%rip)
	jne .Lrestore_fail
	movq %rax, %rdx
	shrq $32, %rdx
	movl $0, __nod_xstate_active(%rip)
	xrstor64 __nod_xstate_area(%rip)

.Lrestore_ioctl:
	/* No memory access or call is permitted after restoring the target state. */
	movl $NOD_SYS_IOCTL, %eax
	movl %r9d, %edi
	movq %r10, %rsi
	movq %r8, %rdx
	syscall

.Lrestore_fail:
	movl $NOD_SYS_EXIT, %eax
	movq $-1, %rdi
	syscall
	ud2
	.size nod_xstate_restore_and_ioctl,.-nod_xstate_restore_and_ioctl

	.section .note.GNU-stack,"",@progbits
