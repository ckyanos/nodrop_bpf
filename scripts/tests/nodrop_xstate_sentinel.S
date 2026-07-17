// SPDX-License-Identifier: MIT

#include "nodrop_xstate_sentinel.h"

	.text
	.p2align 4
	.globl nodrop_xstate_syscall_case
	.type nodrop_xstate_syscall_case,@function
nodrop_xstate_syscall_case:
	pushq %rbx
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	movq %rdi, %rbx
	fxsave64 NOD_XSTATE_OFF_ORIGINAL_FXSAVE(%rbx)
	movq $NOD_STACK_GUARD_BYTES, NOD_XSTATE_OFF_STACK_GUARD_BYTES(%rbx)
	movq $0, NOD_XSTATE_OFF_STACK_GUARD_MISMATCHES(%rbx)
	leaq -NOD_STACK_GUARD_BYTES(%rsp), %rdi
	movq $NOD_STACK_GUARD_QWORDS, %rcx
	movabsq $0x6e6f64726f707374, %rax
	rep stosq

	movl NOD_XSTATE_OFF_PATTERN(%rbx), %eax
	testl %eax, %eax
	jnz .Lpattern_one
	leaq .Lx87_pattern_zero(%rip), %r14
	leaq .Lvector_pattern_zero(%rip), %r15
	leaq .Lcontrol_word_zero(%rip), %r10
	leaq .Lmxcsr_zero(%rip), %r11
	jmp .Lload_pattern

.Lpattern_one:
	cmpl $1, %eax
	jne .Linvalid_pattern
	leaq .Lx87_pattern_one(%rip), %r14
	leaq .Lvector_pattern_one(%rip), %r15
	leaq .Lcontrol_word_one(%rip), %r10
	leaq .Lmxcsr_one(%rip), %r11

.Lload_pattern:
	fninit
	fldcw (%r10)
	fldl 0(%r14)
	fldl 8(%r14)
	fldl 16(%r14)
	fldl 24(%r14)
	fldl 32(%r14)
	fldl 40(%r14)
	fldl 48(%r14)
	fldl 56(%r14)
	fxam
	ldmxcsr (%r11)

	cmpl $0, NOD_XSTATE_OFF_AVX(%rbx)
	je .Lload_xmm
	vmovdqu 0(%r15), %ymm0
	vmovdqu 32(%r15), %ymm1
	vmovdqu 64(%r15), %ymm2
	vmovdqu 96(%r15), %ymm3
	vmovdqu 128(%r15), %ymm4
	vmovdqu 160(%r15), %ymm5
	vmovdqu 192(%r15), %ymm6
	vmovdqu 224(%r15), %ymm7
	vmovdqu 256(%r15), %ymm8
	vmovdqu 288(%r15), %ymm9
	vmovdqu 320(%r15), %ymm10
	vmovdqu 352(%r15), %ymm11
	vmovdqu 384(%r15), %ymm12
	vmovdqu 416(%r15), %ymm13
	vmovdqu 448(%r15), %ymm14
	vmovdqu 480(%r15), %ymm15
	jmp .Lsnapshot_before_avx

.Lload_xmm:
	movdqu 0(%r15), %xmm0
	movdqu 32(%r15), %xmm1
	movdqu 64(%r15), %xmm2
	movdqu 96(%r15), %xmm3
	movdqu 128(%r15), %xmm4
	movdqu 160(%r15), %xmm5
	movdqu 192(%r15), %xmm6
	movdqu 224(%r15), %xmm7
	movdqu 256(%r15), %xmm8
	movdqu 288(%r15), %xmm9
	movdqu 320(%r15), %xmm10
	movdqu 352(%r15), %xmm11
	movdqu 384(%r15), %xmm12
	movdqu 416(%r15), %xmm13
	movdqu 448(%r15), %xmm14
	movdqu 480(%r15), %xmm15
	fxsave64 NOD_XSTATE_OFF_BEFORE_FXSAVE(%rbx)
	jmp .Lrun_syscalls

.Lsnapshot_before_avx:
	fxsave64 NOD_XSTATE_OFF_BEFORE_FXSAVE(%rbx)
	vextractf128 $1, %ymm0, NOD_XSTATE_OFF_BEFORE_YMM_HI+0(%rbx)
	vextractf128 $1, %ymm1, NOD_XSTATE_OFF_BEFORE_YMM_HI+16(%rbx)
	vextractf128 $1, %ymm2, NOD_XSTATE_OFF_BEFORE_YMM_HI+32(%rbx)
	vextractf128 $1, %ymm3, NOD_XSTATE_OFF_BEFORE_YMM_HI+48(%rbx)
	vextractf128 $1, %ymm4, NOD_XSTATE_OFF_BEFORE_YMM_HI+64(%rbx)
	vextractf128 $1, %ymm5, NOD_XSTATE_OFF_BEFORE_YMM_HI+80(%rbx)
	vextractf128 $1, %ymm6, NOD_XSTATE_OFF_BEFORE_YMM_HI+96(%rbx)
	vextractf128 $1, %ymm7, NOD_XSTATE_OFF_BEFORE_YMM_HI+112(%rbx)
	vextractf128 $1, %ymm8, NOD_XSTATE_OFF_BEFORE_YMM_HI+128(%rbx)
	vextractf128 $1, %ymm9, NOD_XSTATE_OFF_BEFORE_YMM_HI+144(%rbx)
	vextractf128 $1, %ymm10, NOD_XSTATE_OFF_BEFORE_YMM_HI+160(%rbx)
	vextractf128 $1, %ymm11, NOD_XSTATE_OFF_BEFORE_YMM_HI+176(%rbx)
	vextractf128 $1, %ymm12, NOD_XSTATE_OFF_BEFORE_YMM_HI+192(%rbx)
	vextractf128 $1, %ymm13, NOD_XSTATE_OFF_BEFORE_YMM_HI+208(%rbx)
	vextractf128 $1, %ymm14, NOD_XSTATE_OFF_BEFORE_YMM_HI+224(%rbx)
	vextractf128 $1, %ymm15, NOD_XSTATE_OFF_BEFORE_YMM_HI+240(%rbx)

.Lrun_syscalls:
	movq NOD_XSTATE_OFF_CALLS(%rbx), %r12
	xorq %r13, %r13
	movq NOD_XSTATE_OFF_SYSCALL_NR(%rbx), %r14
	testq %r12, %r12
	je .Lsnapshot_after

.Lsyscall_loop:
	movq %r14, %rax
	movslq NOD_XSTATE_OFF_FD(%rbx), %rdi
	movq NOD_XSTATE_OFF_BUFFER(%rbx), %rsi
	movq NOD_XSTATE_OFF_LENGTH(%rbx), %rdx
	syscall
	movq %rax, NOD_XSTATE_OFF_LAST_RESULT(%rbx)
	cmpq NOD_XSTATE_OFF_LENGTH(%rbx), %rax
	jne .Lsnapshot_after
	incq %r13
	decq %r12
	jne .Lsyscall_loop

.Lsnapshot_after:
	movq %r13, NOD_XSTATE_OFF_CALLS_COMPLETED(%rbx)
	xorq %r9, %r9
	leaq -NOD_STACK_GUARD_BYTES(%rsp), %rdi
	movq $NOD_STACK_GUARD_QWORDS, %rcx
	movabsq $0x6e6f64726f707374, %rax
.Lstack_guard_loop:
	cmpq %rax, (%rdi)
	je .Lstack_guard_next
	incq %r9
.Lstack_guard_next:
	addq $8, %rdi
	loop .Lstack_guard_loop
	movq %r9, NOD_XSTATE_OFF_STACK_GUARD_MISMATCHES(%rbx)
	cmpl $0, NOD_XSTATE_OFF_AVX(%rbx)
	jne .Lsnapshot_after_avx
	fxsave64 NOD_XSTATE_OFF_AFTER_FXSAVE(%rbx)
	jmp .Lrestore_original

.Lsnapshot_after_avx:
	fxsave64 NOD_XSTATE_OFF_AFTER_FXSAVE(%rbx)
	vextractf128 $1, %ymm0, NOD_XSTATE_OFF_AFTER_YMM_HI+0(%rbx)
	vextractf128 $1, %ymm1, NOD_XSTATE_OFF_AFTER_YMM_HI+16(%rbx)
	vextractf128 $1, %ymm2, NOD_XSTATE_OFF_AFTER_YMM_HI+32(%rbx)
	vextractf128 $1, %ymm3, NOD_XSTATE_OFF_AFTER_YMM_HI+48(%rbx)
	vextractf128 $1, %ymm4, NOD_XSTATE_OFF_AFTER_YMM_HI+64(%rbx)
	vextractf128 $1, %ymm5, NOD_XSTATE_OFF_AFTER_YMM_HI+80(%rbx)
	vextractf128 $1, %ymm6, NOD_XSTATE_OFF_AFTER_YMM_HI+96(%rbx)
	vextractf128 $1, %ymm7, NOD_XSTATE_OFF_AFTER_YMM_HI+112(%rbx)
	vextractf128 $1, %ymm8, NOD_XSTATE_OFF_AFTER_YMM_HI+128(%rbx)
	vextractf128 $1, %ymm9, NOD_XSTATE_OFF_AFTER_YMM_HI+144(%rbx)
	vextractf128 $1, %ymm10, NOD_XSTATE_OFF_AFTER_YMM_HI+160(%rbx)
	vextractf128 $1, %ymm11, NOD_XSTATE_OFF_AFTER_YMM_HI+176(%rbx)
	vextractf128 $1, %ymm12, NOD_XSTATE_OFF_AFTER_YMM_HI+192(%rbx)
	vextractf128 $1, %ymm13, NOD_XSTATE_OFF_AFTER_YMM_HI+208(%rbx)
	vextractf128 $1, %ymm14, NOD_XSTATE_OFF_AFTER_YMM_HI+224(%rbx)
	vextractf128 $1, %ymm15, NOD_XSTATE_OFF_AFTER_YMM_HI+240(%rbx)
	vzeroupper

.Lrestore_original:
	fxrstor64 NOD_XSTATE_OFF_ORIGINAL_FXSAVE(%rbx)
	movq NOD_XSTATE_OFF_LAST_RESULT(%rbx), %rax
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbx
	ret

.Linvalid_pattern:
	movq $-22, NOD_XSTATE_OFF_LAST_RESULT(%rbx)
	jmp .Lrestore_original
	.size nodrop_xstate_syscall_case, .-nodrop_xstate_syscall_case

	.section .rodata
	.p2align 4
.Lcontrol_word_zero:
	.short 0x027f
.Lcontrol_word_one:
	.short 0x037f
	.p2align 2
.Lmxcsr_zero:
	.long 0x00001f80
.Lmxcsr_one:
	.long 0x00005f80

	.p2align 3
.Lx87_pattern_zero:
	.double 1.25, 2.5, 3.75, 4.125, 5.25, 6.5, 7.75, 8.875
.Lx87_pattern_one:
	.double -11.125, -12.25, -13.5, -14.75
	.double -15.875, -16.0625, -17.1875, -18.3125

	.macro NOD_VECTOR base
	.quad (\base + 0x0001020304050607), (\base + 0x1011121314151617)
	.quad (\base + 0x2021222324252627), (\base + 0x3031323334353637)
	.endm

	.p2align 5
.Lvector_pattern_zero:
	NOD_VECTOR 0x0000000000000000
	NOD_VECTOR 0x0100000000000000
	NOD_VECTOR 0x0200000000000000
	NOD_VECTOR 0x0300000000000000
	NOD_VECTOR 0x0400000000000000
	NOD_VECTOR 0x0500000000000000
	NOD_VECTOR 0x0600000000000000
	NOD_VECTOR 0x0700000000000000
	NOD_VECTOR 0x0800000000000000
	NOD_VECTOR 0x0900000000000000
	NOD_VECTOR 0x0a00000000000000
	NOD_VECTOR 0x0b00000000000000
	NOD_VECTOR 0x0c00000000000000
	NOD_VECTOR 0x0d00000000000000
	NOD_VECTOR 0x0e00000000000000
	NOD_VECTOR 0x0f00000000000000

	.p2align 5
.Lvector_pattern_one:
	NOD_VECTOR 0x8000000000000000
	NOD_VECTOR 0x8100000000000000
	NOD_VECTOR 0x8200000000000000
	NOD_VECTOR 0x8300000000000000
	NOD_VECTOR 0x8400000000000000
	NOD_VECTOR 0x8500000000000000
	NOD_VECTOR 0x8600000000000000
	NOD_VECTOR 0x8700000000000000
	NOD_VECTOR 0x8800000000000000
	NOD_VECTOR 0x8900000000000000
	NOD_VECTOR 0x8a00000000000000
	NOD_VECTOR 0x8b00000000000000
	NOD_VECTOR 0x8c00000000000000
	NOD_VECTOR 0x8d00000000000000
	NOD_VECTOR 0x8e00000000000000
	NOD_VECTOR 0x8f00000000000000

	.section .note.GNU-stack,"",@progbits
