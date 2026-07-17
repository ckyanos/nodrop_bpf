// SPDX-License-Identifier: MIT

#ifndef NODROP_XSTATE_SENTINEL_H
#define NODROP_XSTATE_SENTINEL_H

#define NOD_XSTATE_FXSAVE_BYTES 512
#define NOD_XSTATE_YMM_HI_BYTES 256
#define NOD_XSTATE_SNAPSHOT_BYTES 768

#define NOD_XSTATE_OFF_ORIGINAL_FXSAVE 0
#define NOD_XSTATE_OFF_BEFORE_FXSAVE 512
#define NOD_XSTATE_OFF_BEFORE_YMM_HI 1024
#define NOD_XSTATE_OFF_AFTER_FXSAVE 1280
#define NOD_XSTATE_OFF_AFTER_YMM_HI 1792
#define NOD_XSTATE_OFF_SYSCALL_NR 2048
#define NOD_XSTATE_OFF_FD 2056
#define NOD_XSTATE_OFF_PATTERN 2060
#define NOD_XSTATE_OFF_AVX 2064
#define NOD_XSTATE_OFF_BUFFER 2072
#define NOD_XSTATE_OFF_LENGTH 2080
#define NOD_XSTATE_OFF_CALLS 2088
#define NOD_XSTATE_OFF_LAST_RESULT 2096
#define NOD_XSTATE_OFF_CALLS_COMPLETED 2104
#define NOD_XSTATE_OFF_STACK_GUARD_BYTES 2112
#define NOD_XSTATE_OFF_STACK_GUARD_MISMATCHES 2120
#define NOD_XSTATE_CASE_BYTES 2176

#define NOD_STACK_GUARD_BYTES 128
#define NOD_STACK_GUARD_QWORDS (NOD_STACK_GUARD_BYTES / 8)

#ifndef __ASSEMBLER__

#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

struct nodrop_xstate_capabilities {
	uint32_t fxsave;
	uint32_t avx;
};

struct nodrop_xstate_snapshot {
	alignas(64) uint8_t fxsave[NOD_XSTATE_FXSAVE_BYTES];
	uint8_t ymm_hi[NOD_XSTATE_YMM_HI_BYTES];
};

struct nodrop_xstate_case {
	alignas(64) uint8_t original_fxsave[NOD_XSTATE_FXSAVE_BYTES];
	struct nodrop_xstate_snapshot before;
	struct nodrop_xstate_snapshot after;
	int64_t syscall_nr;
	int32_t fd;
	uint32_t pattern;
	uint32_t avx;
	uint32_t reserved;
	uintptr_t buffer;
	uint64_t length;
	uint64_t calls;
	int64_t last_result;
	uint64_t calls_completed;
	uint64_t stack_guard_bytes;
	uint64_t stack_guard_mismatches;
};

_Static_assert(sizeof(struct nodrop_xstate_snapshot) ==
	       NOD_XSTATE_SNAPSHOT_BYTES,
	       "xstate snapshot layout changed");
_Static_assert(offsetof(struct nodrop_xstate_case, original_fxsave) ==
	       NOD_XSTATE_OFF_ORIGINAL_FXSAVE,
	       "original FXSAVE offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, before.fxsave) ==
	       NOD_XSTATE_OFF_BEFORE_FXSAVE,
	       "before FXSAVE offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, before.ymm_hi) ==
	       NOD_XSTATE_OFF_BEFORE_YMM_HI,
	       "before YMM offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, after.fxsave) ==
	       NOD_XSTATE_OFF_AFTER_FXSAVE,
	       "after FXSAVE offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, after.ymm_hi) ==
	       NOD_XSTATE_OFF_AFTER_YMM_HI,
	       "after YMM offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, syscall_nr) ==
	       NOD_XSTATE_OFF_SYSCALL_NR,
	       "syscall offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, fd) == NOD_XSTATE_OFF_FD,
	       "fd offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, pattern) ==
	       NOD_XSTATE_OFF_PATTERN,
	       "pattern offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, avx) == NOD_XSTATE_OFF_AVX,
	       "AVX offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, buffer) ==
	       NOD_XSTATE_OFF_BUFFER,
	       "buffer offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, length) ==
	       NOD_XSTATE_OFF_LENGTH,
	       "length offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, calls) ==
	       NOD_XSTATE_OFF_CALLS,
	       "calls offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, last_result) ==
	       NOD_XSTATE_OFF_LAST_RESULT,
	       "result offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, calls_completed) ==
	       NOD_XSTATE_OFF_CALLS_COMPLETED,
	       "completed offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, stack_guard_bytes) ==
	       NOD_XSTATE_OFF_STACK_GUARD_BYTES,
	       "stack guard byte-count offset changed");
_Static_assert(offsetof(struct nodrop_xstate_case, stack_guard_mismatches) ==
	       NOD_XSTATE_OFF_STACK_GUARD_MISMATCHES,
	       "stack guard mismatch offset changed");
_Static_assert(sizeof(struct nodrop_xstate_case) == NOD_XSTATE_CASE_BYTES,
	       "xstate case layout changed");
_Static_assert(alignof(struct nodrop_xstate_case) == 64,
	       "xstate case must remain 64-byte aligned");

int nodrop_xstate_detect(struct nodrop_xstate_capabilities *capabilities);
void nodrop_xstate_case_prepare(
	struct nodrop_xstate_case *test_case, int64_t syscall_nr, int fd,
	void *buffer, uint64_t length, uint64_t calls, uint32_t pattern,
	const struct nodrop_xstate_capabilities *capabilities);
long nodrop_xstate_syscall_case(struct nodrop_xstate_case *test_case);
int nodrop_xstate_case_valid(const struct nodrop_xstate_case *test_case);
void nodrop_xstate_report(FILE *stream, const char *phase,
			 unsigned int worker, pid_t tid,
			 const struct nodrop_xstate_case *test_case);

#endif /* !__ASSEMBLER__ */

#endif /* NODROP_XSTATE_SENTINEL_H */
