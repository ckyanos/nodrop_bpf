// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include "nodrop_xstate_sentinel.h"

#include <cpuid.h>
#include <inttypes.h>
#include <string.h>

#define NOD_CPUID_FXSR (1U << 24)
#define NOD_CPUID_SSE (1U << 25)
#define NOD_CPUID_OSXSAVE (1U << 27)
#define NOD_CPUID_AVX (1U << 28)
#define NOD_XCR0_XMM (1U << 1)
#define NOD_XCR0_YMM (1U << 2)

#define NOD_FXSAVE_FCW_OFFSET 0U
#define NOD_FXSAVE_FSW_OFFSET 2U
#define NOD_FXSAVE_FTW_OFFSET 4U
#define NOD_FXSAVE_FOP_OFFSET 6U
#define NOD_FXSAVE_FIP_FDP_OFFSET 8U
#define NOD_FXSAVE_FIP_FDP_BYTES 16U
#define NOD_FXSAVE_MXCSR_OFFSET 24U
#define NOD_FXSAVE_ST_OFFSET 32U
#define NOD_FXSAVE_ST_SLOT_BYTES 16U
#define NOD_FXSAVE_ST_VALUE_BYTES 10U
#define NOD_FXSAVE_ST_REGISTERS 8U
#define NOD_FXSAVE_XMM_OFFSET 160U
#define NOD_FXSAVE_XMM_BYTES 256U

static uint64_t read_xcr0(void)
{
	uint32_t eax;
	uint32_t edx;

	__asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
	return ((uint64_t)edx << 32) | eax;
}

int nodrop_xstate_detect(struct nodrop_xstate_capabilities *capabilities)
{
	unsigned int eax;
	unsigned int ebx;
	unsigned int ecx;
	unsigned int edx;
	uint64_t xcr0 = 0;

	if(capabilities == NULL) {
		return -1;
	}
	memset(capabilities, 0, sizeof(*capabilities));
	if(__get_cpuid_max(0, NULL) < 1) {
		return -1;
	}
	__cpuid(1, eax, ebx, ecx, edx);
	(void)eax;
	(void)ebx;
	if((edx & (NOD_CPUID_FXSR | NOD_CPUID_SSE)) !=
	   (NOD_CPUID_FXSR | NOD_CPUID_SSE)) {
		return -1;
	}
	capabilities->fxsave = 1;
	if((ecx & (NOD_CPUID_OSXSAVE | NOD_CPUID_AVX)) ==
	   (NOD_CPUID_OSXSAVE | NOD_CPUID_AVX)) {
		xcr0 = read_xcr0();
		if((xcr0 & (NOD_XCR0_XMM | NOD_XCR0_YMM)) ==
		   (NOD_XCR0_XMM | NOD_XCR0_YMM)) {
			capabilities->avx = 1;
		}
	}
	return 0;
}

void nodrop_xstate_case_prepare(
	struct nodrop_xstate_case *test_case, int64_t syscall_nr, int fd,
	void *buffer, uint64_t length, uint64_t calls, uint32_t pattern,
	const struct nodrop_xstate_capabilities *capabilities)
{
	memset(test_case, 0, sizeof(*test_case));
	test_case->syscall_nr = syscall_nr;
	test_case->fd = fd;
	test_case->pattern = pattern;
	test_case->avx = capabilities->avx;
	test_case->buffer = (uintptr_t)buffer;
	test_case->length = length;
	test_case->calls = calls;
	test_case->last_result = -1;
	test_case->stack_guard_bytes = NOD_STACK_GUARD_BYTES;
}

static int equal_u16(const uint8_t *left, const uint8_t *right,
		     size_t offset)
{
	return memcmp(left + offset, right + offset, sizeof(uint16_t)) == 0;
}

static int x87_registers_equal(const uint8_t *left, const uint8_t *right)
{
	for(size_t reg = 0; reg < NOD_FXSAVE_ST_REGISTERS; ++reg) {
		size_t offset = NOD_FXSAVE_ST_OFFSET +
			reg * NOD_FXSAVE_ST_SLOT_BYTES;

		if(memcmp(left + offset, right + offset,
			  NOD_FXSAVE_ST_VALUE_BYTES) != 0) {
			return 0;
		}
	}
	return 1;
}

int nodrop_xstate_case_valid(const struct nodrop_xstate_case *test_case)
{
	const uint8_t *before = test_case->before.fxsave;
	const uint8_t *after = test_case->after.fxsave;

	if(test_case->calls == 0 || test_case->pattern > 1 ||
	   test_case->calls_completed != test_case->calls ||
	   test_case->last_result != (int64_t)test_case->length ||
	   test_case->stack_guard_bytes != NOD_STACK_GUARD_BYTES ||
	   test_case->stack_guard_mismatches != 0) {
		return 0;
	}
	if(!equal_u16(before, after, NOD_FXSAVE_FCW_OFFSET) ||
	   !equal_u16(before, after, NOD_FXSAVE_FSW_OFFSET) ||
	   before[NOD_FXSAVE_FTW_OFFSET] != after[NOD_FXSAVE_FTW_OFFSET] ||
	   !equal_u16(before, after, NOD_FXSAVE_FOP_OFFSET) ||
	   memcmp(before + NOD_FXSAVE_FIP_FDP_OFFSET,
		  after + NOD_FXSAVE_FIP_FDP_OFFSET,
		  NOD_FXSAVE_FIP_FDP_BYTES) != 0 ||
	   memcmp(before + NOD_FXSAVE_MXCSR_OFFSET,
		  after + NOD_FXSAVE_MXCSR_OFFSET,
		  sizeof(uint32_t)) != 0 ||
	   !x87_registers_equal(before, after) ||
	   memcmp(before + NOD_FXSAVE_XMM_OFFSET,
		  after + NOD_FXSAVE_XMM_OFFSET,
		  NOD_FXSAVE_XMM_BYTES) != 0) {
		return 0;
	}
	if(test_case->avx != 0 &&
	   memcmp(test_case->before.ymm_hi, test_case->after.ymm_hi,
		  sizeof(test_case->before.ymm_hi)) != 0) {
		return 0;
	}
	return 1;
}

static uint16_t load_u16(const uint8_t *value)
{
	uint16_t result;

	memcpy(&result, value, sizeof(result));
	return result;
}

static uint32_t load_u32(const uint8_t *value)
{
	uint32_t result;

	memcpy(&result, value, sizeof(result));
	return result;
}

static void print_hex(FILE *stream, const uint8_t *value, size_t size)
{
	for(size_t index = 0; index < size; ++index) {
		fprintf(stream, "%02x", value[index]);
	}
}

static void print_x87_environment(FILE *stream, const uint8_t *fxsave)
{
	print_hex(stream, fxsave + NOD_FXSAVE_FCW_OFFSET, sizeof(uint16_t));
	print_hex(stream, fxsave + NOD_FXSAVE_FSW_OFFSET, sizeof(uint16_t));
	print_hex(stream, fxsave + NOD_FXSAVE_FTW_OFFSET, sizeof(uint8_t));
	print_hex(stream, fxsave + NOD_FXSAVE_FOP_OFFSET, sizeof(uint16_t));
	print_hex(stream, fxsave + NOD_FXSAVE_FIP_FDP_OFFSET,
		  NOD_FXSAVE_FIP_FDP_BYTES);
}

static void print_x87_registers(FILE *stream, const uint8_t *fxsave)
{
	for(size_t reg = 0; reg < NOD_FXSAVE_ST_REGISTERS; ++reg) {
		print_hex(stream,
			  fxsave + NOD_FXSAVE_ST_OFFSET +
				  reg * NOD_FXSAVE_ST_SLOT_BYTES,
			  NOD_FXSAVE_ST_VALUE_BYTES);
	}
}

void nodrop_xstate_report(FILE *stream, const char *phase,
			 unsigned int worker, pid_t tid,
			 const struct nodrop_xstate_case *test_case)
{
	const uint8_t *before = test_case->before.fxsave;
	const uint8_t *after = test_case->after.fxsave;
	int valid = nodrop_xstate_case_valid(test_case);

	flockfile(stream);
	fprintf(stream,
		"xstate phase=%s worker=%u tid=%ld pattern=%u avx=%s "
		"result=%" PRId64 " calls=%" PRIu64 " completed=%" PRIu64
		" stack_guard_bytes=%" PRIu64
		" stack_guard_mismatches=%" PRIu64
		" status=%s fcw_before=%04x fcw_after=%04x "
		"fsw_before=%04x fsw_after=%04x ftw_before=%02x "
		"ftw_after=%02x mxcsr_before=%08x mxcsr_after=%08x "
		"x87_env_before=",
		phase, worker, (long)tid, test_case->pattern,
		test_case->avx ? "supported" : "unsupported",
		test_case->last_result, test_case->calls,
		test_case->calls_completed, test_case->stack_guard_bytes,
		test_case->stack_guard_mismatches, valid ? "pass" : "fail",
		(unsigned int)load_u16(before + NOD_FXSAVE_FCW_OFFSET),
		(unsigned int)load_u16(after + NOD_FXSAVE_FCW_OFFSET),
		(unsigned int)load_u16(before + NOD_FXSAVE_FSW_OFFSET),
		(unsigned int)load_u16(after + NOD_FXSAVE_FSW_OFFSET),
		(unsigned int)before[NOD_FXSAVE_FTW_OFFSET],
		(unsigned int)after[NOD_FXSAVE_FTW_OFFSET],
		load_u32(before + NOD_FXSAVE_MXCSR_OFFSET),
		load_u32(after + NOD_FXSAVE_MXCSR_OFFSET));
	print_x87_environment(stream, before);
	fputs(" x87_env_after=", stream);
	print_x87_environment(stream, after);
	fputs(" x87_regs_before=", stream);
	print_x87_registers(stream, before);
	fputs(" x87_regs_after=", stream);
	print_x87_registers(stream, after);
	fputs(" xmm_before=", stream);
	print_hex(stream, before + NOD_FXSAVE_XMM_OFFSET, NOD_FXSAVE_XMM_BYTES);
	fputs(" xmm_after=", stream);
	print_hex(stream, after + NOD_FXSAVE_XMM_OFFSET, NOD_FXSAVE_XMM_BYTES);
	fputs(" ymm_before=", stream);
	if(test_case->avx) {
		print_hex(stream, test_case->before.ymm_hi,
			  sizeof(test_case->before.ymm_hi));
	} else {
		fputs("unsupported", stream);
	}
	fputs(" ymm_after=", stream);
	if(test_case->avx) {
		print_hex(stream, test_case->after.ymm_hi,
			  sizeof(test_case->after.ymm_hi));
	} else {
		fputs("unsupported", stream);
	}
	fputc('\n', stream);
	funlockfile(stream);
}
