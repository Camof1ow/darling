/*
 * This file is part of Darling.
 * Copyright (C) 2021 Darling developers
 *
 * Originally part of the Darling Mach Linux Kernel Module
 * Copyright (C) 2017 Lubos Dolezel
 * 
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include "loader.h"
#include <darling-config.h>
#include "elfcalls/elfcalls.h"

#if defined(GEN_64BIT)
#define FUNCTION_NAME setup_stack64
#define user_long_t unsigned long
#elif defined(GEN_32BIT)
#define FUNCTION_NAME setup_stack32
#define user_long_t unsigned int
#else
#error See above
#endif

#define __user

#define EXECUTABLE_PATH "executable_path="

#define __put_user(value, pointer) ({ \
		__typeof__(value) _tmpval = (value); \
		memcpy((pointer), &_tmpval, sizeof(_tmpval)); \
		0; \
	})

void elfcalls_make(struct elf_calls* calls);

#if defined(__aarch64__)
// Private applep key naming the thread-pointer-relative offset of the ELF TLS
// slot that holds the Darwin TSD base (see elfcalls/threads.c). Only ARM64
// reads the base through a register that Linux owns, so only ARM64 advertises
// the slot and the other architectures' apple vectors are unchanged.
#define MLDR_TSD_SLOT_KEY "darling_tsd_slot_offset="
// Size in bytes of the elf_calls table, so that a consumer built against a
// longer table does not use members this loader does not have.
#define MLDR_ELFCALLS_SIZE_KEY "elf_calls_size="
// Thread-pointer-relative offset (64-bit two's complement, in hex) of the
// native rseq cpu_id_start field, which holds the CPU number; absent when the
// C library has no registered rseq area. dyld uses it for the CPU number reads
// of a macOS shared cache.
#define MLDR_RSEQ_CPU_KEY "darling_rseq_cpu_offset="
#define MLDR_APPLEP_COUNT 8
#define MLDR_TSD_SLOT_SIZE (sizeof(MLDR_TSD_SLOT_KEY) + 2 * sizeof(unsigned long))
#define MLDR_ELFCALLS_SIZE_SIZE (sizeof(MLDR_ELFCALLS_SIZE_KEY) + 2 * sizeof(size_t))
#define MLDR_RSEQ_CPU_SIZE (sizeof(MLDR_RSEQ_CPU_KEY) + 2 * sizeof(unsigned long))
// x86sim-arm64: XNU kern_exec.c가 넣는 "executable_boothash=<SHA1 40자리 hex>"(실행 파일·부팅 세션별 값).
// iOS 27 libsystem_malloc의 xzone 초기화가 이것이 없으면 "couldn't find executable_boothash"로 멈춘다.
#define MLDR_BOOTHASH_KEY "executable_boothash="
#define MLDR_BOOTHASH_SIZE (sizeof(MLDR_BOOTHASH_KEY) + 40)
#ifndef MLDR_BOOTHASH_DEFINED
#define MLDR_BOOTHASH_DEFINED
// 부팅 ID와 실행 파일 경로로 만든 160비트 값(FNV-1a 64비트 세 번, 앞 40자리). 커널의 SHA1과 같은 값일 필요는
// 없고, 같은 부팅에서 같은 실행 파일이면 같은 값이면 된다(dyld도 실행 파일별 부팅 토큰으로 쓴다).
static void mldr_boothash(const char* path, char* out, size_t outsize)
{
	char boot_id[64] = {0};
	FILE* f = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (f) {
		if (!fgets(boot_id, sizeof(boot_id), f))
			boot_id[0] = 0;
		fclose(f);
	}
	unsigned long long h[3];
	for (int k = 0; k < 3; k++) {
		unsigned long long v = 0xcbf29ce484222325ULL ^ (unsigned long long)(k + 1);
		for (const char* p = boot_id; *p; p++) v = (v ^ (unsigned char)*p) * 0x100000001b3ULL;
		for (const char* p = path; *p; p++) v = (v ^ (unsigned char)*p) * 0x100000001b3ULL;
		h[k] = v;
	}
	snprintf(out, outsize, MLDR_BOOTHASH_KEY "%016llx%016llx%08llx", h[0], h[1], h[2] >> 32);
}
#endif
uintptr_t __darling_arm64_tsd_slot_offset(void);
bool __darling_arm64_rseq_cpu_offset(intptr_t* offset);
#else
#define MLDR_APPLEP_COUNT 4
#define MLDR_TSD_SLOT_SIZE 0
#define MLDR_ELFCALLS_SIZE_SIZE 0
#define MLDR_RSEQ_CPU_SIZE 0
#define MLDR_BOOTHASH_SIZE 0
#endif

static struct elf_calls _elfcalls;

void FUNCTION_NAME(const char* filepath, struct load_results* lr)
{
	int err = 0;
	// unsigned char rand_bytes[16];
	char *executable_path;
	static char executable_buf[4096];
	user_long_t __user* argv;
	user_long_t __user* envp;
	user_long_t __user* applep;
	user_long_t __user* sp;
	char __user* exepath_user;
	size_t exepath_len;
	char __user* kernfd_user;
	char kernfd[12];
	char __user* elfcalls_user;
	char elfcalls[27];
#if defined(__aarch64__)
	char __user* tsd_slot_user;
	char tsd_slot[MLDR_TSD_SLOT_SIZE] = {0};
	char __user* elfcalls_size_user;
	char elfcalls_size[MLDR_ELFCALLS_SIZE_SIZE] = {0};
	char __user* rseq_cpu_user = NULL;
	char rseq_cpu[MLDR_RSEQ_CPU_SIZE] = {0};
	intptr_t rseq_cpu_offset = 0;
	char __user* boothash_user;
	char boothash[MLDR_BOOTHASH_SIZE] = {0};
#endif
	char __user* applep_contents[MLDR_APPLEP_COUNT];

#define user_long_count(_val) (((_val) + (sizeof(user_long_t) - 1)) / sizeof(user_long_t))

	elfcalls_make(&_elfcalls);

	// Produce executable_path=... for applep
	executable_buf[sizeof(executable_buf) - 1] = '\0';
	strncpy(executable_buf, filepath, 4096);
	if (executable_buf[sizeof(executable_buf) - 1] != '\0')
	{
		fprintf(stderr, "File path was too big\n");
		exit(1);
	}

	executable_path = executable_buf;

	if (lr->root_path)
	{
		exepath_len = strlen(executable_path);

		if (strncmp(executable_path, lr->root_path, lr->root_path_length) == 0)
		{
			memmove(executable_buf, executable_path + lr->root_path_length, exepath_len - lr->root_path_length + 1);
		}
		else
		{
			if (exepath_len + sizeof(SYSTEM_ROOT) > sizeof(executable_buf))
			{
				fprintf(stderr, "File path was too big\n");
				exit(1);
			}
			memmove(executable_buf + sizeof(SYSTEM_ROOT) - 1, executable_path, exepath_len + 1);
			memcpy(executable_buf, SYSTEM_ROOT, sizeof(SYSTEM_ROOT) - 1);
		}
		executable_path = executable_buf;
	}

	// printk(KERN_NOTICE "Stack top: %p\n", bprm->p);
	exepath_len = strlen(executable_path);
	sp = (user_long_t*) (lr->stack_top & ~(sizeof(user_long_t)-1));

	// 1 pointer for the mach header
	// 1 user_long_t for the argument count
	// `argc`-count pointers for arguments (+1 for NULL)
	// `envc`-count pointers for env vars (+1 for NULL)
	// `sizeof(applep_contents) / sizeof(*applep_contents)`-count pointers for applep arguments (already includes NULL)
	// space for exepath, kernfd, and elfcalls
	sp -= 1 + 1 + (lr->argc + 1) + (lr->envc + 1) + (sizeof(applep_contents) / sizeof(*applep_contents)) + user_long_count(exepath_len + sizeof(EXECUTABLE_PATH) + sizeof(kernfd) + sizeof(elfcalls) + MLDR_TSD_SLOT_SIZE + MLDR_ELFCALLS_SIZE_SIZE + MLDR_RSEQ_CPU_SIZE + MLDR_BOOTHASH_SIZE);

	exepath_user = (char __user*) lr->stack_top - exepath_len - sizeof(EXECUTABLE_PATH);
	memcpy(exepath_user, EXECUTABLE_PATH, sizeof(EXECUTABLE_PATH)-1);
	memcpy(exepath_user + sizeof(EXECUTABLE_PATH)-1, executable_path, exepath_len + 1);

	snprintf(kernfd, sizeof(kernfd), "kernfd=%d", lr->kernfd);
	kernfd_user = exepath_user - sizeof(kernfd);
	memcpy(kernfd_user, kernfd, sizeof(kernfd));

#if defined(GEN_64BIT)
	#define POINTER_FORMAT "%lx"
#elif defined(GEN_32BIT)
	#define POINTER_FORMAT "%x"
#endif

	snprintf(elfcalls, sizeof(elfcalls), "elf_calls=" POINTER_FORMAT, (unsigned long)(uintptr_t)&_elfcalls);
	elfcalls_user = kernfd_user - sizeof(elfcalls);
	memcpy(elfcalls_user, elfcalls, sizeof(elfcalls));

#if defined(__aarch64__)
	snprintf(tsd_slot, sizeof(tsd_slot), MLDR_TSD_SLOT_KEY "%lx",
	         (unsigned long)__darling_arm64_tsd_slot_offset());
	tsd_slot_user = elfcalls_user - MLDR_TSD_SLOT_SIZE;
	memcpy(tsd_slot_user, tsd_slot, MLDR_TSD_SLOT_SIZE);

	snprintf(elfcalls_size, sizeof(elfcalls_size), MLDR_ELFCALLS_SIZE_KEY "%zx", sizeof(_elfcalls));
	elfcalls_size_user = tsd_slot_user - MLDR_ELFCALLS_SIZE_SIZE;
	memcpy(elfcalls_size_user, elfcalls_size, MLDR_ELFCALLS_SIZE_SIZE);

	if (__darling_arm64_rseq_cpu_offset(&rseq_cpu_offset))
	{
		snprintf(rseq_cpu, sizeof(rseq_cpu), MLDR_RSEQ_CPU_KEY "%lx", (unsigned long)rseq_cpu_offset);
		rseq_cpu_user = elfcalls_size_user - MLDR_RSEQ_CPU_SIZE;
		memcpy(rseq_cpu_user, rseq_cpu, MLDR_RSEQ_CPU_SIZE);
	}

	mldr_boothash(executable_path, boothash, sizeof(boothash));
	boothash_user = elfcalls_size_user - MLDR_RSEQ_CPU_SIZE - MLDR_BOOTHASH_SIZE;
	memcpy(boothash_user, boothash, MLDR_BOOTHASH_SIZE);
#endif

	applep_contents[0] = exepath_user;
	applep_contents[1] = kernfd_user;
	applep_contents[2] = elfcalls_user;
#if defined(__aarch64__)
	applep_contents[3] = boothash_user;
	applep_contents[4] = tsd_slot_user;
	applep_contents[5] = elfcalls_size_user;
	applep_contents[6] = rseq_cpu_user;
	applep_contents[7] = NULL;
#else
	applep_contents[3] = NULL;
#endif

	lr->stack_top = (unsigned long) sp;

	// XXX: skip this for static executables, but we don't support them anyway...
	if (__put_user((user_long_t) lr->mh, sp++))
	{
		fprintf(stderr, "Failed to copy mach header address to stack\n");
		exit(1);
	}
	if (__put_user((user_long_t) lr->argc, sp++))
	{
		fprintf(stderr, "Failed to copy argument count to stack\n");
		exit(1);
	}

	// Fill in argv pointers
	argv = sp;
	for (int i = 0; i < lr->argc; ++i)
	{
		if (!lr->argv[i]) {
			lr->argc = i;
			break;
		}
		if (__put_user((user_long_t) lr->argv[i], argv++))
		{
			fprintf(stderr, "Failed to copy an argument pointer to stack\n");
			exit(1);
		}
	}
	if (__put_user((user_long_t) 0, argv++))
	{
		fprintf(stderr, "Failed to null-terminate the argument pointer array\n");
		exit(1);
	}

	// Fill in envp pointers
	envp = argv;
	for (int i = 0; i < lr->envc; ++i)
	{
		if (!lr->envp[i]) {
			lr->envc = i;
			break;
		}

		if (__put_user((user_long_t) lr->envp[i], envp++))
		{
			fprintf(stderr, "Failed to copy an environment variable pointer to stack\n");
			exit(1);
		}
	}
	if (__put_user((user_long_t) 0, envp++))
	{
		fprintf(stderr, "Failed to null-terminate the environment variable pointer array\n");
		exit(1);
	}

	applep = envp; // envp is now at the end of env pointers

	for (int i = 0; i < sizeof(applep_contents)/sizeof(applep_contents[0]); i++)
	{
		if (__put_user((user_long_t)(unsigned long) applep_contents[i], applep++))
		{
			fprintf(stderr, "Failed to copy an applep value to stack\n");
			exit(1);
		}
	}

	// get_random_bytes(rand_bytes, sizeof(rand_bytes));

	// TODO: produce stack_guard, e.g. stack_guard=0xcdd5c48c061b00fd (must contain 00 somewhere!)
	// TODO: produce malloc_entropy, e.g. malloc_entropy=0x9536cc569d9595cf,0x831942e402da316b
	// TODO: produce main_stack?
}

#undef FUNCTION_NAME
#undef user_long_t
