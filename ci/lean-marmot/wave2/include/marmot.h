#ifndef MARMOT_H
#define MARMOT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Single process-lifetime owner thread, including init and free. No concurrent or reentrant calls.
   Initialization is process-wide and permanent. Use with one Lean runtime.
   This reduced build omits libuv and Lean signal handlers. It wraps stdio,
   initializes random state and requires one process-lifetime owner. Never
   unload, retry a failed init, use tasks or mix with another Lean runtime.
   Link on Linux with -lstdc++ -lm -pthread. Lean panics exit the process. */
enum { MARMOT_OK = 0, MARMOT_INVALID = 1, MARMOT_INIT = 2, MARMOT_ALLOC = 3 };
#define MARMOT_MAX_INPUT 65536u
int marmot_init(void);
/* input is borrowed for this call and may be NULL iff len == 0.
   out and out_len must be writable and disjoint from one another and input.
   On success free the returned pair exactly once. On error, if both output
   slots were provided, they contain NULL and 0. Empty success also returns
   NULL and 0. marmot_free(NULL, 0) is valid. Never change a returned length. Lean OOM can abort the process. */
int marmot_step(const uint8_t *input, size_t len, uint8_t **out, size_t *out_len);
void marmot_free(uint8_t *out, size_t out_len);
#ifdef __cplusplus
}
#endif
#endif
