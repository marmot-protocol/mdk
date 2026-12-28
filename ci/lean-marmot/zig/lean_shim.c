// Access lean.h inline functions in C. No Lean type escapes the library.
#include <lean/lean.h>
#include <string.h>
extern void lean_initialize_runtime_module(void);
extern lean_object *MARMOT_INITIALIZER(uint8_t builtin);
extern lean_obj_res marmot_lean_step(lean_obj_arg input);

int mm_start_inner(void) {
    lean_set_exit_on_panic(true);
    lean_initialize_runtime_module();
    lean_object *r = MARMOT_INITIALIZER(1);
    int ok = !lean_io_result_is_error(r);
    lean_dec(r);
    if (ok) lean_io_mark_end_initialization();
    return ok;
}

lean_object *mm_run(const uint8_t *src, size_t n) {
    lean_object *a = lean_alloc_sarray(1, n, n);
    if (n) memcpy(lean_sarray_cptr(a), src, n);
    // @[export] takes ownership, even if it reuses a for its result.
    return marmot_lean_step(a);
}

const uint8_t *mm_bytes(b_lean_obj_arg r) { return lean_sarray_cptr(r); }
size_t mm_length(b_lean_obj_arg r) { return lean_sarray_size(r); }
void mm_release(lean_obj_arg r) { lean_dec(r); }
