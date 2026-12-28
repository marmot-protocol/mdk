// The runtime can throw on thread creation. Do not unwind through the Zig ABI.
// Initialization can mutate process state before failure. The shell never retries.
extern "C" int mm_start_inner();
extern "C" int mm_start() noexcept {
    try {
        return mm_start_inner();
    } catch (...) {
        return 0;
    }
}
