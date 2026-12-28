const std = @import("std");
const checking = @import("builtin").mode == .safe;
var tracker: std.heap.DebugAllocator(.{ .stack_trace_frames = 0 }) = .init;
fn allocator() std.mem.Allocator {
    return if (checking) tracker.allocator() else std.heap.c_allocator;
}

var fail_next = false;
export fn mm_debug_fail_next() void {
    if (checking) fail_next = true;
}

const Obj = opaque {};
extern fn mm_start() c_int;
extern fn mm_run(src: ?[*]const u8, len: usize) *Obj;
extern fn mm_bytes(result: *Obj) [*]const u8;
extern fn mm_length(result: *Obj) usize;
extern fn mm_release(result: *Obj) void;

const State = enum { cold, ready, failed };
var state: State = .cold;

export fn marmot_init() c_int {
    if (state == .cold) state = if (mm_start() == 1) .ready else .failed;
    return if (state == .ready) 0 else 2;
}

export fn marmot_step(src: ?[*]const u8, n: usize, output: ?*?[*]u8, length: ?*usize) c_int {
    const out = output orelse return 1;
    const len = length orelse return 1;
    out.* = null;
    len.* = 0;
    if (state != .ready) return 2;
    if (n > 65536 or (n != 0 and src == null)) return 1;
    const r = mm_run(src, n);
    defer mm_release(r);
    const size = mm_length(r);
    if (size == 0) return 0;
    var failing = std.testing.FailingAllocator.init(allocator(), .{ .fail_index = 0 });
    const output_allocator = if (checking and fail_next) failing.allocator() else allocator();
    if (checking) fail_next = false;
    const copy = output_allocator.dupe(u8, mm_bytes(r)[0..size]) catch return 3;
    out.* = copy.ptr;
    len.* = copy.len;
    return 0;
}

export fn marmot_free(ptr: ?[*]u8, len: usize) void {
    if (ptr) |p| allocator().free(p[0..len]);
}

// Only kept by the test link. Must be called after all outputs have been freed.
export fn mm_debug_finish() c_int {
    return if (checking and tracker.deinit() == .ok) 0 else 1;
}
