// The same C ABI used by the independent C consumer.
const std = @import("std");
extern fn marmot_init() c_int;
extern fn marmot_step(input: [*]const u8, n: usize, out: *?[*]u8, len: *usize) c_int;
extern fn marmot_free(p: [*]u8, n: usize) void;

pub fn init() !void {
    if (marmot_init() != 0) return error.Initialization;
}
pub fn step(input: []const u8) ![]u8 {
    var p: ?[*]u8 = null;
    var n: usize = 0;
    if (marmot_step(input.ptr, input.len, &p, &n) != 0) return error.StepFailed;
    const bytes = (p orelse return error.Empty)[0..n];
    if (n < 6 or bytes[0] > 1) {
        free(bytes);
        return error.InvalidWire;
    }
    return bytes;
}
pub fn free(data: []u8) void {
    marmot_free(data.ptr, data.len);
}
pub const Writer = std.Io.Writer;
pub fn blob(w: *Writer, b: []const u8) !void {
    for (b) |v| try w.writeAll(&.{ 1, v });
    try w.writeByte(0);
}
pub fn num(w: *Writer, x: u64) !void {
    try w.writeInt(u64, x, .little);
}
pub fn header(w: *Writer, fields: [5]u64) !void {
    for (fields) |v| try num(w, v);
}
pub fn branch(w: *Writer, id: u8, fork: u64, tip: u64, priority: u8, committer: []const u8, digest: [32]u8) !void {
    try w.writeByte(1);
    try blob(w, &.{id});
    try num(w, fork);
    try num(w, tip);
    try w.writeByte(priority);
    try blob(w, committer);
    try w.writeAll(&digest);
}
pub fn witness(w: *Writer, epoch: u64, sender: []const u8) !void {
    try w.writeByte(1);
    try num(w, epoch);
    try blob(w, sender);
}
