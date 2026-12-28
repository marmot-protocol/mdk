const std = @import("std");
const abi = @import("client.zig");
const Writer = abi.Writer;
const R = std.Random;
const max = std.math.maxInt(u64);

fn edge(r: R) u64 {
    return switch (r.uintLessThan(u8, 9)) {
        0 => 0,
        1 => 1,
        2 => max,
        3 => max - 1,
        4 => r.int(u64),
        else => r.uintLessThan(u64, 13),
    };
}

// Randomize the common prefix and enumeration order while forcing the first
// difference into each comparison field. Mode 7 forces a full-key tie.
fn pair(w: *Writer, r: R, mode: u8) !void {
    const base = r.intRangeAtMost(u64, 2, 1000);
    const reverse = r.boolean();
    var key: [32]u8 = undefined;
    r.bytes(&key);
    const shared = r.int(u8);
    try abi.header(w, .{ base, 5, 2, 1, 1 });
    for (0..2) |i| {
        const second = (i == 1) != reverse;
        var digest = key;
        if (mode == 6) digest[31] = @intFromBool(second);
        const comm = [_]u8{ shared, 0, 255 };
        const len: usize = if (mode == 5 and !second) 2 else 3;
        const tip = base + @as(u64, @intFromBool(second and mode <= 2));
        try abi.branch(w, if (second) 'z' else 'a', base - 2, tip, @intFromBool(mode == 4 and second), comm[0..len], digest);
        if (!second and (mode == 2 or mode == 3)) {
            try abi.witness(w, base, "a");
            if (mode == 2) try abi.witness(w, base, "b");
        }
        try w.writeByte(0);
    }
}

// Saturation permits different raw depths and identical comparison keys.
// Frames zero and one are the same set enumerated both ways.
fn saturated(w: *Writer, reverse: bool) !void {
    try abi.header(w, .{ 1, 1, 1, 1, 1 });
    for (0..2) |i| {
        const k: u8 = @intFromBool((i == 1) != reverse);
        try abi.branch(w, 'A' + k, k, max, 1, "", @splat(0));
        try abi.witness(w, 1, "w");
        try w.writeByte(0);
    }
}

fn randomSet(w: *Writer, r: R, index: u64) !void {
    const tip = edge(r);
    const rewind = edge(r);
    const spam = index % 997 == 0;
    const n = if (spam) 1 else r.uintLessThan(u8, 21);
    try abi.header(w, .{ tip, rewind, edge(r), edge(r), if (r.boolean()) edge(r) else @min(rewind, edge(r)) });
    var ids: [20]u8 = undefined;
    for (0..n) |i| ids[i] = 'A' + @as(u8, @intCast(i));
    r.shuffle(u8, ids[0..n]);
    for (ids[0..n]) |id| {
        const fork = switch (r.uintLessThan(u8, 6)) {
            0 => tip -| rewind,
            1 => tip -| rewind -| 1,
            2 => tip +| 1,
            else => edge(r),
        };
        var comm: [8]u8 = undefined;
        var digest: [32]u8 = undefined;
        r.bytes(&comm);
        if (r.boolean()) r.bytes(&digest) else digest = @splat(0);
        const branch_tip = if (r.boolean()) edge(r) else fork +| r.uintLessThan(u64, 9);
        try abi.branch(w, id, fork, branch_tip, r.int(u1), comm[0..r.uintLessThan(u8, 9)], digest);
        const count: usize = if (spam) 5000 else r.uintLessThan(u8, 13);
        var epoch = edge(r);
        var sender: [2]u8 = .{ 0, 0 };
        for (0..count) |_| {
            if (!spam and r.uintLessThan(u8, 4) != 0) {
                epoch = if (r.boolean()) edge(r) else fork;
                sender = .{ r.uintLessThan(u8, 6), 0xff };
            }
            try abi.witness(w, epoch, sender[0..if (spam) @as(usize, 1) else r.uintLessThan(u8, 3)]);
        }
        try w.writeByte(0);
    }
}

fn framed(w: *Writer, data: []const u8) !void {
    try w.writeInt(u32, @intCast(data.len), .little);
    try w.writeAll(data);
}
fn run(io: std.Io, count: u64, seed: u64) !void {
    var arena: [65536]u8 = undefined;
    var ob: [65536]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(io, &ob);
    const out = &output.interface;
    if (count != 0) {
        var prng = std.Random.DefaultPrng.init(seed);
        const rnd = prng.random();
        for (0..count) |i| {
            var w: Writer = .fixed(&arena);
            const mode: u8 = @intCast(i % 16);
            if (i < 2) try saturated(&w, i == 1) else if (mode >= 1 and mode <= 7 and i % 997 != 0) try pair(&w, rnd, mode) else try randomSet(&w, rnd, i);
            try w.writeByte(0);
            try framed(out, w.buffered());
        }
    } else {
        try abi.init();
        var ib: [65536]u8 = undefined;
        var input = std.Io.File.stdin().readerStreaming(io, &ib);
        const reader = &input.interface;
        while (true) {
            var bytes: [4]u8 = undefined;
            bytes[0] = reader.takeByte() catch |e| switch (e) {
                error.EndOfStream => break,
                else => return e,
            };
            try reader.readSliceAll(bytes[1..]);
            const n = std.mem.readInt(u32, &bytes, .little);
            if (n > arena.len) return error.FrameTooLarge;
            try reader.readSliceAll(arena[0..n]);
            const reply = try abi.step(arena[0..n]);
            defer abi.free(reply);
            try framed(out, reply);
        }
    }
    try out.flush();
}
export fn run_cases(count: u64, seed: u64) c_int {
    run(std.Io.Threaded.global_single_threaded.io(), count, seed) catch |err| {
        std.debug.print("differential: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}
