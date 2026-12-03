const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const bindings = b.dependency("sqlite_bindings", .{ .target = target, .optimize = optimize });
    // SQLite goes into the shared library too, so its objects must not
    // assume where they load.
    bindings.artifact("sqlite3").root_module.pic = true;

    const matrix = b.addModule("matrix", .{
        .root_source_file = b.path("src/matrix.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "sqlite", .module = bindings.module("sqlite") }},
    });

    const test_step = b.step("test", "Run the tests");
    const unit = b.addTest(.{ .name = "matrix", .root_module = matrix });
    test_step.dependOn(&b.addRunArtifact(unit).step);
}
