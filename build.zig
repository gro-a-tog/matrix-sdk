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

    const fake = b.addModule("fake", .{
        .root_source_file = b.path("src/fake/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const test_step = b.step("test", "Run the tests: the library's own, the fake homeserver's, and the client against the fake");
    const unit = b.addTest(.{ .name = "matrix", .root_module = matrix });
    test_step.dependOn(&b.addRunArtifact(unit).step);
    const fake_unit = b.addTest(.{ .name = "fake", .root_module = fake });
    test_step.dependOn(&b.addRunArtifact(fake_unit).step);
    const client_tests = b.addTest(.{
        .name = "client",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/client_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "matrix", .module = matrix },
                .{ .name = "fake", .module = fake },
            },
        }),
        .filters = b.option([]const []const u8, "test-filter", "Skip tests that do not match any filter") orelse &.{},
    });
    test_step.dependOn(&b.addRunArtifact(client_tests).step);

    const fake_exe = b.addExecutable(.{
        .name = "matrix-fake",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/fake/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "fake", .module = fake }},
        }),
    });
    b.installArtifact(fake_exe);
    b.step("fake", "Build the fake homeserver into zig-out/bin").dependOn(&b.addInstallArtifact(fake_exe, .{}).step);
}
