const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // std.Build refuses one package configured two ways in one namespace,
    // and a namespace sees the packages of those above it. The library and
    // the benchmark build SQLite and olm in different modes, so each takes
    // them from a namespace of its own.
    const library = b.createNamespace();
    const bindings = library.dependency("sqlite_bindings", .{ .target = target, .optimize = optimize });
    // SQLite goes into the shared library too, so its objects must not
    // assume where they load.
    bindings.artifact("sqlite3").root_module.pic = true;
    // The Olm library's Zig API, for end-to-end encryption, from the
    // checkout beside this one, since build.zig.zon names olm by the path
    // `../olm`. To build against another checkout, such as a branch of olm
    // being measured, build a worktree of this repository that sits beside
    // it: `zig build --fork` replaces only a dependency that has a hash.
    const olm = library.dependency("olm", .{ .target = target, .optimize = optimize }).module("olm");

    const matrix = b.addModule("matrix", .{
        .root_source_file = b.path("src/matrix.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "sqlite", .module = bindings.module("sqlite") },
            .{ .name = "olm", .module = olm },
        },
    });

    // The C API: a shared and a static library over the same module, the
    // header, and a pkg-config file whose prefix is where it is installed.
    const c_api = b.createModule(.{
        .root_source_file = b.path("src/c.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
        .imports = &.{
            .{ .name = "sqlite", .module = bindings.module("sqlite") },
            .{ .name = "olm", .module = olm },
        },
    });
    const version: std.SemanticVersion = .{ .major = 0, .minor = 0, .patch = 0 };
    // LLD reads the version script that keeps SQLite's symbols out of the
    // shared library's interface; the self-hosted linker ignores it.
    const shared = b.addLibrary(.{ .name = "matrix-sdk", .root_module = c_api, .linkage = .dynamic, .version = version, .use_llvm = true, .use_lld = true });
    shared.installHeader(b.path("include/matrix-sdk.h"), "matrix-sdk.h");
    shared.setVersionScript(b.path("include/matrix-sdk.map"));
    b.installArtifact(shared);
    // A static library holds its own objects only, so SQLite's archive is
    // installed beside it, and `pkg-config --static` names both.
    const static = b.addLibrary(.{ .name = "matrix-sdk", .root_module = c_api, .linkage = .static });
    b.installArtifact(static);
    b.installArtifact(bindings.artifact("sqlite3"));
    const pc = b.addWriteFiles().add("matrix-sdk.pc",
        \\prefix=${pcfiledir}/../..
        \\libdir=${prefix}/lib
        \\includedir=${prefix}/include
        \\
        \\Name: matrix-sdk
        \\Description: A Matrix client library
        \\Version: 0.0.0
        \\Libs: -L${libdir} -lmatrix-sdk
        \\Libs.private: -lsqlite3 -lc
        \\Cflags: -I${includedir}
        \\
    );
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(pc, .lib, "pkgconfig/matrix-sdk.pc").step);

    // The fake homeserver plays the other users' devices of the
    // benchmark's encrypted rooms, so it encrypts with the Olm library too.
    const fake = b.addModule("fake", .{
        .root_source_file = b.path("src/fake/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "olm", .module = olm }},
    });

    const test_step = b.step("test", "Run the tests: the library's own, the C API's, the fake homeserver's, and the client against the fake");
    const unit = b.addTest(.{ .name = "matrix", .root_module = matrix });
    test_step.dependOn(&runEachTime(b, unit).step);
    const c_unit = b.addTest(.{ .name = "c", .root_module = c_api });
    test_step.dependOn(&runEachTime(b, c_unit).step);
    const fake_unit = b.addTest(.{ .name = "fake", .root_module = fake });
    test_step.dependOn(&runEachTime(b, fake_unit).step);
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
    test_step.dependOn(&runEachTime(b, client_tests).step);

    const cli = b.addExecutable(.{
        .name = "matrix",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/cli/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "matrix", .module = matrix }},
        }),
    });
    b.installArtifact(cli);
    b.step("cli", "Build the command-line client into zig-out/bin").dependOn(&b.addInstallArtifact(cli, .{}).step);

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

    // The driver of `tests/synapse/run.sh`, which runs the library against
    // a real Synapse. No other step depends on it.
    const synapse_driver = b.addExecutable(.{
        .name = "matrix-synapse-driver",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/synapse/driver.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "matrix", .module = matrix }},
        }),
    });
    b.step("synapse", "Build the driver of tests/synapse/run.sh into zig-out/bin").dependOn(&b.addInstallArtifact(synapse_driver, .{}).step);

    // The benchmark: the Zig harness and the fake homeserver built fast,
    // and matrix-rust-sdk's harness built by cargo in bench/rival/target.
    // No other step depends on this one, so only it builds the rival.
    const bench_step = b.step("bench", "Build the benchmark's programs into zig-out/bench, and the rival with cargo");
    const bench = b.createNamespace();
    const bench_bindings = bench.dependency("sqlite_bindings", .{ .target = target, .optimize = .fast });
    const bench_olm = bench.dependency("olm", .{ .target = target, .optimize = .fast }).module("olm");
    const bench_matrix = b.createModule(.{
        .root_source_file = b.path("src/matrix.zig"),
        .target = target,
        .optimize = .fast,
        .link_libc = true,
        .imports = &.{
            .{ .name = "sqlite", .module = bench_bindings.module("sqlite") },
            .{ .name = "olm", .module = bench_olm },
        },
    });
    const bench_fake = b.createModule(.{
        .root_source_file = b.path("src/fake/root.zig"),
        .target = target,
        .optimize = .fast,
        .imports = &.{.{ .name = "olm", .module = bench_olm }},
    });
    const bench_dir: std.Build.InstallDir = .{ .custom = "bench" };
    for ([_]struct { []const u8, []const u8, []const u8, *std.Build.Module }{
        .{ "matrix-bench", "bench/main.zig", "matrix", bench_matrix },
        .{ "matrix-fake", "src/fake/main.zig", "fake", bench_fake },
    }) |program| {
        const exe = b.addExecutable(.{
            .name = program[0],
            .root_module = b.createModule(.{
                .root_source_file = b.path(program[1]),
                .target = target,
                .optimize = .fast,
                .imports = &.{.{ .name = program[2], .module = program[3] }},
            }),
        });
        bench_step.dependOn(&b.addInstallArtifact(exe, .{ .dest_dir = .{ .override = bench_dir } }).step);
    }
    const cargo = b.addSystemCommand(&.{ "cargo", "build", "--release", "--quiet", "--manifest-path" });
    cargo.addFileArg(b.path("bench/rival/Cargo.toml"));
    cargo.has_side_effects = true;
    bench_step.dependOn(&cargo.step);
}

/// A run of `tests` that goes again each time it is asked and prints its
/// count, since the client's tests talk to a server over the network.
fn runEachTime(b: *std.Build, tests: *std.Build.Step.Compile) *std.Build.Step.Run {
    const run = b.addRunArtifact(tests);
    run.has_side_effects = true;
    return run;
}
