# matrix-sdk

A Matrix client library in Zig, with a C API. It logs in to a homeserver
and syncs. It keeps rooms and their timelines in SQLite, sends messages,
and pages back through history. End-to-end encryption comes from
[olm](https://github.com/gro-a-tog/olm). The library also handles
cross-signing, verification by emoji, secret storage, key backup, push
rules and media.

When a program restarts, the client reads the session and the rooms from
the store. The program can show them before the first sync returns.

## Requirements

matrix-sdk follows Zig master. This version is tested with 0.18.0-dev.1936
([x86_64 Linux](https://ziglang.org/builds/zig-x86_64-linux-0.18.0-dev.1936+475c4cee8.tar.xz)),
the newest build on ziglang.org on 2026-12-22. Builds from
0.18.0-dev.1977 on renamed `std.lang.assert`, so this version does
not build with them yet. It also needs:

- **olm.** A clone of [olm](https://github.com/gro-a-tog/olm) beside this
  repository, as [Install](#install) shows.
- **SQLite.** The build compiles SQLite 3.54.1 from source. It comes
  pinned by commit from [gro-a-tog/sqlite](https://github.com/gro-a-tog/sqlite),
  through the Zig bindings in
  [gro-a-tog/zig-sqlite3](https://github.com/gro-a-tog/zig-sqlite3). The
  first build fetches these packages.

Building the library needs no tool but Zig. The test scripts and the
benchmark assume Linux and need more tools:
`pkg-config` for the C tests, Python 3 for the terminal checks and the
benchmark's table, podman for the Synapse tests, and cargo and curl for
the benchmark.

## Features

- **Sessions.** Password login, logout, and homeserver discovery through
  `.well-known/matrix/client`. The session lives in the store, so a
  restart needs no new login. `setSession` takes a session that your
  program kept itself.
- **Sync.** Each sync goes into memory and into the store in one SQLite
  transaction. It returns the rooms that changed, with flags that say what
  changed in each. Members load lazily by default. A sync that changes
  nothing allocates no memory.
- **Rooms.** Name, topic, avatar, alias, display name, members, power
  levels, the inviter, unread counts, read receipts and typing. Join,
  leave, invite, kick, ban, unban, forget and create rooms.
- **Timelines.** The store keeps each room's events. Paging back reads
  from the store while it has the events, and asks the server for the
  rest, which the store then keeps.
- **Sending.** Text messages, reactions, redactions, read receipts, typing
  notices, and any event type as JSON. A sent message shows in the
  timeline at once. A retry with the same transaction id makes no second
  event.
- **End-to-end encryption.** Olm and Megolm, turned on by a pickle key.
  The client uploads its keys, tracks the devices in encrypted rooms,
  shares the room key before it sends, and decrypts events as they arrive.
  An event whose key arrives later decrypts when the key comes. The client
  refuses replayed messages, repairs broken Olm sessions, and asks the
  user's verified devices for missing keys. The store keeps the keys and
  sessions encrypted with the pickle key.
- **Cross-signing and verification.** The client creates and uploads
  cross-signing keys, decides the trust of users, devices and events, and
  reports a user whose identity changed. It verifies devices by emoji
  with SAS, over to-device messages or in a room.
- **Secret storage and key backup.** Secret storage behind a recovery key
  or a passphrase, with secrets shared between the user's verified
  devices. Server-side key backup with upload and restore, trusted only
  when the user's verified keys signed it.
- **Push rules.** The client evaluates the user's `m.push_rules` over the
  server's defaults: notify, highlight and sound. It adds, deletes,
  enables and changes rules.
- **Media.** Upload, download, thumbnails and file messages. Downloads use
  the authenticated media API of Matrix 1.11, with the older routes as a
  fallback. Encrypted attachments are checked against their hash before
  they decrypt. A disk cache keeps downloads up to a size limit and drops
  the least recently used first.
- **Profiles.** The display name and avatar of any user, and the user's
  own, which the store keeps.

## Install

`build.zig.zon` takes olm by the path `../olm`, so matrix-sdk cannot be
fetched by URL with `zig fetch`. Clone both repositories side by side:

```sh
git clone https://github.com/gro-a-tog/olm
git clone https://github.com/gro-a-tog/matrix-sdk
```

Then take matrix-sdk by path in your program's `build.zig.zon`. The path
is relative to that file. This one assumes that your program sits beside
the two clones:

```zig
.dependencies = .{
    .matrix_sdk = .{ .path = "../matrix-sdk" },
},
```

```zig
// build.zig
const matrix_sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("matrix", matrix_sdk.module("matrix"));
```

The `matrix` module links libc and compiles SQLite into your program.

## Usage

```zig
const std = @import("std");
const matrix = @import("matrix");

var client = try matrix.Client.init(gpa, io, .{ .store_path = "alice.db", .homeserver = "https://matrix.example.org" });
defer client.deinit();
if (!client.isLoggedIn()) try client.login(.{ .user = "alice", .password = password });

// Rooms from the store are there before the first sync.
if (client.getRoom("!room:example.org")) |room| {
    _ = try client.paginateBack(room, 50);
    _ = try client.sendText(room, "hello", .{});
}

while (true) {
    const changes = try client.sync(.{ .timeout_ms = 30_000 });
    for (changes.rooms.items) |change| {
        std.log.info("{f}: {f}", .{ change.room, change.what }); // "The Garden: timeline,unread"
    }
}
```

`discover("example.org")` finds a homeserver from its server name in
place of the `homeserver` option. The changes that `sync` returns stay
valid until the next sync. A `Client` must not move once it has made a
request, because its open connections point back at it, as those of
`std.http.Client` do.

`Client.Options` takes these fields:

| Option | Default | What it does |
|---|---|---|
| `store_path` | `":memory:"` | The SQLite file. `":memory:"` keeps nothing after the client ends. |
| `homeserver` | null | The homeserver's URL, until `discover` or the store names one. |
| `pickle_key` | null | Turns on end-to-end encryption. The key encrypts the device's keys and sessions in the store, and each run must pass the same one. |
| `timeline_limit` | 50 | The most events of each room that one sync brings. |
| `lazy_load_members` | true | Asks the server only for the members who sent the events it sends. |
| `durability` | `.full` | `.normal` lets SQLite skip the disk sync at each commit. A system crash may then lose the latest syncs, which the next sync fetches again. |
| `request_timeout_ms` | 30,000 | How long each read and write of a request waits. Null waits forever. |
| `media_cache_path` | null | The directory of the media cache. Null puts it at the store's path with `.media` after it, and a store in memory then keeps no media. |
| `media_cache_max_bytes` | 256 MiB | The size limit of the media cache. 0 keeps nothing. |
| `device_display_name` | `"matrix-sdk"` | The name of the device that `login` creates. |
| `typing_timeout_ms` | 10,000 | How long the server shows the user as typing after `setTyping`. |

When a request fails, `client.diagnostics` holds the HTTP status, the
Matrix `errcode` and the server's message.

Each read and each write of a request waits at most `request_timeout_ms`,
and a sync waits its own `timeout_ms` on top of that. A request that waits
longer fails with `error.Timeout`, or `MATRIX_ERROR_TIMEOUT` in C. The
diagnostics then say what got no answer, for example a TLS handshake sent
to a server that speaks plain HTTP.

## Using it from C

`zig build` installs `libmatrix-sdk.so`, `libmatrix-sdk.a`, SQLite's
`libsqlite3.a` beside the static library, the header `matrix-sdk.h`, and
`lib/pkgconfig/matrix-sdk.pc`.

```c
#include <matrix-sdk.h>
#include <stdio.h>

matrix_client_options options = {0};
options.store_path = "alice.db";
options.homeserver = "https://matrix.example.org";
matrix_client *client;
matrix_client_new(&options, &client);
if (!matrix_client_is_logged_in(client)) matrix_client_login(client, "alice", password);
matrix_client_sync(client, 0);
for (size_t i = 0; i < matrix_client_room_count(client); i++) {
    matrix_string name;
    matrix_client_room_display_name(client, matrix_client_room_at(client, i), &name);
    printf("%.*s\n", (int)name.len, name.ptr);
}
matrix_client_free(client);
```

```sh
zig build -Doptimize=ReleaseFast -p "$HOME/.local"
cc app.c $(PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig" pkg-config --cflags --libs matrix-sdk)
```

To link the static library, pass `libmatrix-sdk.a` and `libsqlite3.a` by
path. `tests/c/run.sh` links both ways.

The header documents the API. These rules hold across it:

- Zero in a field of `matrix_client_options` gives that field's default.
- A client is used by one thread at a time. A call that talks to the
  server blocks until the server answers.
- A returned `matrix_string` is a pointer and a length, with no zero byte
  at the end. It points into the client's memory and stays valid until
  the next call that takes the client.
- Each struct that the library fills starts with `size_t size`, which you
  set to the struct's size before the call. A program built with an older
  header keeps working with a newer library.
- `matrix_client_last_error` returns the last failure as text.
- The shared library exports only the header's `matrix_` functions. The
  SQLite inside it stays hidden, so a program can link its own SQLite too.

## Build and test

| Command | What it does |
|---|---|
| `zig build` | Builds the libraries, the header, the pkg-config file, the command-line client `matrix` and the fake homeserver `matrix-fake`, and installs them into `zig-out`. |
| `zig build test` | Runs the library's unit tests, the C API's, the fake homeserver's, and the client's tests against the fake homeserver over HTTP on 127.0.0.1. |
| `zig build test -Dtest-filter=TEXT` | The same, with only the client's tests whose names contain TEXT. |
| `zig build cli` | Builds only `matrix` into `zig-out/bin`. |
| `zig build fake` | Builds only `matrix-fake` into `zig-out/bin`. |
| `zig build synapse` | Builds only the Synapse test driver into `zig-out/bin`. |
| `zig build bench` | Builds the benchmark programs into `zig-out/bench`, and matrix-rust-sdk's side with cargo. |
| `sh tests/c/run.sh` | Builds the C programs in `tests/c/` with `zig cc` against the installed library and runs them against the fake homeserver: login and sync, encryption, media, verification and rooms. |
| `sh tests/cli/transcript.sh` | Runs the command-line client against the fake homeserver and prints each command with its output. |
| `sh tests/cli/password.sh`, `sh tests/cli/secrets.sh` | Check that the command-line client keeps secrets out of its arguments. |
| `sh tests/synapse/run.sh` | Runs the library against a real Synapse. |
| `sh bench/run.sh [ROUNDS] [OUT] [WORLD]` | Runs the benchmark against matrix-rust-sdk. |

Run the scripts from the repository's root. The scripts in `tests/c/` and
`tests/cli/` pass their arguments to `zig build`.

## The fake homeserver

`matrix-fake` serves the part of the client-server API that the library
uses, from a world it builds in memory. It listens on 127.0.0.1, on a
free port unless `--port` names one, and prints
`listening on http://127.0.0.1:PORT`. The Zig tests run it inside
their own process, and the scripts start the program.

```text
matrix-fake [--port N] [--world small|bench|bench-e2ee|bench-trust|bench-rooms]
            [--rooms N] [--messages N] [--deep-messages N] [--members N]
            [--log] [--real-time] [--no-identities]
```

The default world, `small`, has the users alice, bob and carol, with the
passwords `wonderland`, `builder` and `singer`. Alice is in three rooms,
`!garden:fake.local`, the encrypted `!vault:fake.local` and a direct chat
with bob, and has an invite to a fourth. The other worlds belong to the
benchmark, and the size flags change them. `--log` prints each request,
and `--real-time` dates new events by the clock.

Where the specification allows more than one answer and clients rely on
Synapse's, the fake answers as Synapse does:

- A state event that replaced another carries `unsigned.prev_content`.
- An invite of a user the server does not know succeeds.
- `/createRoom` makes a room of version 12 unless the request names
  another.
- A sync brings a leave once, even after the user forgot the room.

## Testing against Synapse

```sh
sh tests/synapse/run.sh
```

The script starts a local [Synapse](https://github.com/element-hq/synapse)
1.167.1 through `tests/synapse/synapse.sh`, in a rootless podman
container. The server listens on 127.0.0.1, port 8008 unless
`SYNAPSE_PORT` names another, and federates with no other server. It keeps
its data in `~/.local/share/matrix-sdk-synapse` unless `SYNAPSE_DATA` names
another directory. The script registers two new users for the run, then
builds and runs the driver, `tests/synapse/driver.zig`.

The driver tests sessions, rooms, room information, push rules,
encryption, trust and media, with two users and up to seven devices of
one. It prints a line for each step and exits 1 when a step fails. A step
also fails when the library logs a warning during it.

The driver signs out each device it made. The script then deletes the
devices of `sdk-` users that no request used for ten minutes, which a run
that stopped early leaves behind. Other test runs may share the server, so
the script never stops it. `synapse.sh stop` stops it, and
`synapse.sh reset` also deletes its data.

## The command-line client

`matrix` is a small client. It keeps its session and rooms in a store
file, `matrix.db` unless `--store PATH` names another, so each command is
one run of the program.

```sh
printf 'wonderland\n' | matrix --homeserver http://127.0.0.1:PORT login alice
matrix sync
matrix rooms
matrix timeline '!garden:fake.local' 20
matrix send '!garden:fake.local' 'hello'
```

The client never takes a secret as an argument, where any process on the
machine could read it. It reads each secret from the terminal with echo
off, or from stdin when stdin is not a terminal. That covers the password
of `login` and `cross-signing --password`, and the passphrase or recovery
key of `secrets`. The `--passphrase` flag takes no value. It says that the
secret to read is a passphrase. A command that gets a secret as an
argument fails and says how to pass it.

With a pickle key, the client encrypts and decrypts. It reads the key
from the file that `--pickle-key-file` names, or from the environment
variable `MATRIX_PICKLE_KEY`. The trust commands, `cross-signing`,
`trust`, `verify`, `secrets` and `backup`, need one:

```sh
printf '%s\n' "$PASSPHRASE" | matrix --pickle-key-file alice.key secrets enable --passphrase
printf '%s\n' "$RECOVERY_KEY" | matrix --pickle-key-file alice.key secrets open
```

## Benchmark

`bench/run.sh` times this library and
[matrix-rust-sdk](https://github.com/matrix-org/matrix-rust-sdk) 0.20.0
against the same fake homeserver, with end-to-end encryption on for both.
`zig build bench` builds both sides. It is the only step that runs cargo,
and nothing from matrix-rust-sdk ships in this library.

```sh
sh bench/run.sh [ROUNDS] [OUT] [WORLD]
```

Each round runs both sides against a fresh fake homeserver, and the
rounds alternate which side goes first. ROUNDS is 5 by default, and OUT
is a new directory under `.verify/bench` by default. At the end the
script prints a table: the median and range of the wall time, the
instructions and the resident memory of each measure, with the ratio of
the two sides. `python3 -I bench/summarize.py OUT` prints it again. WORLD
picks the measures:

| World | Measures |
|---|---|
| `bench` | A first sync of 500 rooms and 50,000 events, an incremental sync, paging back 1,000 events, opening from the store, push rules over the first sync's events, a thumbnail from the server and from the cache, and 10 MiB encrypted up and down. |
| `bench-e2ee` | A first sync of 50 encrypted rooms, paging back and decrypting 1,000 events, sending 100 messages to 50 devices, and opening from the store. |
| `bench-trust` | A first sync with 1,000 room keys among cross-signed users, backing up those keys and restoring them, and a verification by emoji. |
| `bench-rooms` | An encrypted room made for 10 users with its first message, and joining a room of 1,000 members. |

The [benchmark results](bench/results/2026-12-02.md) come from an
earlier run of the `bench` world, with encryption off on both sides. They
cover the sync, paging back and opening from the store, and record the
machine and its load.

## License

MIT. See [LICENSE](LICENSE). SQLite, which the build compiles in, is in
the public domain.
