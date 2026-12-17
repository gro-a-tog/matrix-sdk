# matrix-sdk

A Matrix client library in Zig, with a C API. It logs in to a homeserver,
syncs, keeps rooms and their timelines in SQLite, sends messages and pages
back. A restart opens from the store before the first sync returns.

It builds with Zig master and no other tool. SQLite comes from the forge's
`sqlite` and `zig-sqlite3`, fetched by commit.

## Build

    zig build            # libraries, header, pkg-config file, programs
    zig build test       # unit tests, the C API's, and the client against the fake homeserver

`zig build` installs into `zig-out`:

- `lib/libmatrix-sdk.so` and `lib/libmatrix-sdk.a`, with `lib/libsqlite3.a`
  beside the static library;
- `include/matrix-sdk.h`;
- `lib/pkgconfig/matrix-sdk.pc`;
- `bin/matrix`, the command-line client, and `bin/matrix-fake`, the fake
  homeserver.

## From Zig

```zig
const matrix = @import("matrix");

var client = try matrix.Client.init(gpa, io, .{ .store_path = "alice.db", .homeserver = "https://matrix.example.org" });
defer client.deinit();
if (!client.isLoggedIn()) try client.login(.{ .user = "alice", .password = password });
while (true) {
    const changes = try client.sync(.{ .timeout_ms = 30_000 });
    for (changes.rooms.items) |change| {
        // change.room changed in the ways change.what lists.
    }
}
```

A client must not move once it has made a request.

Each read and each write of a request waits at most `request_timeout_ms`,
30 seconds unless the options say otherwise, and a sync waits its own
`timeout_ms` more, as matrix-rust-sdk times its requests. A request that
waits longer fails with `error.Timeout` (`MATRIX_ERROR_TIMEOUT` in C), and
the diagnostics say what waited: a server on plain HTTP asked over https
leaves the TLS handshake with no answer.

## From C

```c
#include <matrix-sdk.h>

matrix_client_options options = {0};
options.store_path = "alice.db";
options.homeserver = "https://matrix.example.org";
matrix_client *client;
matrix_client_new(&options, &client);
matrix_client_login(client, "alice", password);
matrix_client_sync(client, 0);
for (size_t i = 0; i < matrix_client_room_count(client); i++) { /* ... */ }
matrix_client_free(client);
```

Build with `pkg-config --cflags --libs matrix-sdk`, or with `--static` for
the static library. `tests/c/run.sh` builds `tests/c/smoke.c` both ways
with `zig cc` and runs it against the fake homeserver.

## The fake homeserver

`zig-out/bin/matrix-fake` serves the part of the client-server API the
library uses, from a world it builds in memory, on 127.0.0.1. It prints
`listening on http://127.0.0.1:PORT`. The small world has alice (password
`wonderland`) in four rooms. `--world bench` builds the benchmark's 500
rooms. The tests start it in their own process.

Where Synapse answers otherwise in a way the specification allows and a
client relies on, the fake answers as Synapse does: a state event that
replaced another carries `unsigned.prev_content`, an invite of a user the
server does not know goes through, `/createRoom` makes a room of version
12 unless asked for another, and a sync brings a leave once even after
the room was forgotten.

## Against Synapse

    sh tests/synapse/run.sh

starts the local Synapse of `tests/synapse/synapse.sh`, registers two
users for the run, and runs `tests/synapse/driver.zig` against it. The
driver goes through sessions, rooms, room information, push rules,
encryption, trust and media with two users and up to seven devices of
one, prints a line for each step, and exits 1 when a step fails. A step
also fails when the library logs a warning while it runs. The driver
signs out each device it made when its part ends, and the script then
deletes, with `synapse.sh prune 10 sdk-`, the devices of `sdk-` users
that no request used for ten minutes. `zig build synapse` builds the
driver alone. The server is shared, so the script never stops it, and
each run makes users of its own.

## The command-line client

    printf 'wonderland\n' | matrix --homeserver http://127.0.0.1:PORT login alice
    matrix sync
    matrix rooms
    matrix timeline '!garden:fake.local' 20
    matrix send '!garden:fake.local' 'hello'
    printf '%s\n' "$PASSPHRASE" | matrix secrets enable --passphrase
    printf '%s\n' "$RECOVERY_KEY" | matrix secrets open
    printf '%s\n' "$PASSPHRASE" | matrix secrets open --passphrase

`login` reads the password from the terminal, with its echo off, or from
stdin, and refuses it as an argument, where any process on the machine
could read it. `cross-signing --password` reads the password the same
way, and `secrets` the passphrase and the recovery key: `--passphrase`
takes no value and says which secret comes. `tests/cli/transcript.sh`
runs these against the fake homeserver, and `tests/cli/password.sh` and
`tests/cli/secrets.sh` check that the secrets stay out of the arguments.

## Benchmark

`bench/run.sh` times this library and matrix-rust-sdk against the same
fake homeserver, and `bench/summarize.py` prints the table.
`zig build bench` builds both sides; it is the only step that runs cargo.
The results are in `.audit/probes/sdk-core/README.md`.
