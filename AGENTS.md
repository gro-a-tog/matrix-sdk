# Working in this repository

matrix-sdk (a working name) is a Matrix client library in Zig: the client-server API, the sync loop, rooms, timelines and a store, with a C ABI that any language can call. The Matrix client Akroma (https://github.com/gro-a-tog/akroma), built on zui and styled by the Meniscus design language, is its first user. Its end-to-end encryption comes from olm (https://github.com/gro-a-tog/olm), which the build takes from a sibling checkout, `../olm`. This file holds the rules the code cannot tell you.

## Every language is the user

Zig speaks the C ABI, so everything this library does is offered through a C header as well as through Zig. That is the real benefit of the work: the whole software world can take it. The build installs a shared and a static library, the header and a pkg-config file. A C name carries the library's prefix, since C has no namespaces. A Zig name carries none.

## Faster than Rust is the point

The bar for the Matrix work is to be faster than the Rust implementation, by enough to be the obvious answer, as zui is beside gpui, Tauri and Electron. Here the rival is matrix-rust-sdk, which Fractal and Element X use. `bench/` builds it only to measure against, and nothing of it ships or links into the library. No Rust goes into what ships.

- **Measures:** speed is how the built code runs: the instructions and time to process a sync, to open from the store, and to page back through a timeline, and the memory each keeps. Build times are no measure.
- **Reports:** a report of a speed puts matrix-rust-sdk's number beside ours: the median, the range, the number of runs, and `uptime`.
- **Work follows what changed:** as in zui, a sync marks only the rooms and the parts of a room it changed, so that the app's views rebuild only for those.
- **No needless allocation:** a steady sync that changes nothing allocates nothing.

## Zig master is the only Zig

The project follows Zig master, as zui does. zui's `AGENTS.md` (https://github.com/gro-a-tog/zui/blob/master/AGENTS.md), under "Zig master is the only Zig", lists what remembered Zig gets wrong, and its `docs/research/zig-master.md` has the evidence. The installed std is the source of truth (`zig env` prints `std_dir`). Study it before every write to a Zig file, model your code on the std code that does the same kind of thing, and name that file when you explain a choice. HTTP, TLS and JSON are in std: `std.http.Client`, `std.crypto.tls` and `std.json`.

## Name things the way std does

- Namespaces group, as in `matrix.room.Timeline`, and a prefix on a Zig name is a defect.
- Functions are camelCase and verb-first, and booleans read `isX` or `hasX`.
- Values are snake_case, and types are TitleCase.
- Pass context: no global client, no global `io`.

## Comments

Comments follow std's. A doc comment states the contract in one to three
lines: what the declaration does or returns, who owns memory, what its
errors mean. An inline comment says why when the code cannot: a
specification section, a constraint of a platform or library, an
invariant. History, dates, incidents and the paths of notes outside the
code belong in commit messages, since a reader of the code cannot use
them.

## Libraries

Libraries come from the project's repositories at `https://github.com/gro-a-tog`, which hold `sqlite` and `zig-sqlite3`. Fetch a library by commit, and prove in a scratch directory that it builds with the installed compiler before you depend on it. Ask the maintainer before a library from anywhere else.

## Proof

A change is done when you have run it and seen it work: `zig build test`, the tests against the fake homeserver, and the benchmark. No proof logs in to a real account, since that needs a person's credentials. Evidence goes under `.verify/`, which git ignores. A finding a later reader needs goes under `.audit/probes/<lane>/`, under the lane (the branch of work) that found it, and is committed.

## Commits

Write the subject in the imperative and the body as whole sentences in active voice, saying why. Leave out AI attribution lines. The hooks in `.githooks/` refuse a message that breaks the last rule, and a branch, a tag or a message that holds a private word of the clone, one that `git config hooks.privateword` lists. Git runs them once `core.hooksPath` points at `.githooks`. The branch is `master`. Never push.
