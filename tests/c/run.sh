#!/bin/sh
# Builds tests/c/smoke.c with `zig cc` against the installed header and
# library, once linked to the shared library and once to the static one,
# and runs each against the fake homeserver; then builds tests/c/e2ee.c,
# in which two clients exchange encrypted messages, one refuses a replay,
# and one checks a device whose keys come later, and runs it; then builds
# tests/c/media.c, which sends a picture, downloads thumbnails and reads
# a highlight, and runs it; then builds tests/c/verify.c, in which two
# devices verify each other by emoji and print the emoji they show, and
# runs it; then builds tests/c/rooms.c, in which alice makes an
# encrypted room, invites bob, who joins, reads her, leaves and forgets
# it, and runs it; then builds tests/c/room_info.c, in which bob reads who
# invited him, the members, the power levels and profiles, and alice
# kicks, bans and unbans where bob may not, and runs it.
# Run it from the repository's root; any arguments go to `zig build`. The binaries go
# to .zig-cache/c-smoke.
set -eu
zig build "$@"
out=.zig-cache/c-smoke
mkdir -p "$out"
pc=zig-out/lib/pkgconfig/matrix-sdk.pc
lib=$(cd zig-out/lib && pwd)

# shellcheck disable=SC2046 # pkg-config prints flags to split.
zig cc -o "$out/smoke-shared" tests/c/smoke.c $(pkg-config --cflags --libs "$pc") -Wl,-rpath,"$lib"
# shellcheck disable=SC2046
zig cc -o "$out/smoke-static" tests/c/smoke.c $(pkg-config --cflags "$pc") \
    "$lib/libmatrix-sdk.a" "$lib/libsqlite3.a" $(pkg-config --static --libs-only-l "$pc" | sed 's/-lmatrix-sdk//; s/-lsqlite3//')
# shellcheck disable=SC2046
zig cc -o "$out/e2ee" tests/c/e2ee.c $(pkg-config --cflags --libs "$pc") -Wl,-rpath,"$lib"
# shellcheck disable=SC2046
zig cc -o "$out/media" tests/c/media.c $(pkg-config --cflags --libs "$pc") -Wl,-rpath,"$lib"
# shellcheck disable=SC2046
zig cc -o "$out/verify" tests/c/verify.c $(pkg-config --cflags --libs "$pc") -Wl,-rpath,"$lib"
# shellcheck disable=SC2046
zig cc -o "$out/rooms" tests/c/rooms.c $(pkg-config --cflags --libs "$pc") -Wl,-rpath,"$lib"
# shellcheck disable=SC2046
zig cc -o "$out/room_info" tests/c/room_info.c $(pkg-config --cflags --libs "$pc") -Wl,-rpath,"$lib"

fifo="$out/fake.out"
rm -f "$fifo"
zig-out/bin/matrix-fake > "$fifo" &
fake=$!
trap 'kill $fake 2>/dev/null' EXIT
until grep -q listening "$fifo" 2>/dev/null; do sleep 0.1; done
url=$(sed -n 's/^listening on //p' "$fifo")

echo "== shared: ldd names libmatrix-sdk"
ldd "$out/smoke-shared" | grep matrix-sdk
"$out/smoke-shared" "$url" alice wonderland
echo "== static: no libmatrix-sdk to load"
ldd "$out/smoke-static" | grep -c matrix-sdk || true
"$out/smoke-static" "$url" alice wonderland
echo "== e2ee: two clients exchange encrypted messages, one refuses a replay, and one checks a device later"
"$out/e2ee" "$url"
echo "== media: a picture sent, thumbnails downloaded, a highlight read"
rm -rf "$out/media-files"
mkdir -p "$out/media-files"
"$out/media" "$url" "$out/media-files"
echo "== verify: two devices verify each other by emoji"
"$out/verify" "$url"
echo "== rooms: a room made, an invite taken, a message read, a leave and a forget"
"$out/rooms" "$url"
echo "== room info: an inviter, the members, the power levels and profiles"
"$out/room_info" "$url"
