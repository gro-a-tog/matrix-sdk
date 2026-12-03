#!/bin/sh
# Drives the command-line client against the fake homeserver and prints
# each command with what it printed: login, sync, rooms from the store, a
# timeline, a send, the sync that brings its echo, an encrypted room, and
# logout. Run it from the repository's root. The store goes to a fresh
# directory under .zig-cache.
set -u
zig build || exit 1
dir=.zig-cache/cli-transcript
rm -rf "$dir"
mkdir -p "$dir"
zig-out/bin/matrix-fake > "$dir/fake.out" &
fake=$!
trap 'kill $fake 2>/dev/null' EXIT
until grep -q listening "$dir/fake.out" 2>/dev/null; do sleep 0.1; done
url=$(sed -n 's/^listening on //p' "$dir/fake.out")

step() {
    echo "\$ matrix $*"
    zig-out/bin/matrix --store "$dir/alice.db" "$@" 2>&1
    status=$?
    [ "$status" -eq 0 ] || echo "(exit $status)"
}
step --homeserver "$url" login alice wonderland
step sync
step rooms
step timeline '!garden:fake.local' 8
step send '!garden:fake.local' 'hello from the command line'
step sync
step timeline '!garden:fake.local' 3
step timeline '!vault:fake.local' 3
step logout
step sync
