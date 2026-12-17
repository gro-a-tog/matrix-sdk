#!/bin/sh
# Drives the command-line client against the fake homeserver and prints
# each command with what it printed: login, sync, rooms from the store, a
# timeline, a send, the sync that brings its echo, an encrypted room, and
# logout; then bob and alice as devices with pickle keys, one from a file
# and one from the environment, sending and decrypting in the encrypted
# room. Each login reads its password from stdin, where no other process
# sees it. Run it from the repository's root; any arguments go to
# `zig build`. The stores go to a fresh directory under .zig-cache.
set -u
zig build "$@" || exit 1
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
printf 'wonderland\n' | step --homeserver "$url" login alice
step sync
step rooms
step timeline '!garden:fake.local' 8
step send '!garden:fake.local' 'hello from the command line'
step sync
step timeline '!garden:fake.local' 3
step timeline '!vault:fake.local' 3
step logout
step sync

# Two devices of end-to-end encryption.
printf 'bob key\n' > "$dir/bob.key"
bob() {
    echo "\$ matrix --pickle-key-file bob.key $*"
    zig-out/bin/matrix --store "$dir/bob.db" --pickle-key-file "$dir/bob.key" "$@" 2>&1
    status=$?
    [ "$status" -eq 0 ] || echo "(exit $status)"
}
alice() {
    echo "\$ MATRIX_PICKLE_KEY=... matrix $*"
    MATRIX_PICKLE_KEY='alice key' zig-out/bin/matrix --store "$dir/alice-e2ee.db" "$@" 2>&1
    status=$?
    [ "$status" -eq 0 ] || echo "(exit $status)"
}
printf 'builder\n' | bob --homeserver "$url" login bob
bob sync
printf 'wonderland\n' | alice --homeserver "$url" login alice
alice sync
alice send '!vault:fake.local' 'a secret from the command line'
bob sync
bob timeline '!vault:fake.local' 2
bob send '!vault:fake.local' 'and one back'
alice sync
alice timeline '!vault:fake.local' 3
