#!/bin/sh
# Shows that the command-line client keeps the password out of its
# arguments, where any process on the machine reads it in
# /proc/PID/cmdline and the shell keeps it in its history:
#
#   1. a login and a cross-signing upload that the server asks the
#      password for wait for it on stdin, and their arguments hold no
#      password while they wait; given it, they succeed;
#   2. a password piped in logs in, and a wrong one is refused, so the
#      client sends what it read;
#   3. on a terminal the client asks for the password and does not echo
#      it (tests/cli/tty.py);
#   4. an old invocation that passes the password as an argument fails,
#      saying how to give it now, and logs nothing in.
#
# Run it from the repository's root on Linux; any arguments go to
# `zig build`. The stores go to a fresh directory under .zig-cache. It
# exits 1 when a check fails.
set -u
zig build "$@" || exit 1
dir=.zig-cache/cli-password
rm -rf "$dir"
mkdir -p "$dir"
zig-out/bin/matrix-fake > "$dir/fake.out" &
fake=$!
cli=
trap 'kill $fake $cli 2>/dev/null' EXIT
until grep -q listening "$dir/fake.out" 2>/dev/null; do sleep 0.1; done
url=$(sed -n 's/^listening on //p' "$dir/fake.out")
export MATRIX_PICKLE_KEY='alice key'
status=0

fail() {
    echo "!! $1"
    status=1
}

expect() {
    grep -q "$1" "$dir/last.out" || fail "expected \"$1\""
}

# Runs the client with "$@" and its stdin a fifo, which it waits on;
# checks that its arguments hold no password while it waits; then writes
# the password to the fifo and waits for the client to end.
waiting() {
    password=$1
    shift
    echo "\$ matrix $* < fifo"
    rm -f "$dir/stdin"
    mkfifo "$dir/stdin"
    # Open for reading and writing, so that the client's open of it for
    # reading does not wait for a writer.
    exec 3<> "$dir/stdin"
    zig-out/bin/matrix "$@" < "$dir/stdin" > "$dir/last.out" 2>&1 &
    cli=$!
    # The fork shows the shell's arguments until the client runs.
    until tr '\0' ' ' < "/proc/$cli/cmdline" 2>/dev/null | grep -q '^zig-out/bin/matrix '; do sleep 0.05; done
    args=$(tr '\0' ' ' < "/proc/$cli/cmdline")
    echo "/proc/$cli/cmdline while it waits: $args"
    case "$args" in
    *"$password"*) fail "the password is among the arguments" ;;
    esac
    printf '%s\n' "$password" >&3
    exec 3>&-
    wait "$cli"
    code=$?
    cli=
    cat "$dir/last.out"
    [ "$code" -eq 0 ] || echo "(exit $code)"
}

# Runs the client with "$@" and its output in last.out.
run() {
    echo "\$ matrix $*"
    zig-out/bin/matrix "$@" > "$dir/last.out" 2>&1
    code=$?
    cat "$dir/last.out"
    [ "$code" -eq 0 ] || echo "(exit $code)"
}

echo "== 1. a login and a cross-signing upload wait for the password on stdin"
waiting wonderland --store "$dir/alice.db" --homeserver "$url" login alice
expect 'logged in as @alice:fake.local'
curl -s -X POST "$url/_fake/require-password" > /dev/null
run --store "$dir/alice.db" cross-signing
[ "$code" -ne 0 ] || fail "the server asks for the password, and the upload went through without it"
waiting wonderland --store "$dir/alice.db" cross-signing --password
expect 'made the cross-signing keys of @alice:fake.local'

echo "== 2. a password piped in logs in, and a wrong one is refused"
echo "\$ printf 'builder\\n' | matrix login bob"
printf 'builder\n' | zig-out/bin/matrix --store "$dir/bob.db" --homeserver "$url" login bob > "$dir/last.out" 2>&1
cat "$dir/last.out"
expect 'logged in as @bob:fake.local'
echo "\$ printf 'wrong\\n' | matrix login bob"
printf 'wrong\n' | zig-out/bin/matrix --store "$dir/wrong.db" --homeserver "$url" login bob > "$dir/last.out" 2>&1
cat "$dir/last.out"
expect 'M_FORBIDDEN'

echo "== 3. on a terminal the password does not echo"
python3 -I tests/cli/tty.py singer zig-out/bin/matrix --store "$dir/carol.db" --homeserver "$url" login carol || fail "the terminal login failed or echoed the password"

echo "== 4. an old invocation with the password as an argument fails"
run --store "$dir/old.db" --homeserver "$url" login alice wonderland
[ "$code" -ne 0 ] || fail "a login took the password from its arguments"
expect 'takes no password among its arguments'
expect "printf '%s\\\\n' \"\$PASSWORD\" | zig-out/bin/matrix login USER"
run --store "$dir/old.db" --homeserver "$url" sync
expect 'NotLoggedIn'
run --store "$dir/alice.db" cross-signing wonderland
[ "$code" -ne 0 ] || fail "cross-signing took the password from its arguments"
expect 'cross-signing --password'

echo "(password exit $status)"
exit "$status"
