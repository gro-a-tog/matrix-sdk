#!/bin/sh
# Shows that the command-line client keeps the passphrase and the recovery
# key of secret storage out of its arguments, where any process on the
# machine reads them in /proc/PID/cmdline and the shell keeps them in its
# history, as tests/cli/password.sh shows for the password:
#
#   1. `secrets enable --passphrase` and `secrets open` wait for their
#      secret on stdin, and their arguments hold none of it while they
#      wait; given it, they succeed;
#   2. a passphrase and a recovery key piped in open secret storage, and a
#      wrong recovery key is refused, so the client uses what it read;
#   3. on a terminal the client asks for the recovery key and does not
#      echo it (tests/cli/tty.py);
#   4. each old invocation that passes a secret as an argument fails,
#      saying how to give it now, and opens or makes nothing.
#
# A passphrase costs 500,000 rounds of PBKDF2, some 9 seconds in a debug
# build, so the script uses it twice. Run it from the repository's root on
# Linux; any arguments go to `zig build`. The stores go to a fresh
# directory under .zig-cache. It exits 1 when a check fails.
set -u
zig build "$@" || exit 1
dir=.zig-cache/cli-secrets
rm -rf "$dir"
mkdir -p "$dir"
zig-out/bin/matrix-fake > "$dir/fake.out" &
fake=$!
cli=
trap 'kill $fake $cli 2>/dev/null' EXIT
until grep -q listening "$dir/fake.out" 2>/dev/null; do sleep 0.1; done
url=$(sed -n 's/^listening on //p' "$dir/fake.out")
export MATRIX_PICKLE_KEY='alice key'
passphrase='correct horse battery'
status=0

fail() {
    echo "!! $1"
    status=1
}

expect() {
    grep -q "$1" "$dir/last.out" || fail "expected \"$1\""
}

refuse() {
    grep -q "$1" "$dir/last.out" && fail "did not expect \"$1\""
}

# Runs the client with "$@" and its stdin a fifo, which it waits on;
# checks that its arguments hold none of the secret while it waits; then
# writes the secret to the fifo and waits for the client to end. A client
# that ends before it waits fails the check.
waiting() {
    secret=$1
    shift
    echo "\$ matrix $* < fifo"
    rm -f "$dir/stdin"
    mkfifo "$dir/stdin"
    # Open for reading and writing, so that the client's open of it for
    # reading does not wait for a writer.
    exec 3<> "$dir/stdin"
    zig-out/bin/matrix "$@" < "$dir/stdin" > "$dir/last.out" 2>&1 &
    cli=$!
    # The fork shows the shell's arguments until the client runs; a
    # client that has ended shows none.
    tries=0
    until tr '\0' ' ' < "/proc/$cli/cmdline" 2>/dev/null | grep -q '^zig-out/bin/matrix '; do
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || break
        sleep 0.05
    done
    # Give a client that would not wait the time to end.
    sleep 0.5
    args=$(tr '\0' ' ' < "/proc/$cli/cmdline" 2>/dev/null)
    echo "/proc/$cli/cmdline while it waits: $args"
    case "$args" in
    '') fail "the client did not wait for the secret on stdin" ;;
    *"$secret"*) fail "the secret is among the arguments" ;;
    esac
    printf '%s\n' "$secret" >&3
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

# Logs in a new device of alice's with the store $1.
device() {
    printf 'wonderland\n' | zig-out/bin/matrix --store "$dir/$1.db" --homeserver "$url" login alice > "$dir/last.out" 2>&1
    expect 'logged in as @alice:fake.local'
}

echo "== 1. secrets enable --passphrase and secrets open wait for the secret on stdin"
device first
run --store "$dir/first.db" cross-signing
expect 'made the cross-signing keys'
waiting "$passphrase" --store "$dir/first.db" secrets enable --passphrase
expect 'recovery key: '
key=$(sed -n 's/^recovery key: //p' "$dir/last.out")
[ -n "$key" ] || fail "secrets enable printed no recovery key"
device second
waiting "$key" --store "$dir/second.db" secrets open
expect 'opened secret storage'

echo "== 2. a passphrase and a recovery key piped in open secret storage, and a wrong key is refused"
device third
echo "\$ printf '%s\\n' \"\$PASSPHRASE\" | matrix secrets open --passphrase"
printf '%s\n' "$passphrase" | zig-out/bin/matrix --store "$dir/third.db" secrets open --passphrase > "$dir/last.out" 2>&1
cat "$dir/last.out"
expect 'opened secret storage'
device fourth
echo "\$ printf '%s\\n' \"\$RECOVERY_KEY\" | matrix secrets open"
printf '%s\n' "$key" | zig-out/bin/matrix --store "$dir/fourth.db" secrets open > "$dir/last.out" 2>&1
cat "$dir/last.out"
expect 'opened secret storage'
device fifth
echo "\$ printf 'EsTc 1234\\n' | matrix secrets open"
printf 'EsTc 1234\n' | zig-out/bin/matrix --store "$dir/fifth.db" secrets open > "$dir/last.out" 2>&1
cat "$dir/last.out"
expect 'WrongRecoveryKey'
refuse 'opened secret storage'

echo "== 3. on a terminal the recovery key does not echo"
device sixth
python3 -I tests/cli/tty.py --prompt 'recovery key: ' --expect 'opened secret storage' "$key" \
    zig-out/bin/matrix --store "$dir/sixth.db" secrets open || fail "the terminal open failed or echoed the recovery key"

echo "== 4. each old invocation with a secret as an argument fails"
device old
run --store "$dir/old.db" secrets enable "$passphrase"
[ "$code" -ne 0 ] || fail "secrets enable took the passphrase from its arguments"
expect 'secrets enable takes no passphrase among its arguments'
expect "printf '%s\\\\n' \"\$PASSPHRASE\" | zig-out/bin/matrix secrets enable --passphrase"
refuse 'recovery key: '
run --store "$dir/old.db" secrets open "$key"
[ "$code" -ne 0 ] || fail "secrets open took the recovery key from its arguments"
expect 'secrets open takes no recovery key among its arguments'
expect "printf '%s\\\\n' \"\$RECOVERY_KEY\" | zig-out/bin/matrix secrets open\$"
refuse 'opened secret storage'
run --store "$dir/old.db" secrets open --passphrase "$passphrase"
[ "$code" -ne 0 ] || fail "secrets open took the passphrase from its arguments"
expect 'secrets open takes no passphrase among its arguments'
expect "printf '%s\\\\n' \"\$PASSPHRASE\" | zig-out/bin/matrix secrets open --passphrase"
refuse 'opened secret storage'

echo "(secrets exit $status)"
exit "$status"
