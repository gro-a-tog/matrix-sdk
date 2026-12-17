#!/bin/sh
# Runs the benchmark: zui's matrix-sdk and matrix-rust-sdk, each against a
# fresh fake homeserver serving the bench world (500 rooms; 100 events of
# each in the first sync, 50,000 in all; 1,200 messages in !room0 to page
# back), ROUNDS times, alternating which side goes first. Run it from the
# repository's root:
#
#     bench/run.sh [ROUNDS] [OUT] [WORLD]
#
# ROUNDS is 5 unless given. OUT is a new directory under .verify/bench
# unless given. WORLD is bench unless given; bench-e2ee runs the encryption
# benchmark instead, in the fake's world of 50 encrypted rooms (100 events
# of each in the first sync, 5,000 in all, and their room keys; 1,200 in
# !room0 to page back and decrypt; a crowd of 50 devices in !room1 to send
# 100 messages to); bench-trust runs the benchmark of trust, in that
# world with 20 writers in each room, whose 1,000 room keys come to the
# device, and with a cross-signing identity for each other user: the
# first sync, a backup of the room keys and its restore on a second
# device, and a verification by emoji between the two devices; and
# bench-rooms runs the benchmark of rooms, in a world of ten users with
# two devices each and a public room of 1,000 members: an encrypted room
# made for the ten and its first message, which shares the room's key
# with their twenty devices, and a join of the public room by its alias
# with the sync that brings it. Each side's lines go to OUT/results.txt
# with its name
# and round in front; `uptime` goes before and after the rounds, and the
# rival's version beside them. bench/summarize.py prints the table.
#
# In the bench world each side then measures, against the same fake, the
# push rules over the events of a first sync of its own, after alice's
# account data is set to the default rules in full, as Synapse sends them,
# so that both evaluate the same rules; and the media: a thumbnail of a
# picture from the server and 100 times from the cache, and 10 MiB from a
# file encrypted as it uploads and fetched, checked and decrypted into
# another file.
#
# Both sides run with end-to-end encryption on: the rival is built with
# matrix-sdk's e2e-encryption, and matrix-bench gives its client a pickle
# key.
#
# To measure against another checkout of olm, such as a branch, run this
# script in a worktree of this repository whose sibling `olm` is that
# checkout: build.zig.zon names olm by the path ../olm, and `zig build
# --fork` replaces only a dependency that has a hash.
set -eu
rounds=${1:-5}
out=${2:-.verify/bench/$(date +%Y%m%d-%H%M%S)}
world=${3:-bench}
case $world in
bench) sync=sync open=open ;;
bench-e2ee) sync=e2ee open=e2ee-open ;;
bench-trust) sync=trust open= ;;
bench-rooms) sync=rooms open= ;;
*) echo "unknown world $world" >&2; exit 2 ;;
esac
mkdir -p "$out"
# shellcheck disable=SC2086
zig build bench ${ZIG_BUILD_FLAGS:-}
rival=bench/rival/target/release/rival
zig-out/bench/matrix-bench push-defaults @alice:fake.local > "$out/push-rules.json"
results="$out/results.txt"
: > "$results"
{
    echo "rounds: $rounds"
    echo "world: $world"
    echo "uptime before: $(uptime)"
    echo "zig: $(zig version)"
    echo "rival: matrix-sdk $(sed -n '/^name = "matrix-sdk"$/{n;s/^version = "\(.*\)"$/\1/p;}' bench/rival/Cargo.lock)"
    echo "cpu: $(sed -n 's/^model name\s*: //p' /proc/cpuinfo | head -1), $(nproc) threads"
} > "$out/machine.txt"

run_side() {
    side=$1
    round=$2
    dir="$out/$side-$round"
    rm -rf "$dir"
    mkdir -p "$dir"
    zig-out/bench/matrix-fake --world "$world" > "$dir/fake.out" 2>&1 &
    fake=$!
    until grep -q listening "$dir/fake.out" 2>/dev/null; do sleep 0.1; done
    url=$(sed -n 's/^listening on //p' "$dir/fake.out")
    if [ "$side" = zig ]; then
        program=zig-out/bench/matrix-bench
    else
        program=$rival
    fi
    "$program" "$sync" "$url" "$dir" > "$dir/sync.txt"
    if [ -n "$open" ]; then
        "$program" "$open" "$dir" > "$dir/open.txt"
    else
        : > "$dir/open.txt"
    fi
    : > "$dir/push.txt"
    : > "$dir/media.txt"
    if [ "$world" = bench ]; then
        curl -sf -X PUT --data-binary @"$out/push-rules.json" \
            "$url/_fake/account-data?user=%40alice%3Afake.local&type=m.push_rules" > /dev/null
        "$program" push "$url" "$dir" > "$dir/push.txt"
        "$program" media "$url" "$dir" > "$dir/media.txt"
    fi
    kill "$fake"
    wait "$fake" 2>/dev/null || true
    sed "s/^/side=$side round=$round /" "$dir/sync.txt" "$dir/open.txt" "$dir/push.txt" "$dir/media.txt" >> "$results"
    # The stores and files are big, and only the numbers are evidence.
    rm -rf "$dir"/rust* "$dir"/zig.db* "$dir"/zig2.db* "$dir"/media.db* "$dir"/attachment.*
}

round=1
while [ "$round" -le "$rounds" ]; do
    if [ $((round % 2)) -eq 1 ]; then
        run_side zig "$round"
        run_side rust "$round"
    else
        run_side rust "$round"
        run_side zig "$round"
    fi
    echo "round $round done"
    round=$((round + 1))
done
echo "uptime after: $(uptime)" >> "$out/machine.txt"
python3 -I bench/summarize.py "$out"
