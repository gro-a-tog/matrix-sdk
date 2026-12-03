#!/bin/sh
# Runs the benchmark: zui's matrix-sdk and matrix-rust-sdk, each against a
# fresh fake homeserver serving the bench world (500 rooms; 100 events of
# each in the first sync, 50,000 in all; 1,200 messages in !room0 to page
# back), ROUNDS times, alternating which side goes first. Run it from the
# repository's root:
#
#     bench/run.sh [ROUNDS] [OUT]
#
# ROUNDS is 5 unless given. OUT is a new directory under .verify/bench
# unless given. Each side's lines go to OUT/results.txt with its name and
# round in front; `uptime` goes before and after the rounds, and the
# rival's version beside them. bench/summarize.py prints the table.
set -eu
rounds=${1:-5}
out=${2:-.verify/bench/$(date +%Y%m%d-%H%M%S)}
mkdir -p "$out"
zig build bench
rival=bench/rival/target/release/rival
results="$out/results.txt"
: > "$results"
{
    echo "rounds: $rounds"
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
    zig-out/bench/matrix-fake --world bench > "$dir/fake.out" 2>&1 &
    fake=$!
    until grep -q listening "$dir/fake.out" 2>/dev/null; do sleep 0.1; done
    url=$(sed -n 's/^listening on //p' "$dir/fake.out")
    if [ "$side" = zig ]; then
        zig-out/bench/matrix-bench sync "$url" "$dir" > "$dir/sync.txt"
        zig-out/bench/matrix-bench open "$dir" > "$dir/open.txt"
    else
        "$rival" sync "$url" "$dir" > "$dir/sync.txt"
        "$rival" open "$dir" > "$dir/open.txt"
    fi
    kill "$fake"
    wait "$fake" 2>/dev/null || true
    sed "s/^/side=$side round=$round /" "$dir/sync.txt" "$dir/open.txt" >> "$results"
    # The stores are big, and only the numbers are evidence.
    rm -rf "$dir/rust" "$dir"/zig.db*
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
