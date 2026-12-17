"""Prints the benchmark's table from a directory that bench/run.sh wrote:
for each measure, the median and the range over the rounds of the wall
time, the instructions and the resident memory, matrix-sdk beside
matrix-rust-sdk, and their ratio. The measures are those of the world
that machine.txt names.

    python3 -I bench/summarize.py OUT
"""

import statistics
import sys
from collections import defaultdict
from pathlib import Path

MEASURES = [
    ("initial_sync", "initial sync, 500 rooms, 50,000 events"),
    ("incremental_sync", "incremental sync, 20 events"),
    ("paginate_back", "paging back 1,000 events"),
    ("open_store", "opening from the store"),
    ("push_evaluate", "push rules over the first sync's 50,000 events"),
    ("thumbnail_first", "a thumbnail of 32 KiB from the server"),
    ("thumbnail_cached_100", "the same thumbnail 100 times from the cache"),
    ("upload_encrypted_10mib", "10 MiB encrypted as it uploads"),
    ("download_encrypted_10mib", "10 MiB fetched, checked and decrypted"),
]

# The measures of the sync process, whose peak memory the table ends with.
SYNC_MEASURES = {
    "initial_sync",
    "incremental_sync",
    "paginate_back",
    "decrypt_back",
    "send_100",
    "backup",
    "restore",
    "verification",
    "create_room_send",
    "join_1000",
}

MEASURES_E2EE = [
    ("initial_sync", "initial sync, 50 encrypted rooms, 5,000 events, 100 room keys"),
    ("decrypt_back", "paging back and decrypting 1,000 events"),
    ("send_100", "sending 100 messages to 50 devices, key sharing included"),
    ("open_store", "opening from the store"),
]


MEASURES_TRUST = [
    ("initial_sync", "first sync, 50 encrypted rooms, 5,000 events, 1,000 room keys, 25 cross-signed users"),
    ("backup", "backing up 1,000 room keys, secret storage included"),
    ("restore", "restoring 1,000 room keys with the recovery key"),
    ("verification", "a verification by emoji, from request to done"),
]

MEASURES_ROOMS = [
    ("create_room_send", "an encrypted room for 10 users and its first message, its key to their 20 devices"),
    ("join_1000", "joining a room of 1,000 members by its alias, with the sync that brings it"),
]


def read(path):
    values = defaultdict(lambda: defaultdict(list))
    for line in path.read_text().splitlines():
        words = line.split()
        fields = dict(w.split("=", 1) for w in words if "=" in w)
        measure = next(w for w in words if "=" not in w)
        side = fields["side"]
        # A line of counts that is no measure, such as the to-device
        # messages a side sent.
        if "wall_ns" not in fields:
            values[(side, measure)]["count"].append(int(fields["count"]))
            continue
        for key in ("wall_ns", "instructions", "rss_kib", "hwm_kib"):
            values[(side, measure)][key].append(int(fields[key]))
    return values


def cell(xs, scale, unit, digits):
    median = statistics.median(xs) / scale
    # A small number keeps three digits, so that it reads as more than zero.
    if median < 1:
        digits = 3
    return f"{median:.{digits}f} {unit} ({min(xs) / scale:.{digits}f}–{max(xs) / scale:.{digits}f})"


def main():
    out = Path(sys.argv[1])
    machine = (out / "machine.txt").read_text()
    if "world: bench-e2ee" in machine:
        measures = MEASURES_E2EE
    elif "world: bench-trust" in machine:
        measures = MEASURES_TRUST
    elif "world: bench-rooms" in machine:
        measures = MEASURES_ROOMS
    else:
        measures = MEASURES
    values = read(out / "results.txt")
    rounds = len(values[("zig", measures[0][0])]["wall_ns"])
    print((out / "machine.txt").read_text().strip())
    print()
    print(f"Median (min–max) of {rounds} rounds. Ratio: matrix-rust-sdk's median over ours.")
    print()
    print("| Measure | | matrix-sdk (Zig) | matrix-rust-sdk | Ratio |")
    print("|---|---|---|---|---|")
    for measure, title in measures:
        zig = values[("zig", measure)]
        rust = values[("rust", measure)]
        if not zig["wall_ns"] or not rust["wall_ns"]:
            continue
        for key, label, scale, unit, digits in (
            ("wall_ns", "time", 1e6, "ms", 1),
            ("instructions", "instructions", 1e6, "M", 1),
            ("rss_kib", "memory after", 1024, "MiB", 1),
        ):
            ratio = statistics.median(rust[key]) / statistics.median(zig[key])
            print(f"| {title} | {label} | {cell(zig[key], scale, unit, digits)} | {cell(rust[key], scale, unit, digits)} | {ratio:.2f}× |")
        title = ""
    print()
    zig_hwm = max(max(v["hwm_kib"]) for (s, m), v in values.items() if s == "zig" and v["hwm_kib"] and m in SYNC_MEASURES)
    rust_hwm = max(max(v["hwm_kib"]) for (s, m), v in values.items() if s == "rust" and v["hwm_kib"] and m in SYNC_MEASURES)
    print(f"Peak resident memory of the sync process: matrix-sdk {zig_hwm / 1024:.1f} MiB, matrix-rust-sdk {rust_hwm / 1024:.1f} MiB.")
    for (side, measure), v in sorted(values.items()):
        if "count" in v:
            print(f"{measure} of {side}, the counts over the rounds: {sorted(set(v['count']))}.")


main()
