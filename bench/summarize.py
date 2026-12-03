"""Prints the benchmark's table from a directory that bench/run.sh wrote:
for each measure, the median and the range over the rounds of the wall
time, the instructions and the resident memory, matrix-sdk beside
matrix-rust-sdk, and their ratio.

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
]


def read(path):
    values = defaultdict(lambda: defaultdict(list))
    for line in path.read_text().splitlines():
        words = line.split()
        fields = dict(w.split("=", 1) for w in words if "=" in w)
        measure = next(w for w in words if "=" not in w)
        side = fields["side"]
        for key in ("wall_ns", "instructions", "rss_kib", "hwm_kib"):
            values[(side, measure)][key].append(int(fields[key]))
    return values


def cell(xs, scale, unit, digits):
    median = statistics.median(xs) / scale
    return f"{median:.{digits}f} {unit} ({min(xs) / scale:.{digits}f}–{max(xs) / scale:.{digits}f})"


def main():
    out = Path(sys.argv[1])
    values = read(out / "results.txt")
    rounds = len(values[("zig", "initial_sync")]["wall_ns"])
    print((out / "machine.txt").read_text().strip())
    print()
    print(f"Median (min–max) of {rounds} rounds. Ratio: matrix-rust-sdk's median over ours.")
    print()
    print("| Measure | | matrix-sdk (Zig) | matrix-rust-sdk | Ratio |")
    print("|---|---|---|---|---|")
    for measure, title in MEASURES:
        zig = values[("zig", measure)]
        rust = values[("rust", measure)]
        for key, label, scale, unit, digits in (
            ("wall_ns", "time", 1e6, "ms", 1),
            ("instructions", "instructions", 1e6, "M", 1),
            ("rss_kib", "memory after", 1024, "MiB", 1),
        ):
            ratio = statistics.median(rust[key]) / statistics.median(zig[key])
            print(f"| {title} | {label} | {cell(zig[key], scale, unit, digits)} | {cell(rust[key], scale, unit, digits)} | {ratio:.2f}× |")
        title = ""
    print()
    zig_hwm = max(max(v["hwm_kib"]) for (s, m), v in values.items() if s == "zig" and m != "open_store")
    rust_hwm = max(max(v["hwm_kib"]) for (s, m), v in values.items() if s == "rust" and m != "open_store")
    print(f"Peak resident memory of the sync process: matrix-sdk {zig_hwm / 1024:.1f} MiB, matrix-rust-sdk {rust_hwm / 1024:.1f} MiB.")


main()
