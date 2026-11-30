#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
WhiteFox Analysis-Loop Extractor:
Parses `llvm-cov export` JSON and identifies the largest uncovered (`count == 0`)
line/branch frontier blocks per source file alongside source snippets so targeted
white-box trigger inputs and oracles can be synthesized to solve their predicates.
"""

import json
import os
import subprocess
import sys


def main() -> int:
    profdata = sys.argv[1] if len(sys.argv) > 1 else "/tmp/libnvme-profraw/merged.profdata"
    cov_dir = sys.argv[2] if len(sys.argv) > 2 else "/tmp/libnvme-cov-bins"
    target_files = set(sys.argv[3:]) if len(sys.argv) > 3 else {
        "fabrics.c", "tree.c", "mi.c", "mi-mctp.c", "json.c", "linux.c", "nbft.c"
    }

    bins = sorted(
        os.path.join(cov_dir, b)
        for b in os.listdir(cov_dir)
        if os.path.isfile(os.path.join(cov_dir, b))
    )
    if not bins:
        print("No coverage binaries found", file=sys.stderr)
        return 1

    cmd = ["llvm-cov", "export", bins[0]]
    for b in bins[1:]:
        cmd.extend(["-object", b])
    cmd.extend(["-instr-profile=" + profdata, "-ignore-filename-regex=fuzz/|ccan/|/tmp/"])

    raw = subprocess.check_output(cmd)
    data = json.loads(raw)

    for fentry in data["data"][0]["files"]:
        fname = fentry["filename"]
        base = os.path.basename(fname)
        if base not in target_files or not os.path.exists(fname):
            continue

        with open(fname, "r", errors="replace") as sf:
            src_lines = sf.readlines()

        # Build line execution map from segments
        segs = fentry.get("segments", [])
        line_cov = {}
        for i, seg in enumerate(segs):
            ln, col, cnt, has_cnt, is_entry = seg[:5]
            if not has_cnt:
                continue
            next_ln = segs[i + 1][0] if i + 1 < len(segs) else ln
            for l in range(ln, max(ln, next_ln) + 1):
                line_cov[l] = max(line_cov.get(l, 0), cnt)

        # Group contiguous 0-hit line spans >= 4 lines
        spans = []
        cur_start = None
        cur_end = None
        for l in sorted(line_cov.keys()):
            if line_cov[l] == 0:
                if cur_start is None:
                    cur_start = cur_end = l
                elif l <= cur_end + 2:
                    cur_end = l
                else:
                    if cur_end - cur_start + 1 >= 5:
                        spans.append((cur_start, cur_end))
                    cur_start = cur_end = l
            else:
                if cur_start is not None:
                    if cur_end - cur_start + 1 >= 5:
                        spans.append((cur_start, cur_end))
                    cur_start = cur_end = None
        if cur_start is not None and cur_end - cur_start + 1 >= 5:
            spans.append((cur_start, cur_end))

        spans.sort(key=lambda x: -(x[1] - x[0]))
        summary = fentry["summary"]
        b_pct = summary["branches"]["percent"]
        l_pct = summary["lines"]["percent"]
        print(f"=== {base}: lines={l_pct:.1f}% branches={b_pct:.1f}% (top uncovered spans) ===")
        for s, e in spans[:8]:
            hdr = src_lines[max(0, s - 2)].strip() if s - 2 < len(src_lines) else ""
            body = src_lines[s - 1].strip() if s - 1 < len(src_lines) else ""
            print(f"  L{s}-L{e} ({e - s + 1} lines): prev='{hdr}' -> '{body}'")

    return 0


if __name__ == "__main__":
    sys.exit(main())
