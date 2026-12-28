#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Counts what the logs of test/kills.sh say, and draws every kill.

    kills.py OUT.svg "One server=results/kills/one-server" "Two servers=..."

Each argument after the first is a title and a directory of logs. A kill is one
square, in the order of the logs, a hundred to a row. It exits with 1 when a
kill or a connection failed.
"""
import pathlib
import re
import sys

STEPS = [(1, "#84b9f3", "under 1 s"), (2, "#338ced", "1 to 2 s"), (4, "#1b64be", "2 to 4 s"), (1e9, "#0e3d7e", "4 s or more")]
FAILED = "#dc3c3d"
KILL = re.compile(r"^  (ok  |FAIL)  kill \d+: .*?(?:longest wait ([\d.]+) s)?\s*$")
TALK = re.compile(r"^  (?:ok  |FAIL)  \w+: (\d+) answers, (\d+) broken")
NUMBERS = re.compile(r"^  ok    and each of its (\d+) numbers had its own answer")


def read(directory):
    kills, answers, bad, rounds = [], 0, 0, 0
    order = lambda path: [int(n) for n in re.findall(r"\d+", path.stem)]
    for path in sorted(pathlib.Path(directory).glob("*.log"), key=order):
        rounds += 1
        for line in path.read_text(encoding="utf8", errors="replace").splitlines():
            if is_kill := KILL.match(line):
                kills.append(float(is_kill[2]) if is_kill[1] == "ok  " and is_kill[2] else None)
            elif line.startswith("  FAIL"):
                bad += 1
            if is_talk := TALK.match(line) or NUMBERS.match(line):
                answers += int(is_talk[1])
    return kills, answers, bad, rounds


def share(waits, part):
    return sorted(waits)[min(len(waits) - 1, int(len(waits) * part))]


def main(out, *parts):
    size, step, left, y = 6, 8, 24, 92
    body, everything, failed = [], [], 0
    for part in parts:
        title, _, directory = part.partition("=")
        kills, answers, bad, rounds = read(directory)
        waits = [wait for wait in kills if wait is not None]
        broken = len(kills) - len(waits)
        failed += broken + bad
        everything += kills
        says = (f"{len(kills):,} kills in {rounds} rounds, {broken} failed. Wait: median {share(waits, .5):.2f} s, "
                f"95 in 100 under {share(waits, .95):.2f} s, longest {max(waits):.2f} s. {answers:,} answers checked.")
        print(f"{title}: {says}" + (f" {bad} OTHER FAILURES" if bad else ""))
        body.append(f'<text x="{left}" y="{y}" class="b">{title}</text><text x="{left}" y="{y + 17}" class="s">{says}</text>')
        y += 28
        for at, wait in enumerate(kills):
            color = FAILED if wait is None else next(color for limit, color, _ in STEPS if wait < limit)
            body.append(f'<path fill="{color}" d="M{left + at % 100 * step} {y + at // 100 * step}h{size}v{size}h-{size}z"/>')
        y += (len(kills) + 99) // 100 * step + 34
    keys, x = [], left
    for low, (limit, color, name) in zip([0, *(limit for limit, _, _ in STEPS)], STEPS):
        name += f": {sum(wait is not None and low <= wait < limit for wait in everything):,}"
        keys.append(f'<path fill="{color}" d="M{x} 50h10v10h-10z"/><text x="{x + 15}" y="59" class="s">{name}</text>')
        x += 150
    keys.append(f'<path fill="{FAILED}" d="M{x} 50h10v10h-10z"/><text x="{x + 15}" y="59" class="s">failed: {sum(w is None for w in everything):,}</text>')
    pathlib.Path(out).write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 848 {y}" width="848" height="{y}" role="img">'
        f"<title>{len(everything):,} kills, each a square</title>"
        "<style>text{font:13px system-ui,sans-serif;fill:#191919}.b{font-weight:600}.s{font-size:12px;fill:#666}.t{font-size:17px;font-weight:600}</style>"
        f'<path fill="#fff" d="M0 0h848v{y}H0z"/>'
        f'<text x="{left}" y="32" class="t">Every kill, by the longest any client waited for an answer</text>'
        + "".join(keys + body) + "</svg>\n", encoding="utf8", newline="\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
