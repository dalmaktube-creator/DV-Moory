#!/usr/bin/env python3
"""Bounded update-log writer and pruner for Moory updates.

Hard caps, so update logs can never grow without limit on the
operator's server: each log file is capped while it is written
(excess output is drained and discarded, never back-pressuring the
update), and pruning keeps only the newest few files under a total
size cap, deleting older ones automatically.
"""
import argparse
import os
import re
import sys
from pathlib import Path

MAX_FILE_BYTES = 1024 * 1024          # 1 MiB per update log
MAX_FILES = 5                          # newest update logs kept
MAX_TOTAL_BYTES = 5 * 1024 * 1024      # 5 MiB for all update logs
TRUNCATED = b"\n[update log truncated at size cap]\n"
NAME_RE = re.compile(r"^update-\d{8}T\d{6}Z-\d+\.log$")


def cap_write(path: Path, max_bytes: int = MAX_FILE_BYTES) -> int:
    """Copy stdin to *path*, writing at most *max_bytes* in total."""
    if max_bytes <= len(TRUNCATED):
        raise ValueError("max_bytes too small")
    written = 0
    truncated = False
    # O_NOFOLLOW: never write through a planted symlink.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        while True:
            chunk = sys.stdin.buffer.read(65536)
            if not chunk:
                break
            room = max_bytes - len(TRUNCATED) - written
            if room > 0:
                piece = chunk[:room]
                out.write(piece)
                written += len(piece)
                if len(piece) < len(chunk):
                    truncated = True
            else:
                truncated = True
            out.flush()
        if truncated:
            out.write(TRUNCATED)
    return 0


def prune(directory: Path, max_files: int = MAX_FILES,
          max_total: int = MAX_TOTAL_BYTES) -> int:
    """Keep the newest logs within count and total-size caps."""
    if not directory.is_dir() or directory.is_symlink():
        return 0
    entries = []
    for child in directory.iterdir():
        if not NAME_RE.match(child.name) or child.is_symlink():
            continue
        try:
            stat = child.stat()
        except OSError:
            continue
        if not child.is_file():
            continue
        entries.append((stat.st_mtime, child.name, stat.st_size, child))
    entries.sort(reverse=True)  # newest first
    kept = 0
    total = 0
    for _mtime, _name, size, child in entries:
        if kept < max_files and total + size <= max_total:
            kept += 1
            total += size
            continue
        try:
            child.unlink()
        except OSError:
            pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    write = sub.add_parser("cap-write")
    write.add_argument("path")
    write.add_argument("--max-bytes", type=int, default=MAX_FILE_BYTES)
    prune_cmd = sub.add_parser("prune")
    prune_cmd.add_argument("directory")
    prune_cmd.add_argument("--max-files", type=int, default=MAX_FILES)
    prune_cmd.add_argument("--max-total-bytes", type=int,
                           default=MAX_TOTAL_BYTES)
    args = parser.parse_args()
    if args.command == "cap-write":
        return cap_write(Path(args.path), args.max_bytes)
    return prune(Path(args.directory), args.max_files, args.max_total_bytes)


if __name__ == "__main__":
    raise SystemExit(main())
