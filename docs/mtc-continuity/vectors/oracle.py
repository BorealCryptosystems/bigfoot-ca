# Copyright 2026 BorealCryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Independent RFC 9162 tree and experimental partition wire vectors.

Run with Python 3.10 or later. Does not import the distribution or Go code.
The leaves are synthetic uint64 indices, never certificate log entries.
"""

import argparse
import functools
import hashlib
import json
import struct
from pathlib import Path


INITIAL = 500_000
N = 5_500_000
PER_YEAR = 105_120
BLOCK = 1_024
A = 512 * BLOCK
B = A + 512
POSITIONS = [INITIAL + i * (N - INITIAL) // PER_YEAR for i in range(PER_YEAR + 1)]
MARKS = [v for v in POSITIONS if A <= v < B]
MASK = sum(1 << (v - A) for v in MARKS).to_bytes(64, "little")


def digest(data):
    return hashlib.sha256(data).digest()


def leaf(index):
    return digest(b"\x00" + struct.pack(">Q", index))


def parent(left, right):
    return digest(b"\x01" + left + right)


def subtree(lo, hi):
    # RFC 9162 §2.1.1, splitting by length rather than absolute alignment.
    if lo == hi:
        return digest(b"")
    if lo + 1 == hi:
        return leaf(lo)
    cut = lo + (1 << ((hi - lo - 1).bit_length() - 1))
    return parent(root(lo, cut), root(cut, hi))


cached = functools.cache(subtree)


def root(lo, hi):
    # Cache only requested regions and the coarse tree, not five million leaves.
    if hi - lo >= 4_096 or A <= lo < B or lo >= POSITIONS[-13]:
        return cached(lo, hi)
    return subtree(lo, hi)


def pivot(lo, hi):
    # Midpoint of the smallest perfect subtree covering both outer leaves.
    half = 1 << ((lo ^ (hi - 1)).bit_length() - 1)
    return lo // half * half + half


def perfect(lo, hi):
    return (hi - lo) & (hi - lo - 1) == 0 and lo % (hi - lo) == 0


def nodes(lo, hi):
    if lo == hi:
        return
    if perfect(lo, hi):
        yield root(lo, hi)
        return
    cut = pivot(lo, hi)
    yield from nodes(lo, cut)
    yield from nodes(cut, hi)


def count(lo, hi):
    if lo == hi:
        return 0
    if perfect(lo, hi):
        return 1
    mid = pivot(lo, hi)
    return (mid - lo).bit_count() + (hi - mid).bit_count()


def partition(cuts):
    hashes = []
    for x, y in zip(cuts, cuts[1:]):
        interval = list(nodes(x, y))
        if len(interval) != count(x, y):
            raise ValueError("geometry mismatch")
        hashes.extend(interval)
    return (struct.pack(">BH", 1, len(cuts))
            + b"".join(x.to_bytes(6, "big") for x in cuts)
            + struct.pack(">H", len(hashes)) + b"".join(hashes))


def obj(kind, cuts=None, available=True):
    indexed = available and kind != 1
    block = 0 if kind == 1 else BLOCK
    return (b"LDPO0003" + b"\x01" * 32 + bytes([kind]) + block.to_bytes(6, "big")
            + bytes([int(indexed)]) + (MASK if indexed else bytes(64))
            + (partition(cuts) if cuts else b""))


def encoded(cuts):
    return sum(count(x, y) for x, y in zip(cuts, cuts[1:])) * 32


def model():
    # Only node/cut and bitmap sizes. No HTTP headers or certificate material.
    sizes = [32 * count(a, b) for a, b in zip(POSITIONS, POSITIONS[1:])]
    blocks = range((INITIAL + 511) // 512, N // 512)
    indices = {b: [512 * b] for b in blocks}
    for n in POSITIONS:
        if n // 512 in indices and n % 512:
            indices[n // 512].append(n)
    compact = universal = prefix = 0
    wire_compact = wire_universal = 0
    for b, cuts in indices.items():
        end = 512 * (b + 1)
        cuts.append(end)
        common = 64 + count(end, N) * 32
        compact += common + encoded(cuts)
        universal += common + 512 * 32
        # Framing adds the object fields excluding the mask already
        # counted above, the partition fields and every cut including 0,N.
        wire_compact += 48 + 5 + 6 * (len(cuts) + 2)
        wire_universal += 48 + 5 + 6 * (513 + 2)
        prefix += count(0, b * 512) * 32
    return {
        "intervals": len(sizes),
        "interval_nodes_mean_bytes": sum(sizes) / len(sizes),
        "window_mean_bytes": {
            k: window_model(sizes, k) for k in (4, 12, 288)
        },
        "bitmap_growth_bytes": (N - INITIAL) // 8,
        "full_blocks": len(blocks),
        "compact_mean_bytes": compact / len(blocks),
        "universal_mean_bytes": universal / len(blocks),
        "prefix_mean_bytes": prefix / len(blocks),
        "wire_compact_mean_bytes": (compact + prefix + wire_compact) / len(blocks),
        "wire_universal_mean_bytes": (universal + prefix + wire_universal) / len(blocks),
    }


def window_model(sizes, k):
    windows = len(sizes) - k + 1
    nodes = sum(sum(sizes[i:i + k]) for i in range(windows))
    prefixes = sum(POSITIONS[i].bit_count() * 32 for i in range(windows))
    return {
        "model_8_byte_starts": nodes / windows + k * 8,
        "prefix": prefixes / windows,
        "encoded_partition": (nodes + prefixes) / windows + 5 + 6 * (k + 2),
    }


def annex():
    a, b, c, d, e = [digest(bytes([0, x])) for x in b"ABCDE"]
    ab = parent(a, b)
    return {
        "H3": parent(ab, c).hex(),
        "N5": parent(parent(ab, parent(c, d)), e).hex(),
        "proof": [x.hex() for x in (c, d, ab, e)],
    }


def outputs():
    compact = [0, A, *MARKS, B, N]
    universal = [0, *range(A, B + 1), N]
    files = {
        "descriptor.bin": obj(2),
        "compact.bin": obj(3, compact),
        "universal.bin": obj(4, universal),
        "unavailable.bin": obj(2, available=False),
        "fallback.bin": obj(4, universal, available=False),
        "window.bin": obj(1, [0, *POSITIONS[-13:]]),
        "short.bin": partition([0, *POSITIONS[-5:]]),
    }
    # A partial index still reports enough starts for both cohorts.
    # One omitted mark makes the compact cuts visibly different.
    partial_mask = (int.from_bytes(MASK, "little") & ~(1 << (MARKS[0] - A))).to_bytes(64, "little")
    partial = obj(3, [0, A, *MARKS[1:], B, N])
    files["partial.bin"] = partial[:47] + bytes([2]) + partial_mask + partial[112:]
    files["partial-descriptor.bin"] = files["descriptor.bin"][:47] + bytes([2]) + partial_mask
    files["partial-different.bin"] = files["compact.bin"][:47] + bytes([2]) + files["compact.bin"][48:]
    files["status-bad.bin"] = partial[:47] + bytes([3]) + partial[48:]
    files["mask-short.bin"] = files["descriptor.bin"][:-1]
    for kind in ("compact", "universal"):
        altered = bytearray(files[kind + ".bin"])
        altered[-32] ^= 1
        files[kind + "-bad.bin"] = bytes(altered)
    report = {
        "annex": annex(),
        "roots": {v: root(0, v).hex() for v in (A, 524_400, 524_401, N)},
        "positions": MARKS,
        "bitmap": MASK.hex(),
        "compact_nodes": encoded(compact[1:-1]) // 32,
        "suffix_nodes": count(B, N),
        "model": model(),
        "wire": {k: {"size": len(v), "sha256": digest(v).hex()} for k, v in files.items()},
    }
    files["results.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace the vector files")
    args = parser.parse_args()
    for name, data in outputs().items():
        path = Path(__file__).with_name(name)
        if args.write:
            path.write_bytes(data)
        elif path.read_bytes() != data:
            raise SystemExit(f"mismatch: {name}")
        print(name, len(data), digest(data).hex())
