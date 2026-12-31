# Test vectors for Merkle continuity

Run `python3 -B docs/mtc-continuity/vectors/oracle.py` from the repository
root with Python 3.10 or later. The program recomputes every file, checks
byte equality and prints its SHA-256 digest. Only `--write` replaces fixtures.
It uses only the Python standard library. It splits ranges at binary tree
pivots, independently of the greedy aligned walk in Go.

These inputs exercise the [wire format](../wire-v3.md). Each leaf contains
an unsigned 64-bit big-endian index. They are synthetic Merkle data and do
not represent certificates. The snapshot field contains 32 bytes of 0x01.
The separate five-leaf example uses A, B, C, D, E. See `results.json` for
the expected roots, proof, bitmap and file digests.

## Block 1024

The interval is [524288,524800) and the target is 5500000. Of 512 distinct
starting sizes, 11 use the compact object and 501 use the universal one.
When the descriptor reports the index unavailable, all 512 use the universal
object with the zero mask. This is the role of `fallback.bin`. An invalid
proof never triggers that choice. In each `-bad.bin` the first byte of
the last suffix hash has its low bit inverted.

| Bytes per archive object | Compact | Universal |
|---|---:|---:|
| Bitmap | 64 | 64 |
| Interior nodes | 1888 | 16384 |
| Direct suffix | 704 | 704 |
| Common prefix | 32 | 32 |
| Object header excluding bitmap | 48 | 48 |
| Partition version and counts | 5 | 5 |
| Six-byte cuts | 90 | 3090 |
| Encoded | 2831 | 20327 |

The separate descriptor is 112 bytes. The last four transitions are in
`short.bin` as a 969-byte partition. The twelve-transition `window.bin`
includes its header and occupies 2537 bytes. These counts exclude HTTP,
certificate proofs, signatures, landmarks and transport overhead.

## Annual geometry

The model starts at 500000 and adds floor(i × 5000000 / 105120) for each
selection i from 0 through 105120. A dense bitmap grows by 625000 bytes.
Interval hashes alone average 176.52 bytes. For complete windows the two
accounting conventions differ. The estimate uses eight bytes per starting
size and a known target. The encoding includes versions, counts, all six-byte
cuts, the target and the prefix. The 288-transition row is a size projection
only. This wire profile defines only four and twelve transitions.

| Mean bytes | Estimate excluding prefix | Prefix | Encoded partition |
|---|---:|---:|---:|
| Four transitions | 738.08 | 357.05 | 1104.12 |
| Twelve transitions | 2214.23 | 357.04 | 2564.27 |
| 288 transitions | 53141.30 | 356.91 | 52939.22 |

Across 9765 full blocks, the bitmap, interior and direct suffix average
2463.90 bytes for compact and 16947.79 for universal. The common prefix
adds 213.07 on average. With framing, the respective mean object sizes
are 2818.44 and 20303.86 bytes. These are deterministic sizes, not traffic
measurements, guarantees or storage limits.

## Partial index and shape checks

The verified partial descriptor and compact object omit the mark at 524305.
The object `partial-different.bin` instead has the complete mask and a
valid target. A reader expecting the partial descriptor rejects this
mismatch. `mask-short.bin` truncates the descriptor by one byte and
`status-bad.bin` uses status three.

A complete prefix has at most 48 perfect nodes. Inserting one cut splits
at most one such node. Its height is at most 47, and each binary split
adds one node. This bounds a twelve-transition window by 612 hashes and
19785 bytes including 14 cuts, five bytes of partition framing and the
112-byte header. An archive with a direct connection uses at most 515
cuts, including zero and the target. A numeric landmark would add a cut
for the two-part suffix. For any retention floor the direct connection
needs at most 48 prefix, 512 interior and 96 suffix hashes. The same bound
holds for a compact interior because every node covers at least one leaf.
