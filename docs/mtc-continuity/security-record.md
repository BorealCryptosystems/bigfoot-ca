# MTC reader storage

## Opening a store

Start with two empty, independent NoSQL domains and a locally approved instance pin. Establish first use independently before authorizing initialization. A missing record on an existing instance can mean loss of protected state. The size zero and empty root of a journal without a committed reference do not represent a signed checkpoint.

The table `bigfoot_mtc_generation_v1` contains exactly five fields. Its name does not select an encoding. Both domains use the single format marker `0x4d` in `format` and as the first byte of `security`. No other marker is supported. Check for `ErrGenerationFormat` with `errors.Is`. A foreign marker in either location prevents operation even with an approved bootstrap policy. Other structural, role or identity errors also prevent operation. There is no conversion, downgrade or fallback to empty state. Do not remove a failed store to force first use.

| Field | Configuration | Anchor |
| --- | --- | --- |
| `identity` | 32-byte pinned instance digest | Same |
| `role` | Byte 1 | Byte 2 |
| `format` | Byte 0x4d | Same |
| `policy` | Version (8), digest (32), exact policy payload | Version (8), digest (32) |
| `security` | Canonical protected record | Identical bytes after completion |

The operator approves the policy and the reader verifies its evidence before publication. A serialized record alone grants no authority. The policy version can increase independently of the storage format. The public `GenerationHeadsV1` export still uses 42 bytes per log and cannot reconstruct the protected state.

## Canonical protected record

Widths below are in bytes. Integers use unsigned big-endian encoding. Tree sizes fit in 48 bits even in an eight-byte field. A position is a size (8) followed by a SHA-256 root (32). A presence byte is 0 or 1. A variable section marked absent occupies zero bytes. A list contains exactly its stated number of items. No trailing bytes are permitted.

| Order | Fields |
| --- | --- |
| Header | Format (1), identity (32), policy version (8), policy digest (32) |
| Revocation | Mode (1, 1 for not required or 2 for CRL), CRL presence (1), CRL number (8), DER digest (32). Both CRL fields are zero when absent. A retained CRL floor can outlive a policy change. |
| Assurance | Validation mode (1, 1 for local or 2 for delegated), service SPKI digest (32, zero for local) |
| Journals | Count (2), then journals ordered by strictly increasing nonzero log number |
| Revoked serial ranges | Count (4), then each start (8) and exclusive end (9). The latter can represent 2^64. Ranges are nonempty, ordered, disjoint and coalesced. |

Each journal contains the following fields in order. Positions, pairs and scoped decisions nested under a journal inherit its log number and the enclosing instance identity.

1. Log number (2) and reference position H (40). A missing H uses size zero and the SHA-256 empty-tree root.
2. Reference attestation presence (1) and optional nonzero statement digest (32). No attestation is possible without H.
3. Incomplete flag (1), PMax presence (1) and optional PMax position (40). PMax is the greatest prefix used beyond H during this conflict.
4. Pending pair count (2) followed by pairs in observation order. The first recorded pair stays first. If a first witness cannot fit, the incomplete flag can stand alone.
5. Resolution count (2) followed by protected resolutions in decision order.

A **pair** contains two positions (40 each), the two corresponding statement digests (32 each), the derived prefix root (32), witness node count (1, at most 96) and that many SHA-256 hashes (32 each). A zero statement digest represents unavailable identity and cannot authorize exact replay. For equal sizes, the second size field is zero, the two original roots differ, and the derived root and node count are zero. For unequal sizes the smaller position is first. The witness must reproduce the derived prefix at the smaller size and the root of the larger position. The derived prefix differs from the first root.

A **resolution** contains the recovery position R (40), independent decision digest (32), scope presence (1), optional scope (81), resolved pair count (2) and at least one resolved pair. The scope contains the rejected position (40), permitted relation bit mask (1, equality 1, prefix 2, extension 4), inclusive cutoff in positive Unix seconds (8) and the independently approved Ed25519 archive public key (32). A scope cannot be inferred from a prior resolution or a log signature.

## Capacity and failure handling

Each security value is bounded by 4 MiB (4,194,304 bytes). The fixed cost is 154 bytes including the journal and range counters. Each range costs 17 bytes. A journal costs 49 bytes before optional data. With the continuity profile, budget at least 258 bytes per permitted or retained journal, covering the basic journal, one 32-byte reference digest and one 177-byte pair. Reserve all permitted revocation ranges. Add 32 bytes per witness node, 177 bytes per additional pair before its witness, and 40 bytes for each PMax. Each resolution costs 75 bytes plus its optional scope and resolved pairs. A retained resolution is additional to the reserve for the next incident. Inspection checks the actual bounded layout before applying a new policy budget, so a policy may coalesce ranges without making the old record unreadable.

At saturation, a new conflict can set the reserved incomplete flag while preserving earlier evidence and obligations. That journal cannot authorize the certificate exception or ordinary recovery. If a write is uncertain, withhold use and inspect both domains. The anchor commits first. An interrupted publication permits only explicit completion of the exact anchored decision through the existing administrative process. Never infer a successful decision from a failed readback. Concurrent changes can invalidate a prepared decision even without moving H.

Protect the two domains independently against restoration. Rolling both back to the same earlier valid state requires an independent external reference to detect. The reader cannot provide that guarantee from the pair alone.
