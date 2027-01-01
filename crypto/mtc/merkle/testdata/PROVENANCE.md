# MTC large-index test vectors

`large_inclusion_proofs.json` and `large_consistency_proofs.json` are unmodified public test data from the IETF PLANTS working group repository, revision `e41014c939a513f7a961d5f2336dea259951cb5d`, under `demo/`. They are not implementation code, production dependencies, or operational keys. Their upstream repository states that contributions are subject to BCP 78, BCP 79 and the IETF Trust Legal Provisions. See [upstream LICENSE.md](https://github.com/ietf-plants-wg/merkle-tree-certs/blob/e41014c939a513f7a961d5f2336dea259951cb5d/LICENSE.md) and [CONTRIBUTING.md](https://github.com/ietf-plants-wg/merkle-tree-certs/blob/e41014c939a513f7a961d5f2336dea259951cb5d/CONTRIBUTING.md). Appendix C.2 of MTC -09 cites the corresponding `.txt` files; the first line of each `.txt` file at the pinned revision points to the same-named `.json` as its machine-readable form.

| File | SHA-256 of copied bytes |
| --- | --- |
| `large_inclusion_proofs.json` | `19FFC377D123613DE6CFE3AD98C858DA7A0AF9ABBCD8E9BD69CFA9F225E542C4` |
| `large_consistency_proofs.json` | `7FCC6D9D0283ECF7D19E221049F477964DFBF048EF43601A640A8C5A62E47D9F` |

The test reads these files offline and skips the draft's general-purpose vectors above the MTC limit of `2^48-1` entries. No vector is modified to make the product pass.

## Checkpoint prefix comparisons

`prefix-vectors-r4.json` contains the 25 independent comparison vectors supplied by the author of the individual checkpoint continuity proposal. SHA-256 of the input file is `113bc7ad4285e6469d422ced69614d1cc079ed6395e799ab11047cf4f6b7b54c`. The embedded XML digest identifies the exact text. These are unsigned tree inputs only. They carry no authorizations, log attestations or archive receipts.
