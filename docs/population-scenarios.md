# Verify certificate population policies

Run these integration tests from the repository root with the Go toolchain
specified by this checkout. Each test creates a fresh authority, signing
keys, registry and publication scope in temporary storage. The tests use
loopback or in-process connections. They do not need a running CA, an
administrator credential or a change to the system clock. The 300-second
limit supervises each command. Check for a PASS on the named test in every
run. The fingerprints and identifiers change with each fixture.

## Timed migration

```sh
go test -count=1 -v -timeout 300s -run '^TestRoutedPopulationSchedule$' ./certificates/ca
```

The test advances an isolated clock. It verifies the actual signed leaf,
issuer, receipt and expiry. All boundaries are UTC and each day is 86,400
seconds. The migrating group starts with ECDSA P-256 leaves under G1.

| Instant | Expected result |
| --- | --- |
| 2028-01-01 | New ML-DSA-65 key under G2, 365 days |
| 2028-06-30 at 23:59:59 | Renewal under G1, 90 days. Rekey refused |
| 2028-07-01 | Renewal preserving the ECDSA key under G2, 60 days. Rekey to ML-DSA-65 under G2, 180 days |
| 2028-12-20 | Renewal under G2 capped at 2029-01-31 at 00:00:00 |
| 2029-01-01 | Renewal refused. Rekey under G2, 365 days. The separate classical group still issues under G1 |

For the corresponding holder commands and trust anchors see
[Signature subjects](signature-subjects.md).

## Inventory during a P-256 incident

```sh
go test -count=1 -v -timeout 300s -run '^TestRoutedPopulationIncident$' ./certificates/ca
```

The fixture issues four certificates in two groups. Two ECDSA leaves
share a subject and key. A composite leaf uses ML-DSA-44 and P-256.
A fourth leaf uses ML-DSA-65. The issuer uses P-256 for all four.

The report starts with zero affected leaves. The test restricts new holder
keys by **profile** for ECDSA P-256 and by **component** for composites.
It compares all three affected SHA-256 fingerprints, groups and reasons
with the issued DER. A further alert on one group becomes effective a
minute later. It adds a reason without increasing the count. The ML-DSA-65
leaf stays outside both restrictions. New classical and composite requests
are refused and the inventory remains unchanged at that step.

A temporary exception for one existing fingerprint permits renewal.
The test checks the signed certificate's 30-day lifetime against the
original 60-day lifetime. The successor does not inherit the exception.
An absolute prohibition then blocks the operation.

Use `pop crypto inventory --algorithm ECDSA-P256` to list holder keys
and compare certificate SHA-256 fingerprints, including unaffected leaves.
An administrator can inspect possible dependencies with
`pop crypto impact --algorithm ECDSA-P256`. That broader search can also
match the issuer. Compare roles before drawing conclusions about holder keys.

## Remediation and interrupted delivery

```sh
go test -tags bigfoot_ra_faults -count=1 -v -timeout 300s -run '^TestRoutedPopulationRecovery$' ./certificates/ca
```

The test-only build tag enables deterministic interruption inside the
live handler. Use it only for tests. A fingerprint move and a filtered
move place five ECDSA leaves in a remediation group. Initial issue and
renewal are refused there. An incompatible return group stops rekey
before signing. Two compatible rekeys each return the new leaf to its
own origin. The registry retains both decisions. The predecessors stay
in remediation and remain valid until explicitly revoked. The test
verifies the two old serial numbers in the signed CRL and checks the
successors again. Seven receipts remain visible. Of the five P-256
predecessors, the number still valid drops from five to three and the
number revoked rises from zero to two.

For each interruption, expect one POST and one signing invocation.
After durable issuance but before delivery, the result is issued with
delivery pending and the original group restored for the successor.
After signing but before the durable receipt, the outcome is uncertain
and there is no receipt. Neither result permits automatic reissuance.

See [Population administration](population-administration.md) for the
`pop` helper, `group search`, `group history`, and the plan preview,
approval and activation sequence. These test fixtures disappear when the
test ends. Use administrative commands only on your own configured CA.
