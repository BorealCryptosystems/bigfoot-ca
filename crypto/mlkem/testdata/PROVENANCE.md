<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# ML-KEM PKCS#8 fuzz corpus

`fuzz/FuzzPKCS8Forms` contains 36 authored native Go fuzz inputs plus
72 interesting recipes retained from a bounded Linux Go 1.26.5 fuzz campaign,
one regression recipe, and nine recipes from a later bounded campaign.
Each authored three-byte recipe selects one of the
three parameter sets, one of the three RFC 9935 private-key forms, and one
of four cases: valid, trailing data, unknown OID, or invalid private-key
choice. The keys are reconstructed in memory from a public, domain-separated
SHA-512 test label by `makeFuzzPKCS8`.
They are test-only and must never be used for authentication, issuance,
storage or deployment. No PKCS#8 private key is persisted in this corpus.

`fuzz/FuzzParsePKCS8` retains 39 interesting raw DER inputs from the same
campaign. The cache was checked before copying: its largest decoded input
was 136 bytes and none parsed as a valid private key. The structured
recipes decoded to at most five bytes. The retained files have their
original Go fuzz encoding and can be replayed by ordinary package tests.

The authored inputs and discovered mutations are project-generated
Apache-2.0 test data, not copied from a third-party corpus. The separate
public ACVP fixtures used by other tests remain in the pinned CIRCL module
cache and are not redistributed here.
