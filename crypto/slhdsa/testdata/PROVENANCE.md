# SLH-DSA known-answer vectors

`acvp-rfc9909.json.gz` contains 24 selected public verification cases from
the ACVP sigGen sample-vector copies shipped with
[CIRCL v1.6.5](https://github.com/cloudflare/circl/tree/v1.6.5/sign/slhdsa/testdata)
(revision `cfa7c70defd831ffb0792ab2af560bfef43d60ca`). CIRCL cites the
[NIST ACVP Server v1.1.0.38 SLH-DSA sigGen FIPS205 samples](https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.38/gen-val/json-files/SLH-DSA-sigGen-FIPS205)
as their origin; this extraction did not fetch the NIST files directly.
One case is selected for each of the 12 parameter sets in Pure and preHash
mode. The `tgId` and `tcId` in each record identify its source case. Each
preHash case uses the digest specified for that parameter set by RFC 9909.

Only public key, message, context, signature, algorithm name, hash name and
case IDs are retained. The source prompt's private keys are **not** included.
The extraction joins the CIRCL prompt and result records by `tgId`/`tcId`,
selects the first eligible case for each parameter-set and mode combination
(empty context for Pure, matching RFC 9909 digest for preHash), and
derives the public key from the trailing PK.seed and PK.root portions of the
prompt's FIPS 205 private
key bytes, using the parameter set's exact lengths. It checks the requested
prehash algorithm and writes only those public fields. The source hashes and
case IDs below allow an auditor to reproduce the selection from CIRCL's two
compressed JSON files. The vectors test this package's format and algorithm
mapping; because CIRCL also uses these samples, they do not independently
validate CIRCL's primitive.
Pure cases have empty contexts. The selected preHash cases have nonempty
contexts; they exercise the same internal verifier as the X.509 API while the
public `Verify` method is checked to reject them with its mandatory empty
context. These vectors establish known-answer verification of the algorithm
mapping, not third-party HashSLH-DSA X.509 interoperability.

The intermediate CIRCL source files are BSD-3-Clause licensed under CIRCL's
repository licence.

Source `sigGen_prompt.json.gz` SHA-256:
`F7D2AFFC3D7202D3904719F8FD1652AAFE4EC94ADF207F708346D1E03AB3C479`.
Source `sigGen_results.json.gz` SHA-256:
`85FF569C894B91C9E55359D723D95B4DBAC7954BD9356D3E48AD244095EA3979`.
Extracted corpus SHA-256:
`78865B7187774E55D4A042ED6EE0FEF7066D431115571E5A9D8575C0F193A401`.
