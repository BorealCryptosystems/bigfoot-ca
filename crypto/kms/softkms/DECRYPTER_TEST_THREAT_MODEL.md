# SoftKMS RSA decrypter test threat model (version 1)

## Scope and method

This model covers only the `CreateDecrypter` RSA test assertion for direct,
file, and PEM inputs. The implementation, public API, and supported algorithms
are unchanged. STRIDE is applied at the request, key parsing, decrypter, and
test report boundaries; OWASP guidance on cryptographic failures and sensitive
data exposure informs the controls. The source of the expected behavior is the
`crypto.Decrypter` contract and the existing SoftKMS success and refusal cases.

## Assets, actors, and flows

- Assets: RSA private key material, plaintext, ciphertext, and test reports.
- Actors: test author, local CI runner, reviewer, and an adversary able to read
  a leaked report or provide malformed key material to the SoftKMS boundary.
- Flow: the test generates an RSA key, serializes it to PEM (optionally
  encrypted), calls `CreateDecrypter`, encrypts a fresh message using the
  expected public key with RSA-OAEP SHA-256, and asks the returned decrypter
  to recover it. File cases use an existing test fixture.
- Assumptions: the local Go 1.27.5 RSA implementation and random source are
  trusted for this bounded test. The test does not establish side-channel or
  hardware-key guarantees. Real provider qualification is outside this test.

## Threats, controls, and evidence

| STRIDE threat | Likelihood / impact | Invariant and control | Negative or positive evidence |
| --- | --- | --- | --- |
| Spoofing or tampering: a different key is returned | Medium / high | Compare the returned public key to the expected public key, then decrypt fresh RSA-OAEP SHA-256 ciphertext. | Every successful direct, file, and PEM case must pass both checks. |
| Information disclosure: assertion failure prints private CRT fields | High / high after a failure | Never compare or format a private key structure in a test assertion; compare only public values and plaintext equality. | Inspect the test diff and failure messages; existing raw JSONL remains restricted in the approved cache and is never exported. |
| Denial of service: malformed key or password is accepted or panics | Medium / medium | Preserve all existing refusal cases and require an error with no decrypter. | Existing malformed PEM, wrong password, missing key, and non-decrypter cases. |
| Repudiation: a successful parse is mistaken for working decryption | Medium / medium | Exercise `Decrypt` on fresh ciphertext with explicit SHA-256 OAEP parameters. | Targeted Windows and Linux Go tests, repeated. |
| Elevation of privilege: unsupported algorithm is silently selected | Low / high | Pass explicit `rsa.OAEPOptions{Hash: crypto.SHA256}`; no alternate hash or padding fallback. | Successful OAEP round trip and unchanged refusal cases. |

The main observed failure is a Linux-only structural difference in the RSA
`Precomputed` CRT representation after PEM parsing; the current assertion
prints private fields on failure. This observation alone does not prove that
decryption is correct. The revised test must establish the stated functional
property. A bounded round trip does not prove universal ciphertext handling,
constant time execution, or absence of vulnerabilities. Any residual risk
acceptance belongs to the release authority.
