# Merkle Tree Certificate verification

`bigfoot certificate verify-mtc` verifies a standalone Merkle Tree Certificate
using the independent validator in the certificates module. It never falls
back to the ordinary X.509 path verifier. This command verifies standalone
MTCs; issuance, landmark-relative retrieval and TLS integration have their
own workflows and trust requirements.

```sh
bigfoot certificate verify-mtc certificate.pem \
  --trust-policy mtc-trust.json
```

The trust policy is the versioned JSON accepted by
`mtc/transport.DecodeTrustPolicy`. It must specify the exact CA and mirror
identities and public keys, log number, revocation policy, resource bounds,
and either a pinned CA key or a complete PKIX trust path. This file is an
operator-controlled trust input; certificate properties delivered with an
ACME response cannot replace it. The policy is checked at verification time
with the current time. A missing or invalid policy causes a refusal.

The certificate input may be DER or PEM. A PEM response may begin with
`CERTIFICATE PROPERTIES`; its trust anchor ID must equal the policy CA ID.
Any following CA chain must match the exact certificates in the policy.
Unknown PEM blocks, extra text and mismatched chain entries are refused.

`--max-policy-bytes` caps the policy read, including its encoded CRL; its
initial default is 256 KiB, the effective Go TLS certificate message bound
chosen for the project's initial MTC profile. This is an operational file
limit, not a normative limit on trust policy JSON. Increase it explicitly if
the configured policy is larger.
`--max-input-bytes` caps the encoded certificate file read. Its default is
derived from the policy's certificate and chain bounds, with room for PEM
encoding and a CertificatePropertyList; set it explicitly to tighten the
limit. These maxima do not preallocate buffers. A file near either cap may
use additional memory during JSON, PEM and certificate parsing.

The command returns zero only after the certificate, Merkle proof, CA and
mirror signatures, time, name, usage, revocation and configured trust mode
have passed validation. An invalid input or unsupported Go toolchain returns
a nonzero status. Standalone validation requires Go 1.27 or newer.

`bigfoot certificate bootstrap-mtc-trust` initializes the two durable trust
files used by the MTC distribution validator. The operator supplies the exact
policy version and SHA-256 digest through an independent trusted channel:

```sh
bigfoot certificate bootstrap-mtc-trust mtc-trust.json \
  /var/lib/bigfoot/mtc-trust.db /var/lib/bigfoot-anchor/mtc-trust.db \
  --policy-version 1 --policy-sha256 <64-hex-digit-digest>
```

The command checks the digest and complete policy before opening either
state file. The paths must differ and belong to separate restoration domains.
The two files contain trust policy and antirollback state, not private keys;
protect both against unauthorized modification and preserve their separate
backup histories. Existing state cannot be bootstrapped again. Losing one
file after use causes a refusal and requires an explicit recovery procedure;
rerunning bootstrap does not restore trust. `--max-policy-bytes` sets the
maximum policy read in bytes. This command prepares durable trust state; the
CLI path that retrieves landmark-relative certificates requires its own
explicit options; bootstrap alone does not activate it.

`bigfoot certificate retrieve-mtc` uses standalone by default. To retrieve
the landmark-relative alternative from the same ACME order, select
`--representation landmark-relative` and supply the two existing trust-state
paths, the private distributor's HTTPS origin, its TLS root and a client
certificate/key pair. The distribution timeout, maximum checkpoint age,
future clock skew, checkpoint and landmark response bytes, active landmark
count and tile-request count must be set explicitly; there are no silent
resource defaults for this mode. All byte values refer to encoded responses.
The file supplied by `--trust-policy` establishes the CA/log/mirror identity
for opening the store; the current durable snapshot governs validation.

```sh
bigfoot certificate retrieve-mtc <directory-url> <account-url> \
  <account-key-file> <order-url> <output-file> \
  --root <acme-tls-root> --trust-policy <policy-file> \
  --representation landmark-relative \
  --trust-state-config <config-state-file> \
  --trust-state-anchor <anchor-state-file> \
  --distribution-url <private-https-origin> \
  --distribution-root <distribution-tls-root> \
  --distribution-client-cert <mtls-client-cert> \
  --distribution-client-key <mtls-client-key> \
  --distribution-timeout <duration> --max-checkpoint-age <duration> \
  --max-future-skew <duration> --max-checkpoint-bytes <bytes> \
  --max-landmark-bytes <bytes> --max-active-landmarks <count> \
  --max-tile-requests <count>
```

The CLI verifies the primary standalone certificate, follows only its
same-origin ACME alternate link, compares the serial and exact TBS, then
verifies the relative proof and the advertised landmark properties against
an authenticated subtree. A `202` response, missing link, mismatched
properties, inaccessible distributor or failed trust check leaves no output
file. The distributor requires mTLS. The client key is read from the
operator's file and used in memory; the CLI creates no persistent copy.

`bigfoot certificate issue-mtc` can submit an experimental old-key proof
for `renew` or `rekey` after the normal ACME authorization of a new order.
Use `--lifecycle-operation renew` or `rekey` with
`--previous-certificate`, `--previous-key` and `--trust-policy`. The
previous certificate file is the exact DER or verified MTC PEM bundle; the
key file must contain its signing key. An encrypted key can use
`--previous-key-password-file`. The CLI verifies the previous MTC proof
and key match before opening the account, then binds a fresh JWS to the
account, order, provisioner, CA identity, operation and CSR. The server
independently checks revocation, proof freshness, authorization and replay.

The previous representation defaults to `standalone`. For
`--representation landmark-relative`, supply the same trust-state,
distribution mTLS and explicit checkpoint bounds used by
`retrieve-mtc`; the CLI validates the authenticated subtree before
signing. The `--max-proof-bytes` and `--max-proof-header-bytes` flags are
byte maxima for the encoded old-key JWS, initially 64 KiB and 16 KiB;
the CA's configured maxima can be lower. The old signing key is read into
memory and is not copied to a new persistent file. A valid prior
certificate alone never authorizes renewal or rekey: the ACME account,
challenge and server provisioner policy must also pass.
