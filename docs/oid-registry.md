# Bigfoot object identifier registry

This registry is the normative reference for OID assignments made by
Boreal Cryptosystems under the Bigfoot subtree of private enterprise
number (PEN) `68084`. The cited specifications govern protocol identifiers.
The Bigfoot root is **`B = 1.3.6.1.4.1.68084.1.2`**.
The root and intermediate branches are namespaces. Use only assigned
identifiers for a CA, cosigner or extension.

## Allocations

| OID | Use |
| --- | --- |
| `B.1` | Merkle Tree Certificates (MTC) |
| `B.1.1` | MTC certificate authorities |
| `B.1.1.1` | `boreal-mtc-09` demo CA, CA cosigner and standalone Trust Anchor ID |
| `B.1.1.1.0.N` | Issuance log `N` |
| `B.1.1.1.1.N.L` | Landmark `L` of log `N` |
| `B.1.1.1.2.N.L` | Single-log group through landmark `L` of log `N` |
| `B.1.1.2` | Reserved for the next CA |
| `B.1.2` | MTC mirrors |
| `B.1.2.1` | Independent demo mirror cosigner |
| `B.1.2.2` | Reserved for the next mirror |
| `B.1.3` | Reserved for other MTC cosigners |
| `B.2` | X.509 extensions |
| `B.2.1` | Experimental extensions |
| `B.2.1.1` | Experimental `ldpBaseURIs` extension |
| `B.2.2` | Reserved for proprietary Bigfoot extensions |
| `B.3` | Reserved for certificate policies |
| `B.4` | Reserved for extended key usages |
| `B.5` | Reserved for ASN.1 attributes |

Never reassign an ID. Each cosigner ID binds a role, public key and
algorithm. Allocate a fresh ID when changing the key or algorithm.
The draft version in the demo name has no numeric arc.
[MTC -09 §5.1](https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-09.html#section-5.1)
reserves the entire subtree of each CA ID for the protocol. Use positive
log and landmark numbers. Allocate extensions and other cosigners outside
that subtree.

## Demo configuration and wire vectors

The relative ID starts with the PEN, omitting `1.3.6.1.4.1`. A TLS Trust
Anchor ID carries the DER `RELATIVE-OID` contents without the tag or length.
The following Base64 values use standard padding.

| Object | Relative ID | Base64 |
| --- | --- | --- |
| CA and standalone | `68084.1.2.1.1.1` | `hJN0AQIBAQE=` |
| Mirror | `68084.1.2.1.2.1` | `hJN0AQIBAgE=` |
| Log 1 | `68084.1.2.1.1.1.0.1` | `hJN0AQIBAQEAAQ==` |
| Log 1, landmark 1 | `68084.1.2.1.1.1.1.1.1` | `hJN0AQIBAQEBAQE=` |
| Log 1, group through landmark 1 | `68084.1.2.1.1.1.2.1.1` | `hJN0AQIBAQECAQE=` |
| Log 1, group through landmark 42 | `68084.1.2.1.1.1.2.1.42` | `hJN0AQIBAQECASo=` |

The C2SP log origin is `oid/1.3.6.1.4.1.68084.1.2.1.1.1.0.1`.
The cosigner names are `oid/1.3.6.1.4.1.68084.1.2.1.1.1` and
`oid/1.3.6.1.4.1.68084.1.2.1.2.1`.

These are the identity fields within the CA `mtc` configuration.
The service also requires keys, trust policy, endpoints, storage and limits.

```json
{
  "caId": "hJN0AQIBAQE=",
  "mirrorId": "hJN0AQIBAgE=",
  "logNumber": 1,
  "ldp": {
    "experimentalOid": "1.3.6.1.4.1.68084.1.2.2.1.1"
  }
}
```

Use the same padded CA value for `--mtc-ca-id`. In the Boreal policy,
`caID` and the CA entry in `signers[].id` carry that value. The mirror
entry carries the padded mirror value. Set `logNumber` to `1` and
`ldp.experimentalOID` to the full dotted extension OID. The ACME client
uses unpadded Base64url for the same ID bytes in diagnostic trust exports.

For standalone TLS, advertise the CA ID. When a current authenticated
landmark is available, Boreal can advertise its group alongside the CA ID.
The group selects standalone certificates and landmark-relative certificates
for all active individual landmarks of the same log through `L`. When
landmark data is stale, advertise only the CA ID. See [MTC -09 §8.2.1](https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-09.html#section-8.2.1).

## Protocol identifiers and lifecycle

[LDP -00 §4](https://www.ietf.org/archive/id/draft-ietf-plants-mtc-ldp-00.html#section-4)
leaves the PKIX assignment for `id-pe-ldpBaseURIs` open. This demo uses
`1.3.6.1.4.1.68084.1.2.2.1.1` explicitly for that noncritical extension.

`LDPA0001` identifies an experimental amendment proposed by Boreal
Cryptosystems. LDP -00 does not define this wire format. The proposal
allows the CA and mirror to timestamp their signatures independently
over the same log view. It uses the [C2SP MTC-TLOG v0.2.0](https://c2sp.org/mtc-tlog@v0.2.0)
landmark profile and allocates no additional OID.

For the supported protocol revisions, these protocol identifiers remain unchanged across deployments.

| Protocol identifier | OID |
| --- | --- |
| `id-alg-mtcProof` | `1.3.6.1.5.5.7.6.67` |
| `id-pe-mtcCertificationAuthority-SHA256` | `1.3.6.1.5.5.7.1.38` |
| `id-rdna-trustAnchorID` | `1.3.6.1.5.5.7.25.3` |
| `id-mtcTlogPrefixURLs` ([C2SP](https://c2sp.org/mtc-tlog@v0.2.0)) | `1.3.6.1.4.1.64829.2.2` |

The demo CA and mirror IDs apply to `boreal-mtc-09`. Other authorities configure
their own IDs and trust policy. For a changed CA ID, initialize a fresh
issuer and log, issue new certificates and distribute authenticated trust
material including the current CRL. Preserve old signed objects under their
original IDs. Changing JSON fields cannot relabel a signed certificate,
checkpoint or landmark.
