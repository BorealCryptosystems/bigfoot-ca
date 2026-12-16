# Bigfoot CA crypto module

This module contains a local adaptation of
[`trailofbits/go-slh-dsa`](https://github.com/trailofbits/go-slh-dsa) in
[`internal/slhcore`](internal/slhcore/) at revision
`15ed0951bd833dd5699dcceddaf614826e3fcb14`. It is included source, not
an imported Go module. The original [BSD-3-Clause license](internal/slhcore/LICENSE)
and source notices are retained. The [package README](internal/slhcore/README.md)
describes the adaptations. New core files use Apache-2.0 with attribution.

The [root README](../README.md) describes the fork's origin. Licenses and
source notices are retained in this module.

## Usage

The module path is:

```sh
github.com/BorealCryptosystems/bigfoot-ca/crypto
```

## Packages

### x509util

Package `x509util` implements utilities to build X.509 certificates based on JSON
templates.

### sshutil

Package `sshutil` implements utilities to build SSH certificates based on JSON
templates.

### keyutil

Package `keyutil` implements utilities to generate cryptographic keys.

### pemutil

Package `pemutil` implements utilities to parse keys and certificates. It also
includes a method to serialize keys, X.509 certificates and certificate requests
to PEM.

### randutil

Package `randutil` provides methods to generate random strings and salts.

### tlsutil

Package `tlsutil` provides utilities to configure tls client and servers.

### jose

Package `jose` is a wrapper for `github.com/go-jose/go-jose/v4` and implements
utilities to parse and generate JWT, JWK and JWKSets.

### x25519

Package `x25519` adds support for X25519 keys and the
[XEdDSA](https://signal.org/docs/specifications/xeddsa/) signature scheme.

### minica

Package `minica` implements a simple certificate authority.

### kms

Package `kms` implements interfaces to perform cryptographic operations like
signing certificates using cloud-based key management systems, PKCS #11 modules,
or just a YubiKey or an ssh-agent. On the cloud it supports:

* [Amazon AWS KMS](https://aws.amazon.com/kms/)
* [Google Cloud Key Management](https://cloud.google.com/security-key-management)
* [Microsoft Azure Key Vault](https://azure.microsoft.com/en-us/services/key-vault/)

### fingerprint

Package `fingerprint` provides methods for creating and encoding X.509
certificate, SSH certificate and SSH key fingerprints.

### tpm

Package `tpm` provides an abstraction over and utilities for interacting with
TPMs. It can be used to retrieve TPM information, retrieve its Endorsement Keys
(EK) and associated certificates, create and operate on Attestation Keys (AK),
and create and operate on (attested) application keys. The `storage` subpackage
provides an interface and concrete implementations offering a transparent
persistence mechanism for Attestation and application keys.

### fipsutil

Package `fipsutil` reports whether the cryptography libraries are operating in
FIPS 140-3 mode.
