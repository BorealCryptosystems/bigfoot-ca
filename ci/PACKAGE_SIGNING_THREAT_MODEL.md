# Bigfoot CA package signing threat model

Version 4, 23 December 2026. Scope: signing the 0.3.0, 0.3.1 and 0.4.0 DEB and RPM
packages on the dedicated `packaging.elements` VM after an offline build, and
signing the shared `SHA256SUMS` manifest. The release key is a new RSA 4096
OpenPGP key with a two-year expiry and the identity
`Boreal Cryptosystems Bigfoot CA Package Signing <boreal@borealcryptosystems.com>`.
The operator authorized this circuit in place of detached signatures on each
package. The former Windows Boreal key and its QA signatures do not attest
these release packages.

The operator created the passphrase-protected key on `packaging.elements`
through Pinentry. Its public fingerprint is
`710D179E7EE55DBCF58B76834BD0897750C259BC`, with expiry on 20 December
2028; [the public key](../release-keys/bigfoot-ca-packages-2026.asc) is the
only key material copied into this repository. The VM's SSH host key was
known before setup and remained unchanged across the authorized reboot.

Method: STRIDE across source/build output, artifact transfer, signing VM,
OpenPGP private key, package format, verification policy and published release;
OWASP review of untrusted package paths, input validation, privilege and
secrets. Sources: the release qualification contract, `INSTALL.md`,
`LINUX_PACKAGES.md`, [RPM 6.0 `rpmsign(1)`](https://rpm.org/docs/6.0.x/man/rpmsign.1)
(20 August 2026), [Debian `debsigs(1p)`](https://manpages.debian.org/bookworm/debsigs/debsigs.1p.en.html)
and [Debian `debsig-verify(1)`](https://manpages.debian.org/bookworm/debsig-verify/debsig-verify.1.en.html)
(consulted 21 December 2026).

The build runs under Docker/WSL without release-key access. An unsigned
manifest and exact artifact set are transferred to a private staging directory
owned by `benoit` on the VM. The operator signs an unchanged private copy;
the source-commit marker is included in the final signed manifest. Verification
reads the final signed files with only the approved public key.
The publication step is a separate trust boundary. Assets are the release
key, source and binary identity, package payload, source marker, manifest, public-key
fingerprint and verification record. Actors are the build operator, VM signer,
package verifier and publisher. An attacker may control network traffic, a
downloaded package or an untrusted artifact path; a local actor with write
access to the staging ancestry could replace files between checks. A process
compromised under the same VM user identity can modify private files and is
outside the signing script's protection; compromise of the GnuPG agent or
private key has the same residual impact.

| Threat (STRIDE) | Likelihood / impact | Required control | Negative and positive evidence before publication |
| --- | --- | --- | --- |
| Tampering during transfer or between check and signing | Medium / high | Verify build hashes on the VM, restrict ownership/modes of staging ancestry, copy into private output and rehash that copy before signing | Reject wrong hash, extra file and symlink; matching input and copied hashes; final `SHA256SUMS` |
| Spoofed signer or substituted public key | Medium / high | Pin full fingerprint and public-key file hash; independently authenticate fingerprint | Reject wrong key and altered public key; verify package and manifest with approved key |
| Private-key disclosure | Low / critical | Keep secret key only in private GnuPG home; operator enters passphrase directly on VM, never through chat, command arguments, logs or build containers | Permission checks, no secret-key export/copy; signing refuses unavailable Pinentry |
| Unsigned or wrongly signed package admitted | Medium / high | Require native RPM and DEB origin signatures, explicit DEB policy and approved public key | Reject unsigned/wrong-key packages; `rpmkeys --checksig` and `debsig-verify` on each final package |
| Manifest omits an artifact, repeats a name or authenticates stale unsigned bytes | Medium / high | Build final manifest only after embedded signing, require exact unique artifact inventory including four packages and source marker | Reject omitted/extra/duplicate file and altered digest; `gpgv` manifest verification and `sha256sum -c` on every listed artifact |
| Privilege escalation through signing tools | Low / high | Sign as `benoit`; use `sudo` only for tool installation and public verifier policy setup | Ownership and process invocation records; package installation scripts qualified separately |

The signing VM is a trusted part of the release process; compromise of that VM
or its GnuPG agent can authorize malicious packages. A public-key file alone
does not establish the publisher's identity. The operator must authenticate
the fingerprint independently before trusting it or adding it to GitHub. The
new key has no demonstrated backup or rotation process at this revision. For
release 0.3.0, the operator explicitly accepted this temporary limitation on
21 December 2026: the private key remains only on the signing VM until a
protected backup or rotation procedure is established. On 22 December 2026
the operator accepted the same temporary limitation for 0.3.1. Loss of the VM could
prevent future signatures under this key; compromise of the VM account or
GnuPG agent could allow unauthorized signing. These tests are requirements,
not claimed results. The model records key creation and public identity, but
does not claim that any release artifact was signed, verified or transferred.
