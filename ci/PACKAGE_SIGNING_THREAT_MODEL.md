# Bigfoot CA package signing threat model

Version 1, 21 December 2026. Scope: signing the release 0.3.0 DEB and RPM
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

| Threat | Required control | Evidence before publication |
| --- | --- | --- |
| Tampering during transfer to the signer | Record hashes from the exact build, verify them on the VM before signing, regenerate hashes after embedded signing | Build and transfer manifests with matching inputs; final `SHA256SUMS` |
| Spoofed signer or substituted public key | Pin the full fingerprint after creation and publish the public key for independent verification | Fingerprint, public-key file hash, package and manifest verification with that key |
| Private-key disclosure | Keep the secret key only in the VM user's private GnuPG home; enter the passphrase directly on the VM, never in commands, chat, logs or build containers | Permission inspection; no secret-key export or copy in the release procedure |
| Unsigned or wrongly signed package admitted | Require native RPM signature and DEB origin signature; verify with the approved public key and explicit DEB policy | `rpmkeys --checksig` and `debsig-verify` on each final package, including negative verification with absent/wrong trust |
| Confusion between package and archive authenticity | Sign the final manifest after in-package signatures; list all distributed archives, packages and SBOMs | `gpg --verify SHA256SUMS.asc SHA256SUMS` and hash checks for every listed artifact |
| Privilege escalation through signing tools | Use a non-root signing identity; use `sudo` only for tool installation and verifier policy setup | Ownership and process invocation records; package scripts separately qualified |

The signing VM is a trusted part of the release process; compromise of that VM
or its GnuPG agent can authorize malicious packages. A public-key file alone
does not establish the publisher's identity. The operator must authenticate
the fingerprint independently before trusting it or adding it to GitHub. The
new key has no demonstrated backup or rotation process at this revision;
document the limitation before release. The model records key creation and
public identity, but does not claim that any release artifact was signed,
verified or transferred.
