<!-- Copyright 2026 Boreal Cryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Replace an MTC mirror's signing identity

A mirror-only change retains the CA ID, log number, journal-domain UUID,
entries, certificates and existing proofs. A new cosigner key needs a new
cosigner ID. This follows the distinction between issuance logs and
cosigners in [MTC draft-09 §§5.2–5.4](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-5.3).
Changing the CA key or exhausting a log is a different operation.

These commands are local administrative operations. Stop the CA and every
mirror writer, retain the original configurations, and control the complete
directory trees. Use absolute, regular, owner-only configuration and input
files with no symbolic links. On Windows, the opened file's ownership and
ACL are checked. Relative paths inside a mirror service configuration retain
the service's working-directory semantics; absolute paths avoid ambiguity.

Before preparing the mirror, check that its new key and components have not
been used by any of the configured X.509 registries, including subject keys
and issuer keys. Prefer newly generated, dedicated mirror material. This
metadata operation cannot inspect registries it does not own. The common
guard refuses conflicting material when installed, even if the mirror
change has already committed. Do not bypass that refusal or delete role
reservations to make a conflicting key work.

Prepare the approved service configuration with the new `mirrorId`,
`mirrorPublic` and encrypted `mirrorSigningKey`. Retain its CA identity,
log, store paths, `maxEntries` and protocol mode. The existing replica must
be synchronized with the CA's fully published checkpoint; an incomplete
checkpoint or inconsistent signatures is refused. No key is generated,
exported or copied by these commands.

If `mtc.lifecycle` is enabled, retain its trust mode, independently pinned
CA instance and existing state and anchor stores. With `trustMode: generation`,
install the approved generation authorizing the replacement mirror before
changing the operational role. The change command inspects that generation;
it cannot install or repair it. With an explicitly pinned generic `policyFile`,
prepare a higher-version policy for the same authority, CA and log and update
its independent `policyDigest` in the new configuration. See
[the CA configuration guide](LABORATORY_CA.md). Do not reset or translate a
trust store to bypass an identity mismatch. Retaining trust in an old mirror
is an explicit policy decision; it never follows automatically from keeping
its old certificates.

On a POSIX shell, create owner-only output files before restarting writers:

```sh
umask 077
bigfoot-ca mtc prepare-mirror /absolute/old-ca.json /absolute/new-mirror.json /absolute/password-file > /absolute/prepared.note
bigfoot-ca mtc change-mirror /absolute/old-ca.json /absolute/new-ca.json /absolute/prepared.note
```

`prepare-mirror` verifies the previous signatures and replica root, then
stores the new signature and ID–key binding. Its output is the public
checkpoint note. An empty log produces an empty note, without signing an
empty subtree. The service configuration is bounded to 1 MiB and its
password input to 4 KiB. The password is used only by the existing key loader;
it is never placed in the result.

`change-mirror` verifies both signatures over the CA's exact published
head and compares the durable role, journal identity and checkpoint before
committing the new role through nosql. It accepts at most 16 KiB of note
data. Its JSON result contains the authority UUID, journal identity, head
and mirror ID. It neither appends an entry nor issues a certificate. Use
the new configuration for subsequent starts, then apply the separately
approved trust policies to clients. The command does not install trust in
any client or change certificates.

If preparation succeeds but its output is lost, keep writers stopped and
read the stored result instead of repeating preparation:

```sh
bigfoot-ca mtc read-mirror-checkpoint /absolute/new-mirror.json > /absolute/prepared.note
```

This observation opens the existing mirror state read-only, checks its
active ID–key binding and signatures, and needs neither a password nor a
private key. It performs no signature or replay. It returns the same public
note, or empty bytes for an empty prepared log. An absent preparation,
foreign identity or incomplete state is refused. It is an observation of
the stored result, not a replacement for the CA-side head comparison.

Each command has a 300-second supervision deadline, not a promised completion
time. A failed mutation, timeout or lost result does not prove that nothing
committed. Inspect the durable role and prepared result before taking another
action. The commands do not roll back, retry or resume PKI effects.

SDK equivalents are `ca.PrepareMTCMirrorChange`, `ca.ChangeMTCMirror` and
`ca.ReadPreparedMTCMirrorCheckpoint`. The lower-level public observation is
`mirror.ReadPreparedCheckpoint`. They require the same authenticated inputs
and stopped-writer conditions; no remote administrative route is implied.

## Shared log families

For a family on a shared nosql store, the same offline transaction updates
the role, current checkpoint note and confirmed signature binding. The tree,
original checkpoint effect receipts and previously issued certificates do not
change. On restart, the original receipt is verified under the retired public
key only for its recorded prefix; the current note still requires the new key.
This historical verification does not authorize new signatures or update a
relying party's cosigner policy.

Derived publication views for the current log are invalidated by the signer
change. The existing authenticated promotion path republishes the new note;
it uses a distinct effect identity and cannot replay the old promotion.
Closed journals retain their own identities, original notes and readable
proofs. An unresolved effect or a changed durable role refuses the metadata
transaction. A failed command never authorizes replay or automatic repair.
