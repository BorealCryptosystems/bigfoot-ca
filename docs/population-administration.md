# Certificate population administration

A group belongs to one authority. A local certificate has an original assignment, a current group and a return destination inherited from its lineage. Renaming a group preserves its UUID. Moving one certificate changes its current group without changing its bytes, serial, issuer, validity, predecessor, historical authorization or revocation obligations. Two certificates held by the same person can therefore follow different calendars.

This interface requires an issuer registry and its administration service. The protected `default` group belongs to the authority. **An empty access list has opposite effects for a named group and for `default`.** A named group with no entries accepts no issuer binding through the group access check. For `default`, an empty list accepts every otherwise authorized binding. Passing an explicit empty array `[]` on update clears the list and restores this implicit access on `default`. Omitting `--access` on update leaves the list unchanged. Inspect the reviewed access changes before approval. Use a current group name or its canonical UUID when selecting an existing group. Do not use a UUID or the reserved binding `all` as a new group name. A provisioner's preexisting population binding and certificate membership have different roles. In particular, `ca issuer plan --population` still identifies a binding in the issuer plan.

## Access and transport

Use a super administrator bound to the correct authority, administrative identity and login provisioner. The server checks local grants on every request. Grant only the actions required.

| Grant in the issuer administrator configuration | Scope |
| --- | --- |
| `readPopulations` | Required throughout. Inspect groups, membership, history, plans, policies and exceptions in this authority. |
| `simulatePopulations` | Also required for evaluation, audit and cryptographic inventory. |
| `proposePopulations` | Prepare a reviewed change without installing it. |
| `approvePopulations` | Approve the fingerprint of an existing plan. |
| `activatePopulations` | Apply a separately approved plan. |
| `movePopulations` | Additional permission for movements, splits and merges. |
| `emergencyPopulations` | Additional permission for an emergency restriction. |
| `exemptPopulations` | Additional permission for exception changes. |

Movement, emergency and exception permissions apply to approval and activation too. None of these actions grants a holder the right to issue or sign. The group assignment is checked independently of the holder's authorization and proof of possession.

The CLI sends a single administrative request through the Go SDK. The SDK entry point is `(*ca.AdminClient).PopulationWithContext(ctx, authority.PopulationRequest)`, returning a `*authority.PopulationView` and an error. The wire endpoint is `POST /admin/issuer-populations` with a JSON object and no query. The `action` value is the dotted command, e.g. `group.list`, `policy.evaluate`, `crypto.inventory`, `crypto.impact`, `plan.show`, `restriction.set` or `exception.revoke`. The [request and response types](../certificates/authority/population_types.go) define the fields. Reject duplicate or unknown members and use the exact JSON spelling. Each request is bound to the authenticated authority. Never submit private keys or passwords in the action body.

The examples use Bash from the repository root. Use an **isolated test CA** with an existing ECDSA P-256 leaf and an administrator explicitly granted the appropriate rights. Point the environment variables at the test server, its trusted root and the test administrator's certificate, encrypted key and protected password file. Do not put a password on the command line.

```bash
pop() {
  bigfoot ca "$@" --ca-url="$CA_URL" --root="$ROOT" \
    --admin-cert="$ADMIN_CERT" --admin-key="$ADMIN_KEY" \
    --admin-password-file="$ADMIN_PASSWORD_FILE" --json
}
pop group list
pop crypto inventory --algorithm ECDSA-P256
pop crypto impact --algorithm ECDSA-P256
```

Record the desired certificate's `exposure[].thumbprint` as `SHA256`. The helper requests machine-readable output. Omit `--json` for the default human-readable output. Protect all forms of output as administrative data. Local files default to an 8 MiB limit each, adjustable with `--max-input-bytes` in bytes. The administrator transport enforces its own [request limit](../certificates/authority/issuer_plans.go).

For many results use `--limit` (1 to 1,000, default 100) and pass the returned `cursor` unchanged via `--cursor` to the same command. Keep all other parameters and the authority unchanged. An empty or missing cursor ends a listing. On a stale cursor discard the partial listing and start a fresh read. Certificate inventories bind the revision, instant, selection and observed receipt state. A plan review uses the exact plan fingerprint. History pages bind the revision and filter. The plan listing also checks the complete set of plan fingerprints on each page, so another draft invalidates the cursor even without activation.

## Tables and exports

The following commands display a table by default. Pass `--format table`, `--format csv`, `--format html` or `--format json` to select an output. The existing `--json` option is equivalent to `--format json` and conflicts with another explicit format. Single-record inspections, decisions, proposals, approvals and activations retain their detailed output. Formatting runs in the CLI on one typed SDK response. Use the matching CLI and server for detailed certificate reads.

| Commands under `bigfoot ca` | Exported records |
|---|---|
| `group list`, `group search`, `group history`, `group plan list` | Groups with counts, memberships, transfers or plans |
| `policy timeline`, `policy audit` | Configured periods or findings |
| `policy restriction list`, `policy exception list` | Restrictions or exceptions with their scopes and dates |
| `crypto summary` | Totals, policy exposure bounds and counts by dimension |
| `crypto inventory` | All selected local certificates, including unaffected, expired and revoked leaves |
| `crypto impact` | Exposed or uncertain certificates with their status, dependencies and recommended actions |

Use a private output directory and the appropriate administrative identity. The `pop` helper above always requests JSON. These Bash examples use the same credentials with an explicit format.

```bash
umask 077
report() {
  bigfoot ca "$@" --ca-url="$CA_URL" --root="$ROOT" \
    --admin-cert="$ADMIN_CERT" --admin-key="$ADMIN_KEY" \
    --admin-password-file="$ADMIN_PASSWORD_FILE"
}
report group list
report crypto summary --format=html > summary.html
report crypto inventory --group=production --format=html > inventory.html
report crypto inventory --filter='cn = "service.example"' --format=csv > service.csv
report crypto impact --group=remediation --format=html > impact.html
report crypto impact --algorithm=ECDSA-P256 --format=csv > impact.csv
report policy audit --format=csv > findings.csv
```

Each invocation requests **one page**. A table shows the next cursor, HTML shows a continuation section and CSV includes `nextCursor` on the first data row. Follow the pagination rules above. A continuation page may have no next cursor. For `crypto inventory` and `crypto impact`, totals and distributions describe the selection across all pages. Never add these totals across pages. The expiry schedule counts valid and future rows on the displayed page by UTC month. A projected date is an upper bound on exposure under policy. It is not a scheduled migration or revocation. HTML is standalone and script-free. Use the browser print dialog for PDF output.

CSV uses UTF-8, comma separators, a header and CRLF records. Import identifiers, serial numbers, fingerprints and cursors as text in spreadsheets to avoid rounding and automatic conversion. For `crypto summary`, each row contains a dimension, label and value. The `summary` dimension contains totals. Other dimensions can overlap. The scope, warnings and continuation appear on the first data row. Empty lists produce only column headings. Check the JSON response for metadata on an empty page. An incomplete fingerprint selection fails CSV export. Discard partial output after any command error.

Table and HTML reports are intended for reading. CSV escapes control characters and prefixes potentially formula-like cells with an apostrophe. Spreadsheet applications can reinterpret untrusted text on import or after saving. Use text import and disable formula evaluation. Use JSON for complete data including unmodified labels, arrays, full selection diagnostics and exact policy definitions. An exported table of memberships is different from the single-column selection file accepted by `--input`. Treat all exports as sensitive administrative data.

### Find individual certificates

Use both `readPopulations` and `simulatePopulations` for these read-only actions on
`POST /admin/issuer-populations`. For example, the JSON body
`{"action":"crypto.inventory","group":"production","limit":50}` returns the first
page. The same request in Go uses the authenticated admin client.

```go
request := authority.PopulationRequest{
    Action: "crypto.inventory", Group: "production", Limit: 50,
}
page, err := client.PopulationWithContext(ctx, request)
if err != nil {
    return err
}
// Check page.Selection for errors and page.Summary for completeness.
// Read page.Inventory. If page.Cursor is nonempty, set request.Cursor
// to that value before fetching the next page.
```

* `crypto.inventory` returns `inventory` (Go `Inventory`). Its `algorithm`
  filter selects the exact **subject public key** profile.
* `crypto.impact` returns `exposure` (Go `Exposure`). Its `algorithm`
  focus includes matching components and issuer dependencies. Read
  `roles`, `reasons`, `exceptions` and `incomplete` before acting.
* Both accept the [same certificate selectors](population-filters.md).
  `summary.total` counts selected leaves and `summary.rows` counts affected
  or uncertain leaves. Empty arrays may be omitted. A missing summary on an
  incomplete exact selection means no result. Inspect `selection`. Use a
  smaller limit if the page exceeds the administrative size limit (HTTP 413).
  A changed snapshot or cursor conflict requires a new observation.

Each record identifies the complete DER certificate by its lowercase SHA-256
`thumbprint` and gives the decimal `serial`. The terminal table includes the
actual `cn`, subject key `algorithm`, `issuerDN`, expiry, status, suggested
action and full fingerprint. A dash denotes an empty field. Never use a CN
as a unique identifier. A SAN-only leaf has an empty CN.
HTML, CSV and JSON also include the formatted subject DN, typed DNS, email,
IP and URI names in `sans` (a JSON array in CSV), issuer identifier and
generation, signer key profile, signature algorithm when recognized, validity
start and recorded issuance time when available. CSV readers should select
columns by header. Keep these exports private, including SANs and email addresses.

The current group and its policy version, when configured, are evaluated at
the report instant. The issue, renew and rekey window IDs can refer to deny
windows. `conforms` describes the active issuance check as `true`, `false` or
`unknown`. It grants no authorization. An action of `none` means no exposure
was identified for that valid leaf under the current assessment. Future
bounds include the applicable group policies even with a narrower selection.

## Preview, approve and activate

```bash
pop group create remediation --preview
```

Record the returned `fingerprint` as `PLAN`. This is the lowercase SHA-256 identifier of the prepared change. A certificate fingerprint cannot replace it. Inspect every page, the `before` catalog, target groups, constraints, findings and member changes. The plan is stored for review. No membership or policy changes until application. `--preview` makes this behavior explicit. Omitting the flag still prepares only a plan.

```bash
pop group plan list
pop group plan show --fingerprint="$PLAN"
pop group plan approve --fingerprint="$PLAN"
pop group plan apply --fingerprint="$PLAN"
pop group show remediation
```

An approval alone installs nothing. Check `activation.revision` after applying and read the effective state. If a review, approval or application conflicts, inspect the current state and prepare a new plan for a changed base or selection. Never authorize an unreviewed replacement. After a lost response, inspect the recorded outcome using the original fingerprint or list of plans before taking further action. No plan signs, installs, renews, replaces or revokes certificates.

**Every change below uses this same review sequence.** Review and apply each required step before preparing a dependent one. Examples of alternative selection methods are independent.

## Membership

```bash
pop group move --thumbprint="$SHA256" --to=remediation --reason="Review key exposure"
# After review and activation
pop group search --filter='group = "remediation" AND family = "ECDSA"'
pop group history --thumbprint="$SHA256"
```

The search returns the certificate's `assigned`, `current` and `origin` UUIDs. The last is the lineage return reference. The corresponding filter fields are `origin`, `group` and `returnOrigin` respectively. See [selection syntax](population-filters.md) for CSV, expressions, dates, exact identifiers and unknown values. An eligible movement requires a currently valid, unrevoked local certificate and a different active destination.

| Command after `pop` | Required options and result |
| --- | --- |
| `group create NAME` | Optional `--description`, `--access` and `--reason`. The new active group is empty. |
| `group list`, `group show NAME` | Catalog with counts, or one group and its policy details. |
| `group update NAME` | `--description` or `--access`, and `--reason`. Access is a JSON array of exact `protocol`, `provisioner` and `binding` strings referencing existing assignments. |
| `group rename NAME` | `--name NEW --reason TEXT`. Keep the UUID. |
| `group clone NAME` | `--name NEW --reason TEXT`. Copy the policy into a disabled group, without members or access grants. |
| `group disable NAME`, `group enable NAME` | `--reason TEXT`. Suspend or restore admission of new members. Existing holders retain their lifecycle controls. |
| `group archive NAME`, `group delete NAME` | `--reason TEXT`. Archive an unused group. Delete only an unprotected empty group without outstanding policies, access or protected references. |
| `group move` | `--to NAME`, a selector and `--reason TEXT`. Optional `--from NAME`. |
| `group split` | `--from NAME --to NAME`, a selector and `--reason TEXT`. The shorthand `--key-algorithm ECDSA` selects a family. For RSA, `--key-size` adds a bit count. |
| `group merge` | `--from transition,second --to remediation --reason Consolidate`. List distinct sources in one comma-separated option. Sources remain. The existing destination policy applies without copying source rights or exceptions. |
| `group search`, `group history` | Optional `--group`. Search accepts any one selector and an optional `--at`. History can filter by `--thumbprint`. |

During a merge the server selects currently valid, unrevoked members. Review `selection.matched` in the preview and the optional `plan.mergeExclusions` counters (`revoked`, `expired`, `future`). Revocation takes precedence over dates. Excluded certificates stay in their source groups. A merge with no eligible member fails. An explicit move or split still requires every selected certificate to be eligible. Activation always checks the entire approved selection again. If a selected member has been revoked or expired in the meantime, prepare a new plan.

## Calendars, restrictions and exceptions

Each operation has an independent calendar. No active group policy leaves ordinary issuer selection and shared restrictions in force. In an active policy a missing window denies that operation. Windows do not overlap within an operation. The start is inclusive and the end exclusive. Use RFC 3339 whole seconds and an explicit zone. `deadline` caps the certificate's expiration independently of the window's end. `maxSeconds` limits lifetime from the certificate's NotBefore. Omit unspecified bounds. A duration must be positive when present. An allowed window identifies a canonical issuer generation UUID, or `predecessor` for renewal and rekey, and an exact list of subject profiles. See the [rule types](../certificates/authority/provisioner/decision/population.go).

The examples below use the certificate moved into `remediation`. After each change use the approval and activation steps above. Inspect the result before continuing.

1. Set the [calendar with a gap](examples/population-gap.json).

   ```bash
   pop policy set --group=remediation --file=docs/examples/population-gap.json --reason="Set renewal window"
   # After activation
   pop policy show --group=remediation
   pop policy timeline --group=remediation --at=2029-04-01T00:00:00Z
   pop policy audit --group=remediation
   pop policy evaluate --group=remediation --operation=renew --thumbprint="$SHA256" --at=2029-04-01T00:00:00Z
   ```

   Expect `NO_ACTIVE_WINDOW` at the exact end of the first renewal window. The timeline lists configured windows and gaps by operation. `nextChange` marks the next relevant time boundary. `SUBJECT_REQUIRED` or `PREDECESSOR_REQUIRED` means a concrete request is needed. Inspect the restrictions, exceptions and audit findings alongside the configured calendar. The audit also reports upcoming exception expiry, unavailable issuers and missing successor windows. Use `policy audit` without a group for the whole authority.

2. Prepare an [emergency restriction](examples/population-emergency.json), then a [finite exception](examples/population-temporary.json). The restriction covers P-256 holder keys for issue and renew. Emergency changes still require a reason and explicit approval. The exception permits only the designated group's P-256 renewals during March 1–30, 2029 UTC and caps certificate validity. The test fixture uses one authorized administrator for all three stages. If an exception specifies a separate approver, the recorded actor must match.

   ```bash
   pop policy restriction set --file=docs/examples/population-emergency.json --emergency --reason="Check holder keys"
   # After activation, expect ALGORITHM_RESTRICTED at the following instant
   pop policy evaluate --group=remediation --operation=renew --thumbprint="$SHA256" --at=2029-03-01T00:00:00Z
   pop policy restriction list
   pop policy exception set --file=docs/examples/population-temporary.json
   # After activation, compare the first permitted instant and the excluded end
   pop policy exception list --group=remediation
   pop policy evaluate --group=remediation --operation=renew --thumbprint="$SHA256" --at=2029-03-01T00:00:00Z
   pop policy evaluate --group=remediation --operation=renew --thumbprint="$SHA256" --at=2029-03-31T00:00:00Z
   pop crypto impact --filter='restriction = "subject-p256"' --at=2029-03-01T00:00:00Z
   ```

   The first simulation after activation records the exception. At its end expect `ALGORITHM_RESTRICTED`. An exception does not remove an exposure. Use `--name` or `--group` on either list to narrow it. `exception list --thumbprint` selects grants explicitly bound to that predecessor. A restriction can be `allowed`, `watch`, `deprecated` (optional `blockAt`), `restricted` or `prohibited`. A prohibited use admits no exception. A window exception can add a specified profile only to a window allowing it. Any change to a targeted version requires review of the exceptions.

3. Close the exception and withdraw the restriction as separate changes. Install the [rekey and return policy](examples/population-return.json).

   ```bash
   pop policy exception revoke --name=short-grace --reason="Close grace"
   # After activation
   pop policy restriction remove --name=subject-p256 --reason="Complete exercise"
   # After activation
   pop policy set --group=remediation --file=docs/examples/population-return.json --reason="Require new key"
   # After activation
   pop policy evaluate --group=remediation --operation=rekey --algorithm=ML-DSA-44 --thumbprint="$SHA256"
   ```

   The test authority permits this simulation under the current and original group rules. Only a successfully authorized rekey can return its successor. Exceptions are not inherited and the predecessor remains in its group until an explicit administrative change. Revoke the predecessor separately when needed.

4. Remove a profile across selected current and future windows. Specify distinct groups in one comma-separated `--groups` argument. Removing the final profile converts its window to explicit denial. To return to no active group policy, use the [clear action](examples/population-inactive.json).

   ```bash
   pop policy remove-profile --groups=remediation --algorithm=ML-DSA-44 --reason="Close rekey"
   # After activation, the same rekey evaluation reports OPERATION_DENIED
   pop policy clear --group=remediation --reason="Resume default routing under shared restrictions"
   ```

### Interpreting simulation and exposure

`policy evaluate` uses the current configuration at the requested reference instant, including when the instant is past or future. It does not recreate a historical database snapshot. For a thumbprint, the service projects the existing lifetime starting at the chosen instant. A rekey may specify a new `--algorithm`. For `policy.evaluate` the CLI converts this option into the typed `subject` field. The HTTP API rejects the `algorithm` inventory filter on this action. Alternatively, supply public [PopulationFacts](../certificates/authority/provisioner/decision/population.go) with `--facts FILE` to evaluate a hypothetical requested validity, operation and subject. Generation fields in facts and decisions are 16-byte JSON arrays. Supply the previous generation for renewal or rekey. The authority resolves the target signer, public path, group and time against the captured issuer plan. A simulated decision never demonstrates possession, final certificate validity, base authorization, private key availability or an actual return. It reserves nothing and triggers no signature. Check `assumptions` and `decision.reason` even when the command succeeded.

The audit reports `NO_ALLOWED_PROFILE` when subject or replacement key restrictions cover every profile throughout the usable window. A qualifying exception may leave a possible slot for its beneficiary. If no window remains for renewal or rekey, look for `NO_SUCCESSOR_WINDOW` on that operation. For a specific certificate, evaluate the operation with its thumbprint.

On renewal refusal, `rekeyProfiles` lists configured candidates at the first eligible time, without relying on individual exceptions. Check `rekeyStart` for a future opening. Advice can be absent when signer or path facts are missing. SDK callers with the complete rule set should use `PopulationRules.RoutingWindow` for this diagnostic. The standalone `PopulationWindow` function only has the configured calendar. Always evaluate the actual request before signing.

`crypto summary` provides counts by group, generation, role and algorithm. `crypto impact` adds paginated affected or uncertain rows, with optional `--algorithm` for exact profile or component matches. Both accept `--group`, `--at` and [certificate selectors](population-filters.md). With an algorithm focus, inventory counts include all selected certificates and exposure counts include matches. One DER contributes once per applicable category, so counts across causes need not add up to the unique total. Distinct keys refer to holder keys. Matching one component does not establish compromise of a composite signature.

`currentUntil` bounds the latest expiration of current or future affected certificates still on record. `futureUntil` is a policy-based upper bound for further exposure. Include the lifetime of leaves that could still be signed before a scheduled prohibition. For example, with a January 2 cutover at 00:00 UTC and a 90-day maximum lifetime, the conservative bound in 2026 is April 2 at 00:00 UTC, unless an earlier window end or certificate deadline shortens it. The operation cutoff alone does not expire an existing certificate. It does not predict deployment or trust outside the CA. Treat `indeterminate` as no established end date and `complete=false` as incomplete coverage. A missing field is never evidence that an external issuer, alternative path or deployment is unaffected.

A malformed request, missing privilege, unknown object, or conflict with the current revision fails the command. A denied **simulation** instead returns a decision, e.g. `REKEY_REQUIRED`, `ALGORITHM_PROHIBITED`, `ISSUER_UNAVAILABLE`, `VALIDITY_EXHAUSTED` or `RETURN_TARGET_DENIED`. Inspect the reported issuer, limiting bound and next transition before preparing another change.

The real CLI exercise `TestPopulationAdministrationCLI` uses an isolated server and these example files. Run it from `certificates/` with `BIGFOOT_CLI_BIN` set to the absolute path of the locally built CLI.

```sh
go test -count=1 -timeout=300s -run '^TestPopulationAdministrationCLI$' ./ca
```
