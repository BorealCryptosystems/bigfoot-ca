# Certificate population threat model

Version 1.3 for the issuer service in Bigfoot CA 0.4.0. This analysis
uses STRIDE to cover the request, approval, signing and inventory paths.
The protected assets are authority and group identity, authorization,
key use, issuer selection, signed bytes, revocation state and audit history.

Treat client input, archives, filters and administrative proposals as
untrusted. A provisioner authenticates a principal. The issuer service
controls the target authority, available signers and permitted operations.
An administrator's authentication does not grant all population actions.
The operator protects the configuration, signing keys, independent
references and backups. Simultaneous control of those trust anchors and
the host is outside this model.

| Boundary and risk | Required control | Verification |
| --- | --- | --- |
| Client to issuer. Spoofing or elevation through a substituted group, key or account | Bind the selected group to the authorized request. Enforce the issuer binding, account scope, key proof and predecessor rules. For ACME replacements bind the current group of the verified predecessor and reject stale assignments. | `TestRoutedPopulationLifecycle`, `TestRoutedPopulationACME`, `TestRoutedPopulationACMEMoved`, `TestRoutedPopulationACMEReplacementOwner`, `TestBoundOrderNoClientSelection` |
| Administrator to registry. Tampering or repudiation of a bulk action | Check authority and action grants, fix the selection and base revision, and approve the exact plan fingerprint. Count exclusions when preparing a merge. Reject stale changes to the approved selection. Preserve movement history. | `TestPopulationMergeRevoked`, `TestPopulationMergeValidity`, `TestPopulationAdministration`, `TestCertificateGroupMovement` |
| Policy to signer. Elevation across a time boundary or through an exception | Evaluate each operation and key role separately. Apply the shortest validity bound. Check again before signing. Reject conflicting exemptions and absolute prohibitions. | `TestPopulationCalendarBoundaries`, `TestPopulationNoExemptionEscalation`, `TestRoutedPopulationSchedule` |
| Remediation to return group. Unauthorized transfer or duplicate effect after response loss | Check both decisions. Keep the old receipt, return only a conforming successor and distinguish an uncertain signature from a recorded issuance. | `TestRoutedPopulationRecovery` |
| Storage to service. Tampering, partial publication or resource exhaustion | Limit physical values, validate manifest, page order and content, and check references before use. Treat an invalid snapshot as a failure. | `TestLogicalRevisionIntegrity`, `TestMovementPageIntegrity`, `TestLogicalRevisionInterrupted` |
| Administrative queries. Disclosure or misleading totals | Authenticate and scope reads. Validate selectors, paginate, count each DER once per category and keep key roles separate. Account for valid leaves spanning future restrictions and filter rekey advice against applicable rules. | `TestPopulationResidualExposure`, `TestPopulationRenewalAdvice`, `TestPopulationRekeyIntervals`, `TestPopulationAdministrationCLI`, `TestPopulationExposure`, `TestRoutedPopulationIncident` |
| Correlation of CN, SANs, membership and policy, substitution or oversized replies | Require both read and simulation grants, bind reads to the authority and the page cursor, derive names and fingerprints from signed leaves, bound the retained page and the wire response. No identity rows in aggregate summaries. | `TestPopulationInventoryRights`, `TestPopulationInventorySDK`, `TestPopulationInventoryIdentities`, `TestPopulationInventoryBudget`, `TestPopulationAdministration`, `TestPopulationInventoryOutputEscaping` |
| Reports to terminals, spreadsheets and browsers. Display tampering, formula interpretation or disclosure | Render only the authorized response page. Escape controls and HTML, neutralize leading formula characters, prohibit active content and retain warnings. Protect output files and import spreadsheet columns as text. | `TestPopulationReportUntrustedLabels`, `TestPopulationReportBoundaries`, `TestPopulationReportFormats`, `TestPopulationAdministrationCLI` |

Incorrect signing or cross-authority access has critical impact. An
incomplete inventory or an unavailable registry can delay response.
Both are plausible during an operator error or a concurrent change.
Monitor rejected changes and uncertain results. Protect inventory exports,
which can correlate identities and public keys. A search by algorithm
is a dependency report, not evidence of private key compromise. A policy
change does not invalidate existing signatures or publish a CRL.
Explicit revocation and continued publication remain necessary.

Follow [administration](population-administration.md) for grants and plan
review, [storage](local-authority-store.md) for recovery boundaries and
[testing](ci-testing.md) for checks. Only use fault injection in tests.
