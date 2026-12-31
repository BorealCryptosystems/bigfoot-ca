# Experimental MTC producer operations

This runbook covers Bigfoot's experimental v3 distribution. A working MTC authority, signing view, guard and mirror are prerequisites. The public listener serves anonymous HTTPS reads. It does not accept private service calls. The producer and the reader have separate stores, credentials and recovery procedures. See the [wire profile](wire-v3.md) and [reader operations](reader.md).

## Choose a publication schedule

Merge the following fields into the existing `mtc` object in the CA configuration. This example assumes a certificate for the public name, a dedicated listener, an enabled CRL service whose output fits the response limit, and a mirror provisioned for the issuer's batch size. The OID is experimental. Use an authorized OID and configure the same value on the reader. The file names represent deployment inputs.

```json
{
  "checkpointInterval": "1s",
  "completionInterval": "1s",
  "landmarkInterval": "1m",
  "landmarkCadence": "4h",
  "ldp": {
    "experimentalOid": "1.3.6.1.4.1.68084.1.2.2.1.1",
    "maxExtensionBytes": 512
  },
  "public": {
    "prefixUrl": "https://ca.example.test/mtc",
    "crlUrl": "https://ca.example.test/issuer.crl",
    "address": "127.0.0.1:9443",
    "serverName": "ca.example.test",
    "serverCert": "public.crt",
    "serverKey": "public.key",
    "maxResponseBytes": 65536,
    "maxConcurrent": 2,
    "maxActiveLandmarks": 256,
    "maxCheckpointAge": "1h",
    "promotionInterval": "1s",
    "ldpCheckpointInterval": "5m",
    "readHeaderTimeout": "1s",
    "readTimeout": "2s",
    "writeTimeout": "2s",
    "idleTimeout": "2s"
  }
}
```

The example binds to loopback. Arrange routing from the approved prefix to that listener and check the public certificate against the configured name and prefix host. The CRL URL uses the same origin outside the log prefix. Do not expose the private listeners through the public route.

| Setting | Behavior when omitted | Purpose |
| --- | --- | --- |
| `public` | No public listener | Required for LDP. The private distribution listener has separate authentication and limits. |
| `ldp` | No LDP extension or LDP service | When enabled, supply both fields. The configuration checks the encoded URL through the last configured log number, including changes in decimal width. |
| `public.ldpCheckpointInterval` | Inherits `public.promotionInterval` | Positive duration. Only valid with LDP. Selects a confirmed, cosigned head. |
| `checkpointInterval`, `completionInterval` | Required | Wake the issuance worker and the completion loop independently. Keep `maxBatch` within journal and mirror limits. An idle wake does not force a new tree size. |
| `landmarkInterval`, `landmarkCadence`, `maxLifetime` | Required | Poll for landmarks, set the allocation cadence and bound leaf lifetime. Keep the allocation budget separate from proof history and signature freshness. |
| `public.promotionInterval`, `public.maxCheckpointAge`, listener timeouts and limits | Required when public | Poll for public promotion and bound freshness, concurrency and response sizes. LDP permits at most 256 active landmarks per public list. |
| `lastLogNumber`, `maxActiveLandmarks` at the top of `mtc` | Single log when both omitted | A new family starts at `logNumber: 1`, with `lastLogNumber` greater than one and a positive family-wide landmark budget. This budget is distinct from `public.maxActiveLandmarks`. |

For public distribution without LDP, remove both `ldp` and `public.ldpCheckpointInterval`. C2SP promotion continues independently. The windows of four and twelve size transitions, 512-size archive blocks and 64-byte bitmap are protocol dimensions. They have no scheduling knobs. The producer retains at most thirteen recent positions for the two windows. A separate per-log bitmap index records historical selections. The producer computes historical partitions from retained journal nodes, including a common prefix and a direct suffix to the selected target. Expiration of a landmark does not erase those nodes.

The CA uses `public.writeTimeout` as the v3 request budget, capped at the accepted checkpoint age. Each follow-up object has a separate 32 KiB wire limit. A follow-up can also use the immediately preceding envelope if it remains valid with exactly the same tree state and positions. A later tree size does not authorize substituting a different target during that fetch.

For LDP, the age limit must exceed two seconds. The public poll interval is the minimum of the promotion interval, effective LDP interval and half the maximum age. The configured promotion interval must be shorter than the age. Budget one poll, one second of timestamp precision and an entire write timeout within that age. Also allow for propagation, signing delays, clock differences and the reader's own deadline. Local configuration checks cannot guarantee those external margins. Do not raise reader tolerances to conceal stale publication.

At a steady rate with 36.5 days of leaf validity, four-hour allocation can leave roughly 219 active landmarks per log. Hourly allocation can leave roughly 876 and exceed the public cap. Check actual expiry times, required predecessor, scan bounds and simultaneous logs before reducing the interval. A reader must never infer a transition count from elapsed time.

## Start and inspect

The command examples use shell variables pointing to previously prepared local files. Keep password files private. Run each service under its own identity. Use the candidate binaries built from the same source tree.

```sh
bigfoot-ca config check "$CA_CONFIG" --json
```

Check for `valid: true` and role `mtc`. A valid configuration does not prove peer reachability, access to storage or successful issuance. Start each of the following long-running commands under separate supervision with its own configuration and credentials.

```sh
bigfoot-ca mtc-service "$GUARD_CONFIG" --password-file "$GUARD_PASSWORD_FILE"
bigfoot-ca mtc-service "$MIRROR_CONFIG" --password-file "$MIRROR_PASSWORD_FILE"
```

The private services use distinct mutual TLS identities. [TestMTCServiceExecutableNonLocal](../../certificates/ca/mtc_lab_service_test.go) starts each executable, verifies its authenticated status endpoint, interrupts it and restarts it on the same store.

The exercised authority entry point is [ca.New and CA.Run](../../certificates/ca/mtc_family_config_test.go). Only the first creation of an empty local authority uses `WithLocalStoreInitialization(true)`. On restart load the same configuration without initialization. A shared SQL authority follows the separate procedure below. Check listener readiness and `MTCServiceError()` before enabling traffic. Complete an authorized order and verify its certificate independently of v3 selection.

With the local owner stopped, inspect the closed journal through the client executable.

```sh
bigfoot ca inventory --mtc-config "$CA_CONFIG" --json
```

Compare CA identity, current log, durable size, checkpoint note digest and mirror identity against the expected generation. [TestMTCInventoryClosedJournalAndCLI](../../certificates/ca/mtc_inventory_test.go) verifies local inventory without a live peer on bbolt and both Badger adapters. This inventory describes the journal. The selected LDP snapshot may trail it.

For a published certificate with subtree bounds [0, 1) in log 1, the exercised public reads include `GET /mtc/1/checkpoint` and `GET /mtc/1/ldp?v=3&st=0&ed=1`. Use the actual certificate coordinates. A 200 response alone cannot establish trust. Verify signatures, origin, effective freshness and the proof against the expected head through the approved reader. A snapshot change during a follow-up can yield 503. Do not combine objects from different snapshots. No GET triggers a signature, repairs storage or contacts a private peer.

## Change cadence and recover the producer

1. Record the current log identity, head, serving prefix and reader freshness requirements. Keep the log, keys, stores and trust approval unchanged. For example, change only `public.ldpCheckpointInterval` from `5m` to `15m` when the freshness budget permits.
2. Recheck the complete configuration. Stop the CA cleanly and reopen it on the same stores with the new configuration. Do not initialize an existing store. This procedure assumes a restart. It makes no hot-reload claim.
3. Confirm that standalone issuance and C2SP advance without waiting for the LDP interval. Check the next eligible selection and active list. An initial selection, a new landmark, closure or approaching expiry can require earlier promotion. Reattestation at a fixed size must preserve the root and position count while changing the signed envelope.
4. If the mirror was unavailable at startup, an expired response stays unavailable until supervised refresh succeeds. A stored certificate and an independently valid CRL can remain readable. Verify issuance readiness separately after restoring the peer. Refresh alone does not reopen a failed issuance gate.

[Independent selection](../../certificates/ca/mtc_ldp_selection_test.go) changes the schedule on a replacement publication service and checks early selection, closed logs and same-size updates. [Cold restart](../../certificates/ca/mtc_continuity_test.go) reopens after expiry, checks the outage and verifies both renewed signatures. The example values above are sizing choices. The timing tests use short deadlines and controlled publication steps.

### When a mirror actually changes

A routine restart uses the existing mirror. For an approved replacement on a nonempty log, stop the issuer and synchronize the replacement first. Keep the authority and log identities, capacity and protocol mode unchanged. Provision the replacement mirror key independently. Approve the new policy and digest covering that identity before applying the change. Keep both configuration files and the exact binary note. The [mirror lifecycle test](../../certificates/ca/mtc_mirror_change_test.go) exercises these command forms with the local service offline during preparation.

```sh
bigfoot-ca mtc prepare-mirror "$OLD_CONFIG" "$REPLACEMENT_MIRROR_CONFIG" "$MIRROR_PASSWORD_FILE" > "$CHECKPOINT_NOTE"
```

Check the exit status. If the preparation result was lost, observe the prepared note without repeating the signing operation. Use a separate output file.

```sh
bigfoot-ca mtc read-mirror-checkpoint "$REPLACEMENT_MIRROR_CONFIG" > "$OBSERVED_NOTE"
```

After verifying the note, start the prepared mirror and reference its endpoint in the approved replacement CA configuration. Use the exact verified note as `CHECKPOINT_NOTE`. Apply the change once and inspect the returned authority identity before reopening with the replacement configuration.

```sh
bigfoot-ca mtc change-mirror "$OLD_CONFIG" "$NEW_CONFIG" "$CHECKPOINT_NOTE"
```

## Hand over a shared SQL authority

All database operations use NoSQL. For a new deployment, provision distinct targets and separate initialization and runtime principals. Check the target digests with `SQLAuthorityTargetDigest`. Initialize the empty signing view with `InitializeEmptyMTCSQLView`, obtain its domain ID with `MTCSQLDomainID`, and pass it to `InitializeEmptySQLAuthority`. If lifecycle state is enabled, initialize its separate state and anchor targets before binding the authority. See the [shared family setup](../../certificates/ca/mtc_family_shared_test.go) and the [single-log lifecycle setup](../../certificates/ca/sql_mtc_config_real_services_test.go). Never repeat empty initialization during handover.

1. Stop and drain the current CA owner. Preserve its configured authority, view and lifecycle stores. Keep SQL infrastructure failover under the database operator's control.
2. Open the replacement with the runtime principal and the same approved identities and targets. The service must acquire the authority lease and advance its durable owner generation. Refuse writes if the lease, generation or publication confirmation cannot be verified. Do not edit session records or clear a fence by hand.
3. Check the current log and compare the retained signed checkpoint, v3 response and certificate with the pre-handover state. Verify the old owner can no longer publish. A fresh public read can still succeed after lease loss. ACME POST-as-GET consumes a nonce and cannot serve as a read-only health probe.

The shared tests exercise PostgreSQL and MySQL owner restart, stale or lost authority and retained reads. They do not qualify database replication or an infrastructure election. They require fresh isolated NoSQL targets and explicit fixture credentials. A skipped engine supplies no evidence.

## Distinguish failures before intervening

| Symptom | Action |
| --- | --- |
| Historical bitmap missing | Use the universal partition for that block. A subsequent verified partial index can optimize covered sizes only. A malformed stored index is an error. Never reset the reader's head to restore this optimization. |
| Visible v3 envelope missing or damaged | With a valid exact publication receipt, the supervised producer can reselect from confirmed state. GET stays closed until publication succeeds. Conflicting valid records or a visible envelope with a missing receipt require investigation. Preserve both records. |
| Frontier unavailable | The v3 reader checks the supplied common prefix against its protected head. A missing local optimization never permits a new bootstrap. If the producer's durable append frontier is damaged, stop writing and restore a coherent journal under the same identity. The public bitmap cannot replace it. |
| Historical proof nodes absent | The affected range cannot be proved from the bitmap or from signatures alone. Restore the required nodes from an independently checked journal backup and verify against the retained root before reuse. Preserve coverage for every still-supported size. There is no implicit pruning or reconstruction command. |
| Protected reader anchor lost or inconsistent | Suspend acceptance for that trust domain. Retain the configuration and independent backup. Follow the [reader recovery procedure](reader.md). A producer checkpoint, inventory report or new empty reader store cannot replace independent authority. |

## Reproduce the operational checks

From the `certificates` module with Go 1.27, supply the absolute paths of the built executables in `BIGFOOT_CA_BIN` and `BIGFOOT_MTC_CLI_BIN`. The following checks use temporary local stores and real peers.

```sh
export BIGFOOT_MTC_SERVICE_BINARY="$BIGFOOT_CA_BIN"
go test -count=1 -v ./ca -run '^TestMTCServiceExecutableNonLocal$'
go test -count=1 -v ./ca -run '^Test(MTCInventoryClosedJournalAndCLI|MTCConfigCheckUUIDCLI|CAStartsMTCFromConfigurationWithRealServices|MTCIndependentLDPSelection|MTCLDPColdRestart|MTCMirrorChangeLifecycleCLI)$'
```

For the handover, run each of the following selections on its own isolated set of empty databases. The [family setup](../../certificates/ca/mtc_family_shared_test.go) lists the runtime and initialization inputs under `BIGFOOT_MTC_SQL_TEST_POSTGRES_` and `BIGFOOT_MTC_SQL_TEST_MYSQL_`. The [lifecycle setup](../../certificates/ca/sql_mtc_config_real_services_test.go) also requires separate state and anchor targets. Confirm that both engine subtests actually run.

```sh
go test ./ca -timeout 12m -count=1 -v -run '^TestCAMTCSharedFamilyFromConfiguration$'
go test ./ca -timeout 12m -count=1 -v -run '^TestCAStartsMTCSQLFromConfigurationWithRealServices$'
```
