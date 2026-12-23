<!-- Copyright 2026 BorealCryptosystems; SPDX-License-Identifier: Apache-2.0 -->

# Bigfoot CA Helm chart

This chart deploys Bigfoot CA with paths under `/home/bigfoot`, the
`BIGFOOTPATH` environment variable and the `bigfoot-ca` executable. It does
not install the upstream executables. The chart expects images built from
this source tree; the default `bigfoot-ca:dev` and
`bigfoot-ca-bootstrap:dev` tags refer to local development images.

For Bigfoot CA 0.4.0, provision a fresh persistent volume. Before starting
a static local authority, run the server once with `--initialize-local-store`
against its empty store, using the same configuration, mounted secrets
and service identity in isolation. Stop that process before starting the
workload. Do not persist the flag in the deployment or use it with restored
data. See [local store initialization](../../docs/local-authority-store.md).
The example images use CGO-disabled builds and exclude the OpenSSL Brainpool
profiles and PKCS #11.

Build from the repository root:

```sh
docker build -f certificates/docker/Dockerfile -t bigfoot-ca:dev .
docker build -f charts/bigfoot-ca/bootstrap/Dockerfile -t bigfoot-ca-bootstrap:dev .
```

Load both images into the target Kubernetes cluster, or set `image.repository`,
`image.tag`, `bootstrap.image.repository` and `bootstrap.image.tag` to images
that the cluster can retrieve. Create a values file with
`bigfoot ca init --helm` or configure the chart values directly. The generated
file contains private keys but leaves `inject.secrets.ca_password` and
`inject.secrets.provisioner_password` empty. Set both to the base64 encoding
of the corresponding passwords before installation; the CA cannot open its
encrypted keys without them. Protect the resulting values file and Helm
release history as sensitive material. Install under a distinct release name
and namespace as appropriate:

```sh
helm install bigfoot-ca ./charts/bigfoot-ca -f values.yaml
```

The API and ACME use separate HTTPS listeners. Set `ca.address`,
`ca.acmeAddress` and `ca.acmePublicURL` explicitly for bootstrap, or set
`address`, `acmeAddress` and `acmePublicURL` in an injected `ca.json`.
`service.targetPort` and `service.acmeTargetPort` must match the respective
listen ports. The Service exposes them at `service.port` and
`service.acmePort`. When using Ingress, configure `/acme` and
`/2.0/acme` paths; the template sends those paths to the ACME service
port and all other paths to the API service port. The external HTTPS Host
must match `acmePublicURL`, including its port when the public ACME Service
is reached directly on a nonstandard port. `bigfoot ca init --helm` requires
`--acme-address` and `--acme-public-url`. `--with-ca-url` remains the API
URL in `defaults.json`. In bootstrap mode, `ca init` adds the host of
`ca.acmePublicURL` to the generated HTTPS certificate's DNS or IP names when
it is absent from `ca.dns`; the first configured name and API URL remain
unchanged. This also covers the default `ca.example.com` origin. When using
an injected configuration or existing certificate, verify its SAN covers the
published ACME origin before serving traffic.

`ca.role` must agree with the authority configuration. For an MTC authority,
set `ca.role: mtc` and inject a `ca.json` containing an `mtc` object, or supply
an existing configuration Secret with that object. The built-in bootstrap job
creates a classic authority and cannot be used with `ca.role: mtc`. Helm cannot
inspect the contents of an existing configuration Secret; verify its role
before installing or upgrading the release.

The chart refuses `ingress.enabled` together with strict client certificate
authentication. A path-routing Ingress terminates the external TLS
connection, so the CA cannot see the external client's TLS certificate.
Even if a controller presents its own certificate to both HTTPS backends,
the CA authenticates the controller rather than the external client. Expose
the two HTTPS listeners through a network path that preserves each client's
TLS connection and does not require inspecting encrypted URL paths. An HTTP
header carrying a client certificate is not the CA's TLS client identity.

When `ca.json` sets `requireClientCertificate` to true or
`tls.clientAuth.mode` to `requireAndVerify`, the default Kubernetes
HTTPS probes cannot authenticate and must be replaced. For an
injected `ca.json`, the chart refuses to render until both
`ca.probes.liveness` and `ca.probes.readiness` are explicit `exec` probes.
For an externally supplied or bootstrapped `ca.json`, set
`ca.probes.strictClientAuth: true` as well; the chart cannot inspect that
configuration. Mount an already issued client certificate and key from a
Kubernetes Secret readable by the CA container. The chart does not issue
that identity. Readiness and the Helm test require the exact client
certificate in the CA's issuance register and a successful revocation check.
The example assumes that `root_ca.crt` authenticates the HTTPS service,
and that the probe and test images support the selected TLS profile.
The test Pod uses its own curl image and a fixed CA file at
`/etc/bigfoot-ca/root_ca.crt`. If this file cannot authenticate the service
or either curl lacks the required signature schemes, adapt the probes and
test Pod before deployment. Verify both the public name and the cluster
service DNS name against the service certificate. The following values
configure probes for an already configured strict CA.

```yaml
ca:
  probes:
    strictClientAuth: true
    testClientIdentitySecret: ca-probe-client
    liveness:
      exec:
        command:
          - /usr/bin/curl
          - --fail
          - --silent
          - --show-error
          - --cacert
          - /home/bigfoot/certs/root_ca.crt
          - --cert
          - /home/bigfoot/probe/tls.crt
          - --key
          - /home/bigfoot/probe/tls.key
          - --resolve
          - ca.example.com:9000:127.0.0.1
          - https://ca.example.com:9000/livez
    readiness:
      exec:
        command:
          - /usr/bin/curl
          - --fail
          - --silent
          - --show-error
          - --cacert
          - /home/bigfoot/certs/root_ca.crt
          - --cert
          - /home/bigfoot/probe/tls.crt
          - --key
          - /home/bigfoot/probe/tls.key
          - --resolve
          - ca.example.com:9000:127.0.0.1
          - https://ca.example.com:9000/health
extraVolumes:
  - name: probe-client
    secret:
      secretName: ca-probe-client
      defaultMode: 0440
extraVolumeMounts:
  - name: probe-client
    mountPath: /home/bigfoot/probe
    readOnly: true
```

The Helm connection test also calls `/health` over HTTPS. In strict mode,
set `ca.probes.testClientIdentitySecret: ca-probe-client` to mount the same
existing Secret in the test Pod. It must contain `tls.crt` and `tls.key`.
The chart refuses to render a strict connection test without this Secret
name. Maintain and rotate this identity together with the probe identity;
the chart does not create or renew it.
The test Pod uses `podSecurityContext` with a non-root UID/GID and `fsGroup`;
the chart refuses strict mode when these values are absent or root. The
default UID 100 and GID/`fsGroup` 101 let that process read the mounted
Secret's group-readable `0440` files. If you customize the pod identity,
retain a compatible non-root user and group.

Replace the server name, port, Secret and paths with the deployed values.
The certificate must chain to a configured client trust root and have
`clientAuth` usage. The liveness request to `/livez` tests only whether the
HTTP process responds after TLS and client-certificate authentication; it
does not check the database, HSM or certificate revocation. In strict mTLS
mode, an otherwise valid but revoked client certificate can therefore read
this constant liveness response; all other HTTPS routes check revocation
for each request. Readiness on `/health` requires a 200 response. During a
configuration reload, new business requests and readiness receive 503 while
liveness remains 200.
The CA logs when reload admission closes and its elapsed duration when it
reopens or fails. Monitor these diagnostics and choose an alert threshold
for the deployment; the chart does not infer a safe duration from probe
timing. A liveness 200 during reload is not evidence that ACME or the API
is ready.
Set probe timing according to the measured deployment latency. Custom
images must contain the command used by their exec probes.
Keep the mounted client identity valid and rotate the Secret before
expiration. Kubernetes updates a mounted Secret asynchronously; plan a
validity overlap so both certificate and matching key are available during
rotation. The exec probe reads the files on each invocation. Do not put
the private key in chart values or a ConfigMap.

The chart supports injection, existing secrets and the bootstrap job. The
bootstrap image includes `bigfoot` and `kubectl`, and the job writes private
keys to a Kubernetes Secret rather than a ConfigMap. The service account,
storage, certificate paths and generated object names use Bigfoot names.
The default pod identity is UID 100, GID 101, matching the two Bigfoot images;
set matching ownership and group access on existing volumes.
The bootstrap Job has no automatic retry after failure. Only bootstrap mode
creates its ServiceAccount and Role. That Role can read and update the named
CA key and password Secrets while it exists; a chart upgrade or release removal
removes it. Restrict access to the bootstrap identity. The chart's optional
`autocert.enabled` setting expects the
separately installed autocert webhook for the same release name.
No migration from an upstream Helm release occurs automatically.

The chart defaults to one replica with a local Badger database. For a
multi-replica classic authority, set `ca.role: classic`,
`ca.db.backend: postgresql` or `mysql`, and configure the same SQL backend in
`ca.json`. The SQL schema and authority role must be initialized by the
offline Bigfoot command before the CA starts. A MTC authority uses
`ca.role: mtc` and exactly one replica, including when its AuthDB is SQL.
The server also enforces the durable role and exclusive MTC SQL ownership;
Helm values describing an external config must match that config. SQL PoP and
MTC capabilities remain unavailable until their integration qualification.

Badger value-log compaction runs periodically while the authority serves.
If an HTTPS listener fails during a compaction call, the listeners close,
but the compaction call has no cancellation or duration bound: `Run` may
delay reporting the failure indefinitely. Configure an external health
supervisor to detect loss of both listeners and restart the process when
needed. This documented Badger limitation does not describe the SQL
backends. Stopping Badger while a compaction call is active also waits for
that call; no fixed shutdown duration is guaranteed.

The chart templates and initial values are adapted from the upstream chart at
revision `267870d6738bdf2886bd20189a27130a31e10441`, under Apache-2.0. The
upstream licence is preserved as `LICENSE.upstream`; the [root README](../../README.md)
identifies the fork's origin. Bigfoot adaptations rename
the chart, executable, image, environment, Kubernetes resources and data paths;
the bootstrap image and private key Secret handling were added for this fork.
The upstream chart metadata credited Mariano Cano as maintainer; Bigfoot chart
maintenance is independent.
