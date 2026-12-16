<!-- Copyright 2026 BorealCryptosystems; SPDX-License-Identifier: Apache-2.0 -->

# Bigfoot CA Helm chart

This chart deploys Bigfoot CA with paths under `/home/bigfoot`, the
`BIGFOOTPATH` environment variable and the `bigfoot-ca` executable. It does
not install the upstream executables. The chart expects images built from
this source tree; the default `bigfoot-ca:dev` and
`bigfoot-ca-bootstrap:dev` tags refer to local development images.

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

The chart templates and initial values are adapted from the upstream chart at
revision `267870d6738bdf2886bd20189a27130a31e10441`, under Apache-2.0. The
upstream licence is preserved as `LICENSE.upstream`; the [root README](../../README.md)
identifies the fork's origin. Bigfoot adaptations rename
the chart, executable, image, environment, Kubernetes resources and data paths;
the bootstrap image and private key Secret handling were added for this fork.
The upstream chart metadata credited Mariano Cano as maintainer; Bigfoot chart
maintenance is independent.
