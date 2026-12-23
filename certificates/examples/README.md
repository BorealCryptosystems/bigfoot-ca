# Examples

The files in this directory are inherited example configurations and
integrations. They are not a tested deployment guide for the current Bigfoot
CA source tree. Check command names, service URLs, secrets, provisioner
settings and certificate policies before use. Start from the
[root README](../../README.md) and [capability matrix](../../CAPABILITIES.md)
for the current CLI and server contracts. For Bigfoot CA 0.4.0, generate
a new configuration and [initialize a fresh authority store](../../docs/local-authority-store.md).
Do not put an initialization flag in a container restart command.

The example CA private keys and their associated certificates have been
removed, and embedded provisioner keys and passwords are now empty. They were
published in the repository history and must never be used as deployment
identities or trust anchors. Generate a fresh root, intermediate and
provisioner keys for each CA with the supported initialization workflow,
protect their private keys, and update the example paths, certificates,
fingerprints and federation references before starting a server. If a
deployment has used one of the published example keys, replace its CA
identity and re-establish trust with its clients; deleting the files from
the current tree does not revoke those certificates or erase the public Git
history.
