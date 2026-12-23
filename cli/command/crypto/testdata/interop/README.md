<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Independent composite KEM exchanges

The Java driver uses the public JCA services of Bouncy Castle 1.87. It
starts a local Go peer and exercises all twelve composite KEM OIDs from
`1.3.6.1.5.5.7.6.55` through `1.3.6.1.5.5.7.6.66` in order. Both sides
generate their own keys, import the opposite SPKI, encapsulate, decapsulate
and compare SHA-256 digests of the 32-byte shared secrets. Both also import
the opposite PKCS#8 and use it for decapsulation. No external KDF is applied.
An unsupported private form fails the overall run. This test covers the KEM
protocol and key formats. It does not exercise ACME, a KMS or issuance.

Use only trusted local processes in an isolated environment. Private
synthetic keys traverse the pipes between the two processes. Never run the
Go peer directly in a terminal or record its standard output. Only the Java
driver emits human-readable results. The fixture uses no persistent test
keys. Runtime memory copies may outlive their immediate use.

## Dependencies

Use JDK 17, the workspace Go version and the
[OpenSSL 3 software build](../../../../../docs/composite-profiles.md).
The independent test provider is [bcprov-jdk18on 1.87](https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar).
The provider's [MIT license](https://github.com/bcgit/bc-java/blob/r1rv87/LICENSE.html)
and [published checksums](https://downloads.bouncycastle.org/java/docs/CHECKSUMS-1.87.csv)
apply. The JAR is separate from the product and the Go dependency graph.
Supply an unmodified copy and check its digest before compiling or
executing the driver.

From the workspace root, set `BC_JAR` to the absolute path of the provider
and `OUT` to a new private build directory under your control.

```sh
set -eu
umask 077
mkdir "$OUT"
printf '%s  %s\n' 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa "$BC_JAR" | sha256sum -c -
src=cli/command/crypto/testdata/interop
CGO_ENABLED=1 go build -tags bigfoot_openssl -o "$OUT/peer" "$src/peer.go"
javac -classpath "$BC_JAR" -d "$OUT" "$src/CompositeInterop.java"
java -classpath "$OUT:$BC_JAR" CompositeInterop "$OUT/peer"
```

On Windows the Java classpath separator is `;`. When the Go peer runs in
a local Linux container, replace the last argument with
`wsl.exe -- docker exec -i CONTAINER /absolute/path/to/peer`. Never allocate
a pseudo-terminal. Success requires twelve lines reporting both SPKI and
KEM directions, both PKCS#8 imports marked `ok` and exit status zero.
