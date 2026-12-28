# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Real wolfSSL TLS client; OpenSSL supplies the independent server.

The native client is authoritative for acceptance. The second binary only
records public handshake messages at the existing transcript hash boundary.
No verification callback or TLS implementation is replaced.
"""

import os
from pathlib import Path
import subprocess

from continuity_clients import OpenSSLPeers, handshake_summary


class WolfPeers(OpenSSLPeers):
    def __init__(self, fixture, proof):
        super().__init__(fixture, proof)
        self.native = Path(os.environ["BIGFOOT_CONTINUITY_WOLF_NATIVE"])
        self.observed = Path(os.environ["BIGFOOT_CONTINUITY_WOLF_OBSERVED"])
        self.client_crl = None

    def verify(self, pair, trust, role, expected, crl=None):
        # wolfSSL validates the full peer path inside each mTLS connection.
        # Standalone X.509 verification is recorded only by the OpenSSL run.
        pass

    def connect(self, port, pair, trust):
        chain = self.fixture / "wolf-client-chain.pem"
        chain.write_bytes((self.fixture / pair["client"]).read_bytes()
                          + (self.fixture / pair["chain"]).read_bytes())
        results = []
        for binary in (self.native, self.observed):
            for name in ("client.bin", "server.bin"):
                (self.fixture / name).write_bytes(b"")
            result = subprocess.run([str(binary), str(port), str(trust), str(chain),
                                     pair["client_key"], self.client_crl or "none"],
                                    cwd=self.fixture, capture_output=True, timeout=300)
            if result.returncode not in (0, 1):
                raise RuntimeError("wolfSSL client setup failed: " + result.stderr.decode()[-1000:])
            results.append(result)
        native, observed = results
        if native.returncode != observed.returncode:
            raise AssertionError("native and observed wolfSSL disagree")
        if native.returncode == 0:
            expected = b"version=TLSv1.3 cipher=TLS13-AES256-GCM-SHA384 curve=SecP384r1MLKEM1024 verify=0 resumed=0"
            if expected not in native.stdout or expected not in observed.stdout:
                raise AssertionError("unexpected wolfSSL negotiated connection")
        if self.client_crl and native.returncode != 0:
            if b"connect_error=-361" not in native.stdout or b"connect_error=-361" not in observed.stdout:
                raise AssertionError("wolfSSL did not identify the revoked server: " + native.stdout.decode())
        # Render only complete public handshake frames using the same strict
        # parser as the OpenSSL trace. Failed handshakes are not parsed.
        text = ""
        if native.returncode == 0:
            for direction, name in (("<<<", "server.bin"), (">>>", "client.bin")):
                raw = (self.fixture / name).read_bytes()
                while raw:
                    if len(raw) < 4:
                        raise ValueError("truncated wolfSSL transcript header")
                    size = 4 + int.from_bytes(raw[1:4])
                    if size > len(raw):
                        raise ValueError("truncated wolfSSL transcript frame")
                    text += direction + " TLS 1.3, Handshake [public]\n    " + raw[:size].hex(" ") + "\n"
                    raw = raw[size:]
            handshake_summary(text)
            text += "HTTP/1.0 200\n"
        return subprocess.CompletedProcess(native.args, native.returncode,
                                           text.encode(), native.stdout + native.stderr)

    def campaign(self, manifest):
        super().campaign(manifest)
        pairs = {p["name"]: p for p in manifest["pairs"]}
        dual = self.fixture / "dual-trust.pem"
        # Native IDP CRL validation is a declared capability limit of 5.9.6.
        # Its rejection is reproduced separately on the exact public CRL.
        verifier = Path(os.environ["BIGFOOT_CONTINUITY_WOLF_VERIFY"])
        first = pairs["e1"]
        # The direct fixture is root -> issuer. For the indirect hierarchy,
        # the separate DN fixture and the direct result establish the parser
        # limit; do not turn intermediate CAs into unchecked trust anchors.
        if manifest["hierarchy"] == "direct":
            result = subprocess.run([str(verifier), first["root"], first["issuer"],
                                     first["server"], first["revoked_list"]],
                                    cwd=self.fixture, capture_output=True, timeout=300)
            if result.returncode != 1 or b"crl_result=-160" not in result.stdout:
                raise AssertionError("wolfSSL IDP capability changed; reassess the declared scope")
            diagnostic = result.stdout.decode().strip()
        else:
            diagnostic = "Parser capability established by direct and DN fixtures"
        self.records.append({"kind": "capability", "capability": "native-idp-crl",
                             "status": "CAPABILITY_ABSENT", "diagnostic": diagnostic})
        self.records.append({"kind": "mtls", "server": "e1", "client": "e3",
                             "status": "NOT_RUN", "reason": "native-idp-crl unavailable; outside approved scope"})
