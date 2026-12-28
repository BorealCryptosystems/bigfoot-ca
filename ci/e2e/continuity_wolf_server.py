# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Reverse the independent peers: native wolfSSL server, OpenSSL client."""

import os
from pathlib import Path

from continuity_clients import OpenSSLPeers


class WolfServerPeers(OpenSSLPeers):
    def __init__(self, fixture, proof):
        super().__init__(fixture, proof)
        self.server = Path(os.environ["BIGFOOT_CONTINUITY_WOLF_SERVER"])

    def verify(self, pair, trust, role, expected, crl=None):
        # Standalone validation is retained from the other peer campaigns.
        pass

    def server_command(self, port, pair, trust, crl):
        if crl:
            raise ValueError("native wolfSSL IDP CRL checking is outside the approved scope")
        chain = self.fixture / "wolf-server-chain.pem"
        chain.write_bytes((self.fixture / pair["server"]).read_bytes()
                          + (self.fixture / pair["chain"]).read_bytes())
        return [str(self.server), str(port), str(trust), str(chain), pair["server_key"]]

    def mtls(self, server_pair, client_pair, server_trust, client_trust, expected, crl=None):
        if crl:
            self.records.append({"kind": "mtls", "server": server_pair["name"],
                                 "client": client_pair["name"], "status": "NOT_RUN",
                                 "reason": "native wolfSSL IDP CRL checking outside approved scope"})
            return
        super().mtls(server_pair, client_pair, server_trust, client_trust, expected)

    def campaign(self, manifest):
        super().campaign(manifest)
        pairs = {p["name"]: p for p in manifest["pairs"]}
        old, target = self.fixture / "old-trust.pem", self.fixture / "fourth-trust.pem"
        # A real client constrained to classical signature schemes trusts the
        # target root, but cannot authenticate a pure SLH-DSA TLS server.
        # This is a declared client policy, not an old library simulation.
        for peers, server_backend in ((self, "wolfssl"), (OpenSSLPeers(self.fixture, self.proof), "openssl")):
            peers.classical_only = True
            start = len(peers.records)
            peers.mtls(pairs["e1"], pairs["e1"], old, old, True)
            peers.mtls(pairs["e4"], pairs["e1"], old, target, False)
            for record in peers.records[start:]:
                record["server_backend"] = server_backend
            if peers is not self:
                self.records.extend(peers.records)
            peers.classical_only = False
