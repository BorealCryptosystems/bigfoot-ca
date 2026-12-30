#!/usr/bin/env python3
# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Independent peer checks for certificates issued by the live CA fixture.

Input keys are synthetic and remain in the disposable fixture directory.
Only public certificates, CRLs, transcript summaries and provenance are saved.
The 300 second subprocess guard supervises each check, not a performance SLA.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def der(path):
    data = path.read_bytes()
    match = re.fullmatch(rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----\s*", data)
    if not match:
        raise ValueError("expected exactly one public certificate")
    return base64.b64decode(re.sub(rb"\s", b"", match[1]), validate=True)


def extensions(raw):
    result = {}
    while raw:
        if len(raw) < 4:
            raise ValueError("truncated extension header")
        kind, size = int.from_bytes(raw[:2]), int.from_bytes(raw[2:4])
        if size > len(raw) - 4 or kind in result:
            raise ValueError("invalid extension length or duplicate")
        result[kind], raw = raw[4:4 + size], raw[4 + size:]
    return result


def handshake_summary(text):
    result = {}
    pattern = r"^(<<<|>>>) TLS [^,\n]+, Handshake [^\n]*\n((?:    [a-fA-F0-9 ]+\n)+)"
    for direction, encoded in re.findall(pattern, text, re.M):
        raw = bytes.fromhex(encoded)
        if len(raw) < 4 or int.from_bytes(raw[1:4]) != len(raw) - 4:
            raise ValueError("invalid handshake framing")
        side, body = ("server" if direction == "<<<" else "client"), raw[4:]
        if raw[0] == 2:
            offset = 35 + body[34]
            result["suite"] = int.from_bytes(body[offset:offset + 2])
            ext = extensions(body[offset + 5:])
            result["group"] = int.from_bytes(ext[51][:2])
            result["version"] = int.from_bytes(ext[43])
        elif raw[0] == 15:
            size = int.from_bytes(body[2:4])
            if size != len(body) - 4:
                raise ValueError("invalid CertificateVerify length")
            result[side + "_signature"] = int.from_bytes(body[:2])
            result[side + "_signature_bytes"] = size
        elif raw[0] == 25:
            raise ValueError("compressed Certificate in uncompressed comparison profile; "
                             "both peers must disable certificate compression")
        elif raw[0] == 11:
            offset = 1 + body[0]
            size = int.from_bytes(body[offset:offset + 3])
            certificates = body[offset + 3:]
            if len(certificates) != size:
                raise ValueError("invalid certificate list length")
            chain = []
            while certificates:
                size = int.from_bytes(certificates[:3])
                if len(certificates) < size + 5:
                    raise ValueError("truncated certificate")
                chain.append(digest(certificates[3:3 + size]))
                extra = int.from_bytes(certificates[3 + size:5 + size])
                if len(certificates) < size + extra + 5:
                    raise ValueError("truncated certificate extensions")
                certificates = certificates[5 + size + extra:]
            result[side + "_chain"] = chain
    return result


class OpenSSLPeers:
    def __init__(self, fixture, proof):
        self.fixture, self.proof = fixture, proof
        self.binary = Path(os.environ["BIGFOOT_CONTINUITY_OPENSSL"])
        self.environment = dict(os.environ, OPENSSL_CONF=os.environ["BIGFOOT_CONTINUITY_OPENSSL_CONF"])
        self.records = []
        self.classical_only = False

    def expected_chain(self, pair, role):
        raw = (self.fixture / pair["chain"]).read_bytes()
        certificates = re.findall(rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----", raw)
        chain = [digest(der(self.fixture / pair[role]))]
        chain.extend(digest(base64.b64decode(re.sub(rb"\s", b"", cert), validate=True)) for cert in certificates)
        return chain

    def run(self, *args, data=None):
        return subprocess.run([str(self.binary), *map(str, args)], input=data,
                              capture_output=True, timeout=300, cwd=self.fixture,
                              env=self.environment)

    def trust(self, name, pairs):
        path = self.fixture / name
        path.write_bytes(b"".join((self.fixture / pair["root"]).read_bytes() for pair in pairs))
        return path

    def verify(self, pair, trust, role, expected, crl=None):
        args = ["verify", "-no-CApath", "-no-CAstore", "-CAfile", trust,
                "-untrusted", pair["chain"], "-purpose", "ssl" + role,
                "-verify_hostname", "localhost"]
        if crl:
            args += ["-CRLfile", crl, "-crl_check", "-extended_crl"]
        result = self.run(*args, pair[role])
        accepted = result.returncode == 0
        self.records.append({"kind": "x509", "pair": pair["name"], "role": role,
                             "trust": trust.name, "crl": crl, "accepted": accepted,
                             "expected": expected, "rc": result.returncode})
        if accepted != expected:
            raise AssertionError(result.stderr.decode(errors="replace")[-1500:])
        if not expected and crl and b"certificate revoked" not in result.stderr:
            raise AssertionError("CRL rejection did not identify revocation")

    def connect(self, port, pair, trust):
        args = ["s_client", "-connect", "127.0.0.1:" + str(port),
                                  "-servername", "localhost", "-verify_hostname", "localhost",
                                  "-verify_return_error", "-CAfile", trust,
                                  "-no-CApath", "-no-CAstore", "-cert", pair["client"],
                                  "-key", pair["client_key"], "-cert_chain", pair["chain"],
                                  "-tls1_3", "-no_tx_cert_comp", "-no_rx_cert_comp",
                                  "-groups", "SecP384r1MLKEM1024",
                                  "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-msg", "-ign_eof"]
        if self.classical_only:
            args += ["-sigalgs", "ecdsa_secp256r1_sha256"]
        return self.run(*args, data=b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")

    def server_command(self, port, pair, trust, crl):
        args = [str(self.binary), "s_server", "-accept", "127.0.0.1:" + str(port),
                "-cert", pair["server"], "-key", pair["server_key"],
                "-cert_chain", pair["chain"], "-CAfile", trust,
                "-no-CApath", "-no-CAstore", "-Verify", "8", "-verify_return_error",
                "-tls1_3", "-no_tx_cert_comp", "-no_rx_cert_comp",
                "-groups", "SecP384r1MLKEM1024",
                "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-no_ticket", "-www"]
        if crl:
            args += ["-CRL", crl, "-crl_check", "-extended_crl"]
        return args

    def mtls(self, server_pair, client_pair, server_trust, client_trust, expected, crl=None):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        args = self.server_command(port, server_pair, server_trust, crl)
        with (self.fixture / "server.stdout").open("wb") as out, (self.fixture / "server.stderr").open("wb") as err:
            process = subprocess.Popen(list(map(str, args)), stdout=out, stderr=err,
                                       cwd=self.fixture, env=self.environment)
            try:
                until = time.monotonic() + 300
                while True:
                    if process.poll() is not None:
                        raise RuntimeError("independent TLS server exited before readiness")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                            break
                    except OSError:
                        if time.monotonic() >= until:
                            raise TimeoutError("independent TLS server readiness")
                        time.sleep(0.02)
                result = self.connect(port, client_pair, client_trust)
                text = result.stdout.decode(errors="replace")
                accepted = "HTTP/1.0 200" in text or "HTTP/1.1 200" in text
                record = {"kind": "mtls", "server": server_pair["name"], "client": client_pair["name"],
                          "server_trust": server_trust.name, "client_trust": client_trust.name,
                          "crl": crl, "expected": expected, "accepted": accepted,
                          "classical_only": self.classical_only,
                          "certificate_compression": "disabled for bidirectional DER comparison",
                          "rc": result.returncode, "diagnostic": result.stderr.decode(errors="replace")[-1800:]}
                if accepted:
                    summary = handshake_summary(text)
                    required = {"version", "suite", "group", "server_signature",
                                "client_signature", "server_chain", "client_chain"}
                    if missing := required.difference(summary):
                        raise ValueError("incomplete TLS transcript: " + ", ".join(sorted(missing)))
                    schemes = {"ECDSA": 0x0403, "ML-DSA-65": 0x0905, "SLH-DSA-SHA2-128f": 0x0912}
                    assert summary["version"] == 0x0304 and summary["suite"] == 0x1302
                    assert summary["group"] == 0x11ED
                    assert summary["server_signature"] == schemes[server_pair["profile"]]
                    assert summary["client_signature"] == schemes[client_pair["profile"]]
                    assert summary["server_chain"] == self.expected_chain(server_pair, "server")
                    assert summary["client_chain"] == self.expected_chain(client_pair, "client")
                    record.update(summary)
                self.records.append(record)
                if accepted != expected:
                    raise AssertionError(result.stderr.decode(errors="replace")[-1500:])
                if not expected and crl:
                    err.flush()
                    if b"certificate revoked" not in (self.fixture / "server.stderr").read_bytes():
                        raise AssertionError("server refusal did not identify revoked client")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=300)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)

    def campaign(self, manifest):
        pairs = {p["name"]: p for p in manifest["pairs"]}
        old = self.trust("old-trust.pem", [pairs["e1"]])
        dual = self.trust("dual-trust.pem", [pairs["e1"], pairs["e3"]])
        third = self.trust("third-trust.pem", [pairs["e3"]])
        pq_dual = self.trust("pq-dual-trust.pem", [pairs["e3"], pairs["e4"]])
        fourth = self.trust("fourth-trust.pem", [pairs["e4"]])
        for pair in pairs.values():
            own = self.trust(pair["name"] + "-trust.pem", [pair])
            wrong = old if (self.fixture / pair["root"]).read_bytes() == fourth.read_bytes() else fourth
            for role in ["server", "client"]:
                self.verify(pair, own, role, True, pair["list"])
                self.verify(pair, wrong, role, False)
            self.mtls(pair, pair, own, own, True)
        for previous, target, prior_trust, overlap, new_trust in [
                (pairs["e1"], pairs["e3"], old, dual, third),
                (pairs["e3"], pairs["e4"], third, pq_dual, fourth)]:
            self.mtls(target, previous, overlap, overlap, True)
            self.mtls(previous, target, overlap, overlap, True)
            self.mtls(target, target, prior_trust, new_trust, False)
            self.mtls(target, target, new_trust, prior_trust, False)
            self.mtls(previous, target, new_trust, new_trust, False)
            self.mtls(target, previous, new_trust, new_trust, False)
            for role in ["server", "client"]:
                self.verify(previous, new_trust, role, False)
                self.verify(target, overlap, role, True)
        # Original leaf remains valid under the recertified issuer path;
        # the retired anchor alone cannot establish this new path.
        for name in ("e3-recert", "e3-alternative"):
            self.mtls(pairs[name], pairs[name], fourth, fourth, True)
            self.mtls(pairs[name], pairs[name], third, fourth, False)
            self.mtls(pairs[name], pairs[name], fourth, third, False)
        self.mtls(pairs["e4-cross"], pairs["e4-cross"], fourth, fourth, False)
        for role in ["server", "client"]:
            self.verify(pairs["e1"], old, role, False, pairs["e1"]["revoked_list"])
        self.mtls(pairs["e3"], pairs["e1"], dual, dual, False, pairs["e1"]["revoked_list"])


def main():
    if sys.flags.optimize:
        raise RuntimeError("proof assertions must remain enabled")
    fixture, proof = map(Path, sys.argv[1:])
    proof.mkdir(parents=True, exist_ok=False)
    manifest = json.loads((fixture / "manifest.json").read_text())
    backend = os.environ.get("BIGFOOT_CONTINUITY_BACKEND", "openssl")
    if backend == "wolfssl":
        from continuity_wolf import WolfPeers
        peers = WolfPeers(fixture, proof)
    elif backend == "wolfssl-server":
        from continuity_wolf_server import WolfServerPeers
        peers = WolfServerPeers(fixture, proof)
    elif backend == "openssl":
        peers = OpenSSLPeers(fixture, proof)
    else:
        raise ValueError("unsupported peer backend")
    outcome = "FAIL"
    try:
        if manifest.get("kind") == "dn":
            from continuity_dn import check
            check(peers, backend)
        else:
            peers.campaign(manifest)
        outcome = "PASS" if backend == "openssl" else "PASS_SCOPED"
    finally:
        # Exact public artifacts are retained; private peer keys and raw server
        # output stay in the fixture that the Go integration test removes.
        public = {}
        names = set(manifest.get("files", []))
        for pair in manifest.get("pairs", []):
            for field in ["root", "issuer", "parent_crl", "chain", "server", "client", "list", "revoked_list"]:
                if pair.get(field):
                    names.add(pair[field])
        for name in sorted(names):
            # The manifest is produced by the local fixture; additionally
            # refuse paths that could escape either public output directory.
            if Path(name).name != name or name.endswith(".key"):
                raise ValueError("invalid public artifact name")
            shutil.copyfile(fixture / name, proof / name)
            public[name] = digest((proof / name).read_bytes())
        result = {"result": outcome, "backend": backend, "binary_sha256": digest(peers.binary.read_bytes()),
                  "source": os.environ["BIGFOOT_CONTINUITY_SOURCE"], "authority": manifest["authority"],
                  "hierarchy": manifest["hierarchy"], "records": peers.records, "public_files": public}
        if backend == "wolfssl":
            result["wolf_native_sha256"] = digest(peers.native.read_bytes())
            result["wolf_observed_sha256"] = digest(peers.observed.read_bytes())
        if backend == "wolfssl-server":
            result["wolf_server_sha256"] = digest(peers.server.read_bytes())
        if backend == "wolfssl" and manifest.get("kind") == "dn":
            result["wolf_verify_sha256"] = digest(Path(os.environ["BIGFOOT_CONTINUITY_WOLF_VERIFY"]).read_bytes())
        result["pairs"] = [{k: v for k, v in pair.items() if not k.endswith("_key")} for pair in manifest.get("pairs", [])]
        (proof / "result.json").write_text(json.dumps(result, indent=2))
        print(json.dumps({"result": outcome, "hierarchy": manifest["hierarchy"], "checks": len(peers.records)}))


if __name__ == "__main__":
    main()
