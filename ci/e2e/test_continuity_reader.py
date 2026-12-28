# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Unit tests of the proof reader, not substitutes for peer interoperability."""

import tempfile
import unittest
from pathlib import Path

from continuity_clients import der, extensions, handshake_summary


class ReaderTests(unittest.TestCase):
    def test_certificate_verify(self):
        text = "<<< TLS 1.3, Handshake [public]\n    0f 00 00 05 09 05 00 01 aa\n"
        self.assertEqual(handshake_summary(text),
                         {"server_signature": 0x905, "server_signature_bytes": 1})

    def test_corrupt_transcripts(self):
        for frame in ("0f 00 00 06 09 05 00 01 aa", "0f 00 00 05 09 05 00 02 aa",
                      "0b 00 00 04 00 00 00 02", "0b 00 00 07 00 00 00 03 00 00 01"):
            with self.subTest(frame=frame), self.assertRaises(ValueError):
                handshake_summary("<<< TLS 1.3, Handshake [public]\n    " + frame + "\n")

    def test_extension_boundaries(self):
        self.assertEqual(extensions(bytes.fromhex("002b00020304")), {43: bytes.fromhex("0304")})
        for raw in ("002b", "002b00030304", "002b00020304002b00020304"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                extensions(bytes.fromhex(raw))

    def test_public_certificate_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "public.pem"
            certificate = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
            path.write_bytes(certificate)
            self.assertEqual(der(path), b"a")
            for raw in (certificate * 2, certificate.replace(b"CERTIFICATE", b"PRIVATE KEY")):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    der(path)


if __name__ == "__main__":
    unittest.main()
