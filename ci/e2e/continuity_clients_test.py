# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Parser tests only; real peer exchanges remain the interoperability proof."""

import unittest

from continuity_clients import digest, handshake_summary


def transcript(direction, kind, body):
    wire = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return f"{direction} TLS 1.3, Handshake [length {len(wire):04x}]\n    {wire.hex(' ')}\n"


def certificate_message(leaf):
    entry = len(leaf).to_bytes(3, "big") + leaf + b"\0\0"
    return b"\0" + len(entry).to_bytes(3, "big") + entry


class TranscriptTests(unittest.TestCase):
    def test_both_chains_are_compared_from_der(self):
        server, client = b"public server DER fixture", b"public client DER fixture"
        trace = transcript("<<<", 11, certificate_message(server))
        trace += transcript(">>>", 11, certificate_message(client))
        self.assertEqual(handshake_summary(trace), {
            "server_chain": [digest(server)], "client_chain": [digest(client)]})

    def test_compression_is_explicitly_outside_comparison_profile(self):
        for direction in ("<<<", ">>>"):
            with self.subTest(direction=direction), self.assertRaisesRegex(ValueError, "compressed Certificate"):
                handshake_summary(transcript(direction, 25, b"\0\1\0\0\1\0\0\1x"))

    def test_truncated_certificate_is_refused(self):
        body = certificate_message(b"public DER")[:-1]
        with self.assertRaisesRegex(ValueError, "certificate list length"):
            handshake_summary(transcript("<<<", 11, body))

    def test_truncated_frame_is_refused(self):
        with self.assertRaisesRegex(ValueError, "handshake framing"):
            handshake_summary("<<< TLS 1.3, Handshake [length 0005]\n    0b 00 00 02 00\n")


if __name__ == "__main__":
    unittest.main()
