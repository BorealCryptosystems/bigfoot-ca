# Public X.509 test certificate

`slh-dsa-sha2-128s-self.pem` contains only a public, synthetic self-signed
certificate for `bigfoot-s02.example.invalid`. It was generated locally with
OpenSSL 3.5.5 on 8 December 2026 using a freshly generated
`SLH-DSA-SHA2-128s` key passed through a process pipe. The private key was
never written to this directory or included in the fixture. SHA-256 of the PEM:
`12801842AA8965320C4B231A968833A117B81BC9D3D6350338BF39A3CE98E28A`.

`slh-dsa-sha2-128s-request.pem` is a public PKCS#10 request made with the
same procedure and an independent ephemeral key. SHA-256 of the PEM:
`5CA6E8358BF3002A8C7543738CFBB987603282093FDF978A0C21744F015D2C79`.

Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0.
