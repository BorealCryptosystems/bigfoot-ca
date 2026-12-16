# Contributors and upstream attribution

Bigfoot CA is maintained by BorealCryptosystems. The [root README](README.md)
identifies its upstream origins. Original module licenses, source notices and
historical changelogs remain in the repository and preserve authorship.

The `crypto/internal/slhcore` package includes locally adapted source from
[Trail of Bits go-slh-dsa](https://github.com/trailofbits/go-slh-dsa). Its
[package README](crypto/internal/slhcore/README.md) describes the revision and
adaptations; its BSD-3-Clause license and source notices are retained.

The [`crypto/mtctls`](crypto/mtctls/) package adapts Go `crypto/tls` and scoped
uTLS portability code. Its BSD-style [`LICENSE`](crypto/mtctls/LICENSE) and
[`LICENSE-UTLS`](crypto/mtctls/LICENSE-UTLS), plus
[`PROVENANCE.tsv`](crypto/mtctls/PROVENANCE.tsv), document their origins and
local adaptations.

The repository also includes scoped source copies of
[`golang.org/x/crypto`](third_party/xcrypto/BIGFOOT_ADAPTATIONS.md) and the
[SQL storage adapter](third_party/nosql/BIGFOOT_ADAPTATIONS.md) under
`third_party/`. Their original licenses and notices remain with those sources.
Other dependencies are declared in the module `go.mod` files. Contributions
to Bigfoot CA should preserve these attributions and add provenance for newly
incorporated code.

Individual contributors are credited through Git history and the notices
that accompany their work. No individual endorsement is implied.
