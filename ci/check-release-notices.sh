#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

failed=0
check() {
    if ! cmp -s "$1" "$2"; then
        printf 'release notice differs: %s vs %s\n' "$1" "$2" >&2
        failed=1
    fi
}

for module in certificates cli; do
    check "$module/release-notices/REPOSITORY-LICENSE" LICENSE
    check "$module/release-notices/CONTRIBUTORS.md" CONTRIBUTORS.md
    check "$module/release-notices/CRYPTO-LICENSE" crypto/LICENSE
    check "$module/release-notices/SLHCORE-LICENSE" crypto/internal/slhcore/LICENSE
    check "$module/release-notices/SLHCORE-PROVENANCE.md" crypto/internal/slhcore/README.md
    check "$module/release-notices/SLHCORE-PROVENANCE.tsv" crypto/internal/slhcore/PROVENANCE.tsv
    check "$module/release-notices/CIRCL-LICENSE" crypto/mldsa/CIRCL_LICENSE
    check "$module/release-notices/CRYPTO-BCRYPT-PBKDF-LICENSE" crypto/internal/bcrypt_pbkdf/LICENSE
    check "$module/release-notices/CRYPTO-UTFBOM-LICENSE" crypto/internal/utils/utfbom/LICENSE
    check "$module/release-notices/MTCTLS-LICENSE" crypto/mtctls/LICENSE
    check "$module/release-notices/LICENSE-UTLS" crypto/mtctls/LICENSE-UTLS
    check "$module/release-notices/MTCTLS-PROVENANCE.tsv" crypto/mtctls/PROVENANCE.tsv
    check "$module/release-notices/LINKEDCA-LICENSE" third_party/linkedca/LICENSE
    check "$module/release-notices/LINKEDCA-PROVENANCE.tsv" third_party/linkedca/PROVENANCE.tsv
    check "$module/release-notices/LINKEDCA-ADAPTATIONS.md" third_party/linkedca/BIGFOOT_ADAPTATIONS.md
    check "$module/release-notices/NOSQL-LICENSE" third_party/nosql/LICENSE
    check "$module/release-notices/NOSQL-PROVENANCE.tsv" third_party/nosql/PROVENANCE.tsv
    check "$module/release-notices/XCRYPTO-LICENSE" third_party/xcrypto/LICENSE
    check "$module/release-notices/XCRYPTO-PROVENANCE.tsv" third_party/xcrypto/PROVENANCE.tsv
    check "$module/release-notices/CLI-UTILS-LICENSE" cli-utils/LICENSE
done

check cli/release-notices/BLACKFRIDAY-LICENSE cli-utils/pkg/blackfriday/LICENSE.txt
check cli/release-notices/BCRYPT-PBKDF-LICENSE cli/pkg/bcrypt_pbkdf/LICENSE
check cli/release-notices/UTFBOM-LICENSE cli/utils/internal/utfbom/LICENSE

if [ "$failed" -ne 0 ]; then
    exit 1
fi
printf 'release notices match their sources\n'
