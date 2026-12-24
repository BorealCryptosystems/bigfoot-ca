# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Generate an isolated go test -overlay for the ACME process-kill fixture."""

import json
import pathlib
import sys


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise SystemExit("component instrumentation point changed")
    return source.replace(old, new)


source = pathlib.Path(__file__).resolve().parents[4] / "crypto/composite/composite.go"
output = pathlib.Path(sys.argv[1]).resolve(strict=True)
if not output.is_dir() or output == source.parent:
    raise SystemExit("provide an isolated output directory")
text = source.read_text(encoding="utf-8")
text = replace_once(text, 'import (', 'import (\n"os"\n"path/filepath"\n"strings"')
text = replace_once(text, 'digest := spec.traditionalDigest(rep)\n\tvar traditional []byte',
                    'recordTestComponent("pq")\n digest := spec.traditionalDigest(rep)\n\tvar traditional []byte')
text = replace_once(text, 'sig := append(pq, traditional...)',
                    'recordTestComponent("traditional")\n sig := append(pq, traditional...)')
text += r"""
func recordTestComponent(part string) {
    stage := os.Getenv("BIGFOOT_TEST_POP_STAGE")
    dir := os.Getenv("BIGFOOT_TEST_POP_CRASH_DIR")
    if dir == "" || (stage != "activation" && stage != "business" && stage != "recovery") {
        return
    }
    f, err := os.OpenFile(filepath.Join(dir, "counts"), os.O_APPEND | os.O_CREATE | os.O_WRONLY, 0600)
    if err != nil {panic(err)}
    if _, err := f.WriteString(stage + "-" + part + "\n"); err != nil {panic(err)}
    if err := f.Close();err != nil {panic(err)}
    if part == "pq" && stage == "business" && strings.HasPrefix(os.Getenv("BIGFOOT_TEST_POP_CRASH_PHASE"),"between-") {
        if err:=os.Rename(filepath.Join(dir,"engaged"),filepath.Join(dir,"phase.json"));err != nil {panic(err)}
        select {}
    }
}
"""
replacement = output / "instrumented.go"
replacement.write_text(text, encoding="utf-8")
replacements = {str(source): str(replacement)}

# A count after the commit observes recovery as well as the original
# request. Phase markers in the child alone do not see recovery writes.
def instrument_commit(relative, boundary, event):
    original = source.parents[2] / relative
    code = original.read_text(encoding="utf-8")
    code = replace_once(code, "import (", 'import (\n"os"\n"path/filepath"')
    code = replace_once(code, boundary, f'recordTestCommit("{event}")\n' + boundary)
    code += r"""
func recordTestCommit(event string) {
    dir := os.Getenv("BIGFOOT_TEST_POP_CRASH_DIR")
    stage := os.Getenv("BIGFOOT_TEST_POP_STAGE")
    if dir == "" || (stage != "business" && stage != "recovery") {
        return
    }
    f, err := os.OpenFile(filepath.Join(dir, "counts"), os.O_APPEND | os.O_CREATE | os.O_WRONLY, 0600)
    if err != nil {panic(err)}
    if _, err := f.WriteString(event + "\n"); err != nil {panic(err)}
    if err := f.Close(); err != nil {panic(err)}
}
"""
    target = output / original.name
    target.write_text(code, encoding="utf-8")
    replacements[str(original)] = str(target)


instrument_commit("certificates/db/db.go",
                  "return nil\n}\n\n// StoreRenewedCertificate stores",
                  "commit-authority")
instrument_commit("certificates/acme/db/nosql/pop_publish.go",
                  "return db.getPoPOrder(ctx, orderID)",
                  "commit-published")
(output / "overlay.json").write_text(
    json.dumps({"Replace": replacements}), encoding="utf-8"
)
