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
    if dir == "" || (stage != "activation" && stage != "business") {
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
(output / "overlay.json").write_text(
    json.dumps({"Replace": {str(source): str(replacement)}}), encoding="utf-8"
)
