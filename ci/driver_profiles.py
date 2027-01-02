# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Build the actual driver matrix and statically check the Go js/wasm link."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NOSQL = "github.com/smallstep/nosql"
PRODUCT = "github.com/BorealCryptosystems/bigfoot-ca"
PACKAGES = ("./db/registry", "./authority/issuers", "./authority", "./ca")
LOCAL = {"badgerv1", "badgerv2", "bbolt"}
ADAPTER = {
    "badgerv1": "badger/v1", "badgerv2": "badger/v2", "bbolt": "bolt",
    "mysql": "mysql", "postgresql": "postgresql", "memory": "memory",
}
NATIVE = {
    "badgerv1": "github.com/dgraph-io/badger", "badgerv2": "github.com/dgraph-io/badger/v2",
    "bbolt": "go.etcd.io/bbolt", "mysql": "github.com/go-sql-driver/mysql",
    "postgresql": "github.com/jackc/pgx/v5",
}
PROFILES = {
    "full": (),
    "badgerv1": ("nobadgerv2", "nobbolt", "nomysql", "nopgx"),
    "badgerv2": ("nobadgerv1", "nobbolt", "nomysql", "nopgx"),
    "bbolt": ("nobadger", "nomysql", "nopgx"),
    "postgresql": ("nobadger", "nobbolt", "nomysql"),
    "mysql": ("nobadger", "nobbolt", "nopgx"),
    "memory": ("nosqlmemory", "nobadger", "nobbolt", "nomysql", "nopgx"),
}
WASM_DENY = (
    "github.com/chzyer/readline", "github.com/manifoldco/promptui", "golang.org/x/term",
    PRODUCT + "/cli-utils/ui", PRODUCT + "/crypto/internal/termutil",
    "github.com/miekg/pkcs11", "github.com/ThalesGroup/crypto11",
    "github.com/go-piv/piv-go", "golang.org/x/sys/unix", "golang.org/x/sys/windows",
)
GRAPH = '{{.ImportPath}}|{{join .Imports " "}}|{{join .GoFiles " "}}|{{join .CgoFiles " "}}'


def under(name, root):
    return name == root or name.startswith(root + "/")


def backend(name):
    # v2 is below the v1 import path. Match the longest path first.
    for key in ("badgerv2", "badgerv1", "bbolt", "postgresql", "mysql"):
        if under(name, NATIVE[key]):
            return key
    if name.startswith("github.com/jackc/"):
        return "postgresql"
    return None


def check_storage_edges(name, imports):
    # Traverse every edge in go list -deps. A wrapper outside NoSQL must not
    # hide the native storage dependency from a direct import check.
    if under(name, NOSQL) or backend(name):
        return
    for dep in imports:
        if under(name, PRODUCT) and any(under(dep, NOSQL + "/" + a) for a in ADAPTER.values()):
            raise ValueError("direct driver import " + name + " -> " + dep)
        if dep == "database/sql" or backend(dep):
            raise ValueError("direct driver import " + name + " -> " + dep)
        if any(under(dep, prefix) for prefix in (
            "github.com/redis/go-redis", "github.com/go-redis/redis", "go.etcd.io/etcd/client",
            "github.com/nats-io/nats.go", "github.com/go-zookeeper/zk", "github.com/hashicorp/consul/api",
            "github.com/rabbitmq/amqp091-go", "github.com/segmentio/kafka-go",
        )):
            raise ValueError("external coordination dependency " + name + " -> " + dep)


def check_graph(data, profile, wasm=False):
    expected = set(NATIVE) if profile == "full" else {profile}
    packages = {}
    for line in data.splitlines():
        name, imports, files, cgo = line.split("|")
        packages[name] = files.split()
        check_storage_edges(name, imports.split())
        if wasm and (cgo or any(under(name, p) for p in WASM_DENY)):
            raise ValueError("host dependency " + name)
        key = backend(name)
        if key and key not in expected:
            raise ValueError("excluded driver dependency " + name)
        if under(name, "github.com/dgraph-io/ristretto") and not expected & {"badgerv1", "badgerv2"}:
            raise ValueError("unexpected Ristretto")
        if under(name, NOSQL + "/internal"):
            allowed = ({"mysql", "postgresql"} if under(name, NOSQL + "/internal/sqlatomic")
                       else LOCAL)
            if not expected & allowed:
                raise ValueError("unexpected storage helper " + name)
        if wasm and name == NOSQL and set(files.split()).intersection({
            "local_keyspace.go", "idle_copy.go", "idle_inventory.go", "inspect_local.go",
        }):
            raise ValueError("native filesystem selected in NoSQL")
        if name == NOSQL + "/database":
            for dep in imports.split():
                if (backend(dep) or any(under(dep, NOSQL + "/" + a) for a in ADAPTER.values())):
                    raise ValueError("direct driver import " + name + " -> " + dep)
    for key, path in ADAPTER.items():
        if (NOSQL + "/" + path in packages) != (key in expected):
            raise ValueError("wrong adapter selection " + key)
    if wasm:
        for relative in (*PACKAGES, "./internal/wasmcheck"):
            if PRODUCT + "/certificates" + relative[1:] not in packages:
                raise ValueError("missing component " + relative)
        for name, files in packages.items():
            if under(name, PRODUCT) and set(files).intersection({
                "lock_unix.go", "lock_windows.go", "site_files.go", "file_unix.go",
                "file_windows.go", "sshagentkms.go", "signal.go",
            }):
                raise ValueError("native file selected in " + name)


class Reader:
    def __init__(self, data):
        self.rest = memoryview(data)

    def take(self, size):
        if size > len(self.rest):
            raise ValueError("truncated wasm section")
        chunk, self.rest = self.rest[:size], self.rest[size:]
        return chunk

    def uint(self):
        value = 0
        for shift in range(0, 35, 7):
            b = self.take(1)[0]
            value |= (b & 127) << shift
            if b < 128 and value < 2**32:
                return value
        raise ValueError("invalid wasm u32")

    def block(self):
        return Reader(self.take(self.uint()))

    def string(self):
        return bytes(self.take(self.uint())).decode("utf-8")


def linked_names(data):
    """Read the function-name subsection, never search arbitrary data strings."""
    module = Reader(data)
    if module.take(8) != b"\0asm\1\0\0\0":
        raise ValueError("not wasm v1")
    names = {}
    bodies = functions = imports = 0
    while module.rest:
        kind = module.take(1)[0]
        section = module.block()
        if kind == 2:
            # Go's JS ABI imports functions only.
            imports = section.uint()
            for _ in range(imports):
                if section.string() != "gojs":
                    raise ValueError("not the Go JavaScript target")
                section.string()
                if section.take(1)[0] != 0:
                    raise ValueError("unexpected host import")
                section.uint()
        if kind == 3:
            functions = section.uint()
        if kind == 10:
            bodies = section.uint()
            for _ in range(bodies):
                body = section.block()
                if not body.rest or body.rest[-1] != 11:
                    raise ValueError("invalid function body")
            if section.rest:
                raise ValueError("trailing code")
        if kind != 0 or section.string() != "name":
            continue
        while section.rest:
            sub = section.take(1)[0]
            values = section.block()
            if sub == 1:
                for _ in range(values.uint()):
                    index = values.uint()
                    if index in names:
                        raise ValueError("duplicate function name index")
                    names[index] = values.string()
                if values.rest:
                    raise ValueError("trailing function names")
    if not imports or not bodies or bodies != functions:
        raise ValueError("missing imports or code")
    return {name for i, name in names.items() if imports <= i < imports + bodies}


def check_link(data):
    names = linked_names(data)
    prefix = "github.com_BorealCryptosystems_bigfoot_ca_certificates_"
    required = {"main.linkMemory", "github.com_smallstep_nosql.New",
                "github.com_smallstep_nosql_memory.__DB_.Open",
                "github.com_smallstep_nosql_memory.__DB_.AcquireAtomicOwner"}
    required.update(prefix + s for s in (
        "db_registry.PrepareDatabaseSchema", "db_registry.InitializeDatabase",
        "db_registry.OpenDatabase", "authority_issuers.Open",
        "authority_issuers.__Catalog_.Activate", "authority_issuers.__Catalog_.SignCRL",
        "authority.__Authority_.SignWithContext", "authority.__Authority_.Revoke",
        "authority.__Authority_.PreviewIssuerRevision", "ca.__AdminClient_.ActivateIssuerRevisionWithContext",
        "ca.__AdminClient_.PopulationWithContext", "db_registry.__Guard_.ActivatePopulation",
    ))
    if required - names:
        raise ValueError("unlinked operations: " + str(sorted(required - names)))
    return sorted(required)


def negative_checks(graph, data, symbols):
    """Exercise the validators against mutations of the artifacts just built."""
    passed = []

    def reject(label, check, *args, reason=""):
        try:
            check(*args)
        except ValueError as exc:
            if reason and reason not in str(exc):
                raise
            passed.append(label)
            return
        raise ValueError("invalid evidence accepted: " + label)

    # Keep the inputs independent of the filters being checked.
    forbidden = (
        "github.com/dgraph-io/badger", "github.com/dgraph-io/badger/v2",
        "go.etcd.io/bbolt", "github.com/go-sql-driver/mysql", "github.com/jackc/pgx/v5",
        "github.com/dgraph-io/ristretto", "github.com/chzyer/readline", "golang.org/x/term",
        NOSQL + "/internal/closedcopy", "golang.org/x/sys/windows", "github.com/miekg/pkcs11",
    )
    for name in forbidden:
        reject("dependency " + name, check_graph, graph + name + "|||\n", "memory", True)
    for path in ("badger/v1", "badger/v2", "bolt", "mysql", "postgresql", "memory"):
        line = PRODUCT + "/certificates/ca|" + NOSQL + "/" + path + "||\n"
        reject("direct " + path, check_graph, graph + line, "memory", True,
               reason="direct driver import")

    for dep in ("database/sql", "github.com/jackc/pgx/v5", "github.com/go-sql-driver/mysql",
                "github.com/redis/go-redis/v9", "go.etcd.io/etcd/client/v3", "github.com/nats-io/nats.go"):
        reject("indirect " + dep, check_storage_edges, "example.org/helper", [dep])

    if len(symbols) != 16:
        raise ValueError("unexpected link coverage")
    for symbol in symbols:
        damaged = data.replace(symbol.encode(), b"_" * len(symbol))
        reject("missing " + symbol, check_link, damaged, reason=symbol)
    reject("empty", check_link, b"")
    reject("header only", check_link, data[:8])
    reject("truncated", check_link, data[:-1])
    reject("wrong ABI", check_link, data.replace(b"gojs", b"none"))
    return passed


def run(module, env, *args):
    return subprocess.check_output(["go", *args], cwd=ROOT / module, env=env, text=True)


def tests(out, module, env, package, pattern, required):
    try:
        result = run(module, env, "test", "-count=1", "-json", "-run", pattern, package)
    except subprocess.CalledProcessError as exc:
        failures = [v.get("Test", package) for v in map(json.loads, exc.output.splitlines())
                    if v.get("Action") == "fail"]
        raise ValueError("test failures: " + ", ".join(failures)) from exc
    passed = {v["Test"] for v in map(json.loads, result.splitlines())
              if v.get("Action") == "pass" and "Test" in v}
    if not set(required) <= passed:
        raise ValueError("missing tests: " + str(sorted(set(required) - passed)))
    out.write_text("\n".join(sorted(passed)) + "\n", encoding="utf-8")


def check_storage_tests(out, env):
    # A qualification fixture must use the same abstraction as the service.
    # Include test-only imports and the separately tagged in-memory scenarios.
    for module, paths in (
        ("certificates", ("./mtc/...", "./db/...", "./ca")),
        ("cli", ("./command/certificate",)),
        ("crypto", ("./mtc/...",)),
    ):
        data = run(module, env, "list", "-test", "-deps", "-f", GRAPH, *paths)
        for line in data.splitlines():
            name, imports, _, _ = line.split("|")
            check_storage_edges(name, imports.split())
        (out / (module + "-test.graph")).write_text(data, encoding="utf-8")


def build(out, profile):
    wasm = profile == "wasm"
    key = "memory" if wasm else profile
    tags = ",".join(("noyubikey", *PROFILES[key]))
    env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=readonly -tags=" + tags, CGO_ENABLED="0")
    if wasm:
        env.update(GOOS="js", GOARCH="wasm")
    print(profile, tags, flush=True)
    if profile == "full":
        check_storage_tests(out, dict(env, GOFLAGS=env["GOFLAGS"] + ",nosqlmemory"))
    if wasm:
        run("certificates", env, "build", *PACKAGES, NOSQL + "/memory")
        targets = [("certificates", "./internal/wasmcheck")]
    else:
        targets = [("certificates", "./cmd/bigfoot-ca"), ("cli", "./cmd/bigfoot")]
    for module, target in targets:
        name = profile + "-" + module
        data = run(module, env, "list", "-deps", "-f", GRAPH, target)
        (out / (name + ".graph")).write_text(data, encoding="utf-8")
        check_graph(data, key, wasm)
        with tempfile.TemporaryDirectory() as tmp:
            binary = out / "engine.wasm" if wasm else Path(tmp) / "binary"
            flags = ["-trimpath"] if wasm else []
            run(module, env, "build", *flags, "-o", str(binary), target)
            if wasm:
                module_bytes = binary.read_bytes()
                symbols = check_link(module_bytes)
                record = {"sha256": hashlib.sha256(module_bytes).hexdigest(), "symbols": symbols}
                rejected = negative_checks(data, module_bytes, symbols)
                (out / "negative.tests").write_text("\n".join(rejected) + "\n", encoding="utf-8")
                (out / "link.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
            else:
                info = run(module, env, "version", "-m", str(binary))
                modules = {f[1] for l in info.splitlines() if (f := l.split()) and f[0] == "dep"}
                expected = set(NATIVE) if key == "full" else {key} & NATIVE.keys()
                if {k for k, p in NATIVE.items() if p in modules} != expected:
                    raise ValueError("wrong linked storage modules in " + name)
                (out / (name + ".modules")).write_text(info, encoding="utf-8")
                if module == "cli":
                    cli_env = dict(env, BIGFOOT_CLI_BIN=str(binary))
                    tests(out / (name + ".tests"), "certificates", cli_env, "./ca",
                          "^TestIssuerOmittedDriverCommand$",
                          ["TestIssuerOmittedDriverCommand/" + k for k in set(NATIVE) - expected])
                    if expected & LOCAL:
                        engines = sorted(expected & LOCAL)
                        tests(out / (name + "-init.tests"), "certificates", cli_env, "./ca",
                              "^TestIssuerInitializationCommand$/^(" + "|".join(engines) + ")$",
                              ["TestIssuerInitializationCommand/" + k + "/" + mode
                               for k in engines for mode in ("local", "softkms")])
    if wasm:
        return
    tests(out / (profile + "-scope.tests"), "certificates", env, NOSQL,
          "^Test(DriverScope|ClockedDriverScope|ConnectionLimitOptions)$", ["TestDriverScope", "TestClockedDriverScope", "TestConnectionLimitOptions"])
    tests(out / (profile + "-site.tests"), "certificates", env, "./db/registry",
          "^TestDriverProfile$", ["TestDriverProfile"])
    if key in LOCAL or key == "full":
        engines = sorted(LOCAL) if key == "full" else [key]
        tests(out / (profile + "-local.tests"), "certificates", env, "./db/registry",
              "^Test(Reopen|ResumeBoundaries)$/^(" + "|".join(engines) + ")$",
              [t + "/" + e for e in engines for t in ("TestReopen", "TestResumeBoundaries")])
    if key == "memory":
        tests(out / "ownership.tests", "certificates", env, "./db/registry",
              "^TestMemory(RegistryOwnership|RevisionLifecycle|EnrollmentDNAuthority|CertificateGroup)$",
              ["TestMemoryRegistryOwnership", "TestMemoryRevisionLifecycle", "TestMemoryEnrollmentDNAuthority",
               "TestMemoryCertificateGroup"])
        tests(out / "memory.tests", "certificates", env, NOSQL, "^Test(AtomicContractMemory|Memory.*)$",
              ["TestMemoryDriverBinding", "TestAtomicContractMemory"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("profiles", nargs="*")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    for name in args.profiles or ["wasm", *PROFILES]:
        if name != "wasm" and name not in PROFILES:
            parser.error("unknown profile")
        build(out, name)


if __name__ == "__main__":
    main()
