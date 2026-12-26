# ACME provisioner schema

This tree derives from [smallstep/linkedca v0.26.0](https://github.com/smallstep/linkedca/tree/3c240f010c1bee40dde20487f26e615a2237d270) under the included Apache 2.0 license. The upstream Go module digest is `h1:NsxTVo3zI3KwOFFiVodeHtuGgKq0b5kOUXVLjjNTvXY=`. The runtime sources, tests and schemas retain their upstream notices. No file-specific license or separate NOTICE is present in that module. See [PROVENANCE.tsv](PROVENANCE.tsv) for Go sources.

Bigfoot extends the ACME provisioner message with explicit proof and subject restrictions, a conditional write revision, an explicit disable request the public DNS restriction and the replacement identifier policy (exact by default, overlap by explicit opt-in). The same conditional write revision protects the replacement policy. After setting the field, select exact explicitly to tighten it. An omitted field cannot clear an explicit choice. The X.509 provisioner details (JWK, ACME, X5C, K8sSA, OIDC, AWS, GCP, Azure, Nebula and SCEP) carry subject signature allowlists, optional operation, key-size, curve and usage restrictions with explicit presence, and an explicit removal request. The native provisioners use policy_revision for the same conditional write contract as ACME kem_revision. SSHPOP does not support these fields. The local administration API and local persistence use this schema. Do not rely on a remote management service to preserve these fields without protocol support.

Regenerate the Go binding from this directory with protoc 3.13.0 and protoc-gen-go v1.36.12. Use the standard google/protobuf/timestamp.proto import in the protobuf include directory. The post-generation tool verifies Go 1.27.5 locally and formats all fragments before replacing any output; it checks their final line counts. A publication I/O error fails the generation job and requires regeneration before commit or build. The deterministic post-generation split keeps enums, identities, claims, cloud provisioners, other methods, webhooks, policy and descriptor data in separate files. It preserves the schema and generated declarations. No other binding changes. The configuration schema has trailing whitespace removed from two blank lines.

```sh
protoc --experimental_allow_proto3_optional -I spec -I "$PROTOBUF_INCLUDE" --go_out=. --go_opt=module=github.com/smallstep/linkedca linkedca/provisioners.proto
python ../../ci/split-linkedca-provisioners.py --go /path/to/go1.27.5/bin/go
```

| Source | Upstream SHA-256 | Local SHA-256 |
|---|---|---|
| go.mod | C75562BFD3977F315E4FC2876CE0BF4A3237D7C0135F0E10D854F9663629E70F | C75562BFD3977F315E4FC2876CE0BF4A3237D7C0135F0E10D854F9663629E70F |
| go.sum | EFBD992086A465CF6980741E1F58AB8B565FD89EC7011518A72B905F9191557D | EFBD992086A465CF6980741E1F58AB8B565FD89EC7011518A72B905F9191557D |
| LICENSE | C71D239DF91726FC519C6EB72D318EC65820627232B2F796219E87DCF35D0AB4 | C71D239DF91726FC519C6EB72D318EC65820627232B2F796219E87DCF35D0AB4 |
| spec/linkedca/acme.proto | 909AB3D1CCDD5AD5D1582CA93F980B335E8202D100201E5CE7DCF909936F98CC | 909AB3D1CCDD5AD5D1582CA93F980B335E8202D100201E5CE7DCF909936F98CC |
| spec/linkedca/admin.proto | 656468524C25A6EC458A4D2D478969E093927A155AD4476AF3BE3677F0F200B8 | 656468524C25A6EC458A4D2D478969E093927A155AD4476AF3BE3677F0F200B8 |
| spec/linkedca/config.proto | A6C5EC59C4E8E71BF107AA10AA4DCCFACA264FF42A2E5B7145B48EABD2A3F317 | 97AD64F53A5C6ABE73815E4F8E634E7637BE18032B994A0B52550E4A1F9F2D06 |
| spec/linkedca/eab.proto | 52A8F491C2CC512970539AE6E0261419BF4833DE0EE868DC2A682D1AB51D5D8E | 52A8F491C2CC512970539AE6E0261419BF4833DE0EE868DC2A682D1AB51D5D8E |
| spec/linkedca/majordomo.proto | 0AD0AAAD1C69316056A7A348C13BBF1724016C9F82F5FA6A7940D969AA718342 | 0AD0AAAD1C69316056A7A348C13BBF1724016C9F82F5FA6A7940D969AA718342 |
| spec/linkedca/policy.proto | 371A103BA3051698BDB4F0DE322E2FA968BB4A41556BE7B671E4756595F22AD1 | 371A103BA3051698BDB4F0DE322E2FA968BB4A41556BE7B671E4756595F22AD1 |
| spec/linkedca/provisioners.proto | 1CE0F63C3060AA3BB9884D796194BD80C63F3A6E2C0DED5DE4A0924578F3EBBF | 4E34C63D751CEA49CEF455D91E6E955661E9ABA17F673033935345D779D00B32 |

The split provisioner Go files derive from the same upstream provisioners.pb.go; their provenance rows retain that original file hash and the module license. The descriptors and wire encodings are unchanged.
