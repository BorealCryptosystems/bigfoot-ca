// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

const (
	sourcePublic  = "c2sp-public"
	sourcePrivate = "c2sp-private"
	sourceLDP     = "ldp-amendment-v3"
	sourceFiles   = "files"
)

// This harness submits evidence offline at the SDK boundary. The certificate
// at index zero is real. Later leaves exercise only Merkle consistency.
type crossReader struct {
	f              generationUsageFixture
	doc            TrustGenerationV1
	crl            []byte
	entries        *merkle.Tree
	directory      string
	driver         string
	reconnect      func(*testing.T)
	config, anchor *authoritydb.DB
	store          *GenerationStore
}

func newCrossReader(t *testing.T, size uint64) *crossReader {
	t.Helper()
	return newLocalCrossReader(t, size, "bbolt")
}

func newLocalCrossReader(t *testing.T, size uint64, driver string) *crossReader {
	t.Helper()
	r := newCrossFixture(t, size)
	r.driver = driver
	r.directory = t.TempDir()
	t.Cleanup(func() { r.shutdown(t) })
	r.reopen(t, true)
	r.install(t)
	return r
}

func newCrossFixture(t *testing.T, size uint64) *crossReader {
	return newCrossFixtureCapacity(t, size, 4)
}
func newCrossFixtureCapacity(t *testing.T, size, capacity uint64) *crossReader {
	t.Helper()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	raw, err := x509.ParseCertificate(f.relative)
	require.NoError(t, err)
	entry, err := certificate.EntryFromTBS(raw.RawTBSCertificate, nil)
	require.NoError(t, err)
	require.Equal(t, f.evidence.Root, merkle.LeafHash(entry))
	tree, err := merkle.NewTree([][]byte{entry}, size)
	require.NoError(t, err)
	var data [8]byte
	for i := uint64(1); i < size; i++ {
		binary.BigEndian.PutUint64(data[:], i)
		if err := tree.Append(data[:]); err != nil {
			t.Fatal(err)
		}
	}
	d := cloneGenerationDocument(t, f.document)
	d.Logs = nil
	d.Distribution = sourcePublic
	d.Continuity = &ContinuityPolicy{Sources: []string{sourcePublic, sourcePrivate, sourceLDP, sourceFiles}, MaxAgeSeconds: 120, AllowBootstrap: true, AllowOlderCertificate: true}
	d.LDP = &ldp.RetrievalPolicy{
		ExperimentalOID: "1.3.6.1.4.1.64829.2.99",
		AllowedBaseURIs: []string{"https://ldp.example.test/1/ldp"},
		AllowedCIDRs:    []string{"192.0.2.0/24"}, MaxURIBytes: 2048, MaxResponseBytes: 1 << 20,
		MaxLandmarkBytes: 1 << 16, MaxActiveLandmarks: 256, MaxProofs: 4, MaxHashesPerProof: 96,
		MaxSignatures: 2, TimeoutSeconds: 30, MaxCheckpointAgeSeconds: 3600,
	}
	// The public channel requires a real PKIX chain and a pinned CRL.
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(2 * time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, pub, private)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	subject, err := certificate.IssuerName(d.Instance.CAID)
	require.NoError(t, err)
	capability, err := certificate.EncodeMTCACapability(1, capacity)
	require.NoError(t, err)
	d.Public = &GenerationPublicTransport{CAPrefixURL: "https://ca.example.test/ca", MirrorPrefixURL: "https://mirror.example.test/mtc", CRLURL: "https://ca.example.test/status/current.crl", TransportRootsDER: [][]byte{rootDER}}
	prefix, err := asn1.MarshalWithParams(d.Public.CAPrefixURL, "ia5")
	require.NoError(t, err)
	prefixes, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: prefix})
	require.NoError(t, err)
	d.CACertificateDER, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), RawSubject: subject, NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: d.Instance.CAID,
		ExtraExtensions: []pkix.Extension{
			{Id: mtc.CertificationAuthoritySHA256OID(), Critical: true, Value: capability},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}, Value: prefixes},
		},
	}, root, f.keys[0].Public(), private)
	require.NoError(t, err)
	d.Mode = certificate.TrustPKIX
	d.RootsDER = [][]byte{rootDER}
	d.MaxChainCertificates, d.MaxChainBytes, d.MaxNameWork, d.MaxPolicyWork = 3, 256<<10, 10000, 10000
	d.Revocation, d.MaxCRLBytes, d.MaxCRLEntries = "crl", 1<<20, 10
	return &crossReader{f: f, doc: d, crl: f.crl(t, 7, false), entries: tree}
}

func (r *crossReader) shutdown(t *testing.T) {
	t.Helper()
	if r.config != nil {
		if err := r.config.Shutdown(); err != nil {
			t.Error(err)
		}
		r.config = nil
	}
	if r.anchor != nil {
		if err := r.anchor.Shutdown(); err != nil {
			t.Error(err)
		}
		r.anchor = nil
	}
	r.store = nil
}

func (r *crossReader) reopen(t *testing.T, initial bool) {
	t.Helper()
	if r.reconnect != nil {
		r.reconnect(t)
		return
	}
	r.shutdown(t)
	open := func(name string) *authoritydb.DB {
		db, err := authoritydb.OpenForRole(&authoritydb.Config{Type: r.driver, DataSource: filepath.Join(r.directory, name+".db")})
		require.NoError(t, err)
		if initial {
			if err := db.CreateTable(generationTable); err != nil {
				_ = db.Shutdown()
				t.Fatal(err)
			}
		}
		return db
	}
	r.config = open("config")
	r.anchor = open("anchor")
	var err error
	r.store, err = OpenGenerationForUpdate(t.Context(), r.config, r.anchor, r.doc.Instance, 1<<20)
	require.NoError(t, err)
}

func (r *crossReader) install(t *testing.T) {
	t.Helper()
	approval := installUsageGeneration(t, r.store, r.doc, nil, r.f.now)
	_, err := r.store.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, r.crl, time.Now())
	require.NoError(t, err)
}
func (r *crossReader) verifier(t *testing.T) *GenerationVerifier {
	t.Helper()
	// Always open a new verifier on the original writer's NoSQL handles.
	// Scheduling hooks installed by a competing verifier are private to it.
	pair := r.store.pair
	use, err := OpenGenerationForUse(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
	require.NoError(t, err)
	v, err := use.OpenVerifier(t.Context(), 1, r.crl, time.Now())
	require.NoError(t, err)
	return v
}

func (r *crossReader) checkHead(t *testing.T, n uint64) {
	t.Helper()
	heads, err := r.store.ExportGenerationHeads(t.Context())
	require.NoError(t, err)
	root, err := r.entries.SubtreeHash(0, n)
	require.NoError(t, err)
	require.Equal(t, []GenerationHead{{Log: 1, Size: n, Root: root}}, heads.Heads)
	_, actual := r.verifier(t).CapturedHead()
	require.Equal(t, heads.Heads[0], actual)
}
func (r *crossReader) capture(t *testing.T) capturedGenerationPair {
	t.Helper()
	pair, err := r.store.pair.capture(t.Context())
	require.NoError(t, err)
	return pair
}

func (r *crossReader) packet(t *testing.T, v *GenerationVerifier, source string, h, n uint64, age time.Duration) GenerationLiveEvidenceV1 {
	t.Helper()
	f := r.f
	f.now = f.now.Add(-age)
	root, err := r.entries.SubtreeHash(0, n)
	require.NoError(t, err)
	e := f.signedSize(t, 1, n, root)
	if source == sourceLDP {
		c := signedLDPCheckpoint(t, f, n, root)
		e.LDP = &c
		e.Cosigners = nil
	}
	if h != 0 {
		a, b := min(h, n), max(h, n)
		if source == sourceLDP {
			p, err := merkle.BuildPartition([]uint64{0, a, b}, r.entries.SubtreeHash)
			require.NoError(t, err)
			e.Partition = &p
		} else {
			e.PreviousConsistency, err = r.entries.ConsistencyProof(0, a, b)
			require.NoError(t, err)
		}
	}
	packet := GenerationLiveEvidenceV1{FormatVersion: 1, Source: source, Instance: v.security.Identity, PolicyVersion: v.security.Version, Digest: v.security.Digest}
	if source == sourceFiles {
		e.Subtrees = nil
	} else {
		packet.Landmark = r.f.document.Logs[0].Retained[0]
		e.Subtrees[0].Consistency, err = r.entries.ConsistencyProof(0, 1, n)
		require.NoError(t, err)
	}
	packet.Log = e
	return packet
}

func crossBytes(t *testing.T, p GenerationLiveEvidenceV1) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	require.NoError(t, err)
	return b
}

func (r *crossReader) submit(t *testing.T, v *GenerationVerifier, p GenerationLiveEvidenceV1) error {
	t.Helper()
	data := crossBytes(t, p)
	if p.Source == sourceFiles {
		return v.SubmitCheckpoint(t.Context(), data)
	}
	live, err := v.AcquireSubtree(t.Context(), data, time.Hour, 0, time.Now())
	if err != nil {
		return err
	}
	_, err = live.VerifyRelative(t.Context(), r.f.relative, time.Now())
	return err
}

func (r *crossReader) advance(t *testing.T, source string, h, n uint64) {
	t.Helper()
	v := r.verifier(t)
	p := r.packet(t, v, source, h, n, 0)
	require.NoError(t, r.submit(t, v, p), source)
	r.checkHead(t, n)
}

func TestContinuityCrossRestart(t *testing.T) {
	r := newCrossReader(t, 180002)
	h := uint64(0)
	for _, step := range []struct {
		source string
		size   uint64
	}{{sourcePublic, 100000}, {sourceLDP, 120000}, {sourceFiles, 150000}, {sourceLDP, 145000}, {sourcePrivate, 180000}} {
		if step.size < h {
			r.checkOlder(t, h, step.size)
		} else {
			r.advance(t, step.source, h, step.size)
			h = step.size
		}
		r.reopen(t, false)
		r.checkHead(t, h)
	}
	// The disputed size is newer than the captured head and older than
	// the final head. Reopen both physical stores before checking the alarm.
	v := r.verifier(t)
	r.advance(t, sourceFiles, h, h+1)
	fork := signedLDPCheckpoint(t, r.f, h+1, merkle.LeafHash([]byte("restart fork")))
	db := &observedGenerationDatabase{generationDatabase: v.store.pair.anchor.db}
	v.store.pair.anchor.db = db
	db.beforeUpdate = func() {
		db.beforeUpdate = nil
		r.advance(t, sourceFiles, h+1, h+2)
	}
	err := v.CheckLDPTargets(t.Context(), fork, nil)
	require.ErrorIs(t, err, ErrDivergence)
	require.NotErrorIs(t, err, errAlarmPending)
	r.reopen(t, false)
	checkRecordedFork(t, r, h+1, h+2, fork.Root)
}
func (r *crossReader) checkOlder(t *testing.T, h, n uint64) {
	t.Helper()
	v := r.verifier(t)
	before := r.capture(t)
	check := func(p GenerationLiveEvidenceV1, want error) {
		t.Helper()
		leaf, err := v.VerifyOlderRelative(t.Context(), crossBytes(t, p), r.f.relative)
		if want == nil {
			require.NoError(t, err)
			require.Equal(t, r.f.relative, leaf.Raw)
		} else {
			require.ErrorIs(t, err, want)
			require.Nil(t, leaf)
		}
		require.Equal(t, before, r.capture(t), "older path changed durable state")
		r.checkHead(t, h)
	}
	good := r.packet(t, v, sourceLDP, h, n, 0)
	check(good, nil)
	direct := good
	direct.Log.Partition = nil
	var err error
	direct.Log.PreviousConsistency, err = r.entries.ConsistencyProof(0, n, h)
	require.NoError(t, err)
	check(direct, nil)
	check(r.packet(t, v, sourceLDP, h, n, 3*time.Minute), ldp.ErrEncoding)
	bad := good
	bad.Log.Subtrees = nil
	check(bad, ErrState)
	bad = good
	bad.Log.Partition = nil
	check(bad, ErrContinuityProof)
	require.ErrorIs(t, r.submit(t, v, good), ErrOlderCheckpoint)
	require.Equal(t, before, r.capture(t))
	r.doc.PolicyVersion++
	r.doc.Continuity.AllowOlderCertificate = false
	r.install(t)
	v = r.verifier(t)
	before = r.capture(t)
	check(r.packet(t, v, sourceLDP, h, n, 0), ErrOlderCheckpoint)
}

// Each ordered pair advances twice. The second transition is submitted to
// an approved successor policy after a new start on the original channel.
// A later revision removes the destination and must reject a fresh packet
// bound to that revision, even with valid signatures and Merkle continuity.
func TestContinuityCrossChannelPairs(t *testing.T) {
	channels := []string{sourcePublic, sourcePrivate, sourceLDP, sourceFiles}
	for _, src := range channels {
		for _, dst := range channels {
			t.Run(src+"_to_"+dst, func(t *testing.T) {
				r := newCrossReader(t, 16)
				r.advance(t, src, 0, 3)
				v := r.verifier(t)
				payload := r.packet(t, v, dst, 3, 5, 0)
				before := r.capture(t)
				missing := payload
				missing.Log.Partition = nil
				missing.Log.PreviousConsistency = nil
				require.ErrorIs(t, r.submit(t, v, missing), ErrContinuityProof)
				require.Equal(t, before, r.capture(t))
				require.NoError(t, r.submit(t, v, payload))
				r.checkHead(t, 5)
				r.advance(t, src, 5, 8)
				stale := r.verifier(t)
				previous := r.packet(t, stale, dst, 8, 11, 0)
				r.doc.PolicyVersion++
				r.install(t)
				r.reopen(t, false)
				r.checkHead(t, 8)
				v = r.verifier(t)
				before = r.capture(t)
				require.Error(t, r.submit(t, v, previous))
				require.Equal(t, before, r.capture(t))
				r.advance(t, dst, 8, 11)
				r.advance(t, src, 11, 12)
				r.doc.PolicyVersion++
				r.doc.Continuity.Sources = nil
				for _, channel := range channels {
					if channel != dst {
						r.doc.Continuity.Sources = append(r.doc.Continuity.Sources, channel)
					}
				}
				r.doc.Distribution = r.doc.Continuity.Sources[0]
				if dst == sourcePublic {
					r.doc.Public = nil
				}
				if dst == sourceLDP {
					r.doc.LDP = nil
				}
				r.install(t)
				r.reopen(t, false)
				v = r.verifier(t)
				before = r.capture(t)
				p := r.packet(t, v, dst, 12, 16, 0)
				require.ErrorIs(t, r.submit(t, v, p), ErrState)
				require.Equal(t, before, r.capture(t))
				r.checkHead(t, 12)
				// The remaining channels and original quorum still work.
				other := r.doc.Distribution
				good := r.packet(t, v, other, 12, 16, 0)
				bad := good
				if bad.Log.LDP != nil {
					signed := *bad.Log.LDP
					signed.Signatures = signed.Signatures[:1]
					bad.Log.LDP = &signed
				} else {
					bad.Log.Cosigners = bad.Log.Cosigners[:1]
				}
				require.Error(t, r.submit(t, v, bad))
				require.Equal(t, before, r.capture(t))
				require.NoError(t, r.submit(t, v, good))
				r.checkHead(t, 16)
			})
		}
	}
}

// The five-byte annex exercises signed synthetic references. It cannot
// stand in for a certificate, so acceptance here only means the authenticated
// checkpoint was admitted. A separate test exercises a real certificate.
func TestContinuityCrossAnnex(t *testing.T) {
	tree, err := merkle.NewTree([][]byte{{'A'}, {'B'}, {'C'}, {'D'}, {'E'}}, 5)
	require.NoError(t, err)
	root3, err := tree.SubtreeHash(0, 3)
	require.NoError(t, err)
	require.Equal(t, "961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5", hex.EncodeToString(root3[:]))
	root5 := tree.Root()
	require.Equal(t, "2bdbcd79bf92b8dad52ba685f01bef520f0cda04468a13a6bd27bfbeebff64d7", hex.EncodeToString(root5[:]))
	first := merkle.LeafHash([]byte{'A'})
	for _, src := range []string{sourcePublic, sourcePrivate, sourceLDP, sourceFiles} {
		for _, shape := range []string{"direct", "partition", "two-steps"} {
			t.Run(src+"_"+shape, func(t *testing.T) {
				r := newCrossReader(t, 5)
				r.entries = tree
				r.f.document.Logs[0].Retained[0].Subtrees[0].Hash = first[:]
				r.advance(t, sourceFiles, 0, 3)
				v := r.verifier(t)
				before := r.capture(t)
				admit := func(p GenerationLiveEvidenceV1) error {
					b := crossBytes(t, p)
					if src == sourceFiles {
						return v.SubmitCheckpoint(t.Context(), b)
					}
					_, err := v.AcquireSubtree(t.Context(), b, time.Minute, 0, time.Now())
					return err
				}
				reject := func(p GenerationLiveEvidenceV1) {
					t.Helper()
					require.ErrorIs(t, admit(p), ErrContinuityProof)
					require.Equal(t, before, r.capture(t))
				}
				packet := func(h, n uint64) GenerationLiveEvidenceV1 {
					return r.packet(t, v, src, h, n, 0)
				}
				reject(packet(4, 5))
				p := packet(3, 5)
				direct, err := tree.ConsistencyProof(0, 3, 5)
				require.NoError(t, err)
				p.Log.Partition = nil
				p.Log.PreviousConsistency = direct
				direct[len(direct)-1][0] ^= 1
				reject(p)
				direct[len(direct)-1][0] ^= 1
				joined, err := merkle.BuildPartition([]uint64{0, 3, 4, 5}, tree.SubtreeHash)
				require.NoError(t, err)
				altered := packet(3, 5)
				altered.Log.PreviousConsistency = nil
				altered.Log.Partition = &joined
				for _, idx := range []int{2, 3} {
					joined.Hashes[idx][0] ^= 1
					reject(altered)
					joined.Hashes[idx][0] ^= 1
				}
				switch shape {
				case "direct":
					require.NoError(t, admit(p))
				case "partition":
					require.NoError(t, admit(altered))
				case "two-steps":
					require.NoError(t, admit(packet(3, 4)))
					r.checkHead(t, 4)
					before = r.capture(t)
					v = r.verifier(t)
					reject(p)
					// Alter the authenticated intermediate, without changing N.
					// The partition must still resolve precisely to the retained H4.
					wrong := joined
					wrong.Hashes = append([]merkle.Hash(nil), joined.Hashes...)
					wrong.Hashes[2][0] ^= 1
					bad := altered
					bad.Log.Partition = &wrong
					reject(bad)
					require.NoError(t, admit(packet(4, 5)))
				}
				r.reopen(t, false)
				r.checkHead(t, 5)
			})
		}
	}
}
func TestContinuityCrossOlderCertificate(t *testing.T) {
	r := newCrossReader(t, 5)
	r.advance(t, sourcePublic, 0, 3)
	r.advance(t, sourceFiles, 3, 5)
	r.checkOlder(t, 5, 3)
	r.reopen(t, false)
	r.checkHead(t, 5)
}

// Two trees extend ABC with different fourth entries. Both fourth roots
// are valid individually. The old proof for ABCDE must fail when the
// reader actually committed ABCX between capture and SDK submission.
func TestContinuityCrossDifferentIntermediate(t *testing.T) {
	complete, err := merkle.NewTree([][]byte{{'A'}, {'B'}, {'C'}, {'D'}, {'E'}}, 5)
	require.NoError(t, err)
	branch, err := merkle.NewTree([][]byte{{'A'}, {'B'}, {'C'}, {'X'}}, 4)
	require.NoError(t, err)
	r := newCrossReader(t, 5)
	r.entries = complete
	r.advance(t, sourceFiles, 0, 3)
	captured := r.verifier(t)
	p := r.packet(t, captured, sourceFiles, 3, 5, 0)
	p.Log.PreviousConsistency = nil
	proof, err := merkle.BuildPartition([]uint64{0, 3, 4, 5}, complete.SubtreeHash)
	require.NoError(t, err)
	p.Log.Partition = &proof
	require.NoError(t, captured.PreviewCheckpoint(t.Context(), crossBytes(t, p)))
	t.Run("missing-cut", func(t *testing.T) {
		// This complete, authenticated partition reveals [0,4) as one
		// opaque hash. It cannot prove the captured prefix ending at 3.
		coarse, err := merkle.BuildPartition([]uint64{0, 5}, complete.SubtreeHash)
		require.NoError(t, err)
		require.NoError(t, coarse.VerifyTarget(5, complete.Root()))
		_, _, err = coarse.PrefixProof(3, 5, complete.Root())
		require.ErrorIs(t, err, merkle.ErrRange)
		copyPacket := p
		copyPacket.Log.Partition = &coarse
		before := r.capture(t)
		require.ErrorIs(t, r.submit(t, captured, copyPacket), ErrContinuityProof)
		require.Equal(t, before, r.capture(t))
	})
	r.entries = branch
	r.advance(t, sourceFiles, 3, 4)
	before := r.capture(t)
	for _, mode := range []string{"wrong-target", "absent-partition"} {
		t.Run(mode, func(t *testing.T) {
			copyPacket := p
			copyPacket.Log.Partition = nil
			if mode == "wrong-target" {
				bad, err := merkle.BuildPartition([]uint64{0, 3, 4, 5}, complete.SubtreeHash)
				require.NoError(t, err)
				bad.Hashes[len(bad.Hashes)-1][0] ^= 1
				copyPacket.Log.Partition = &bad
			}
			require.ErrorIs(t, r.submit(t, captured, copyPacket), ErrContinuityProof)
			require.Equal(t, before, r.capture(t))
		})
	}
	require.ErrorIs(t, r.submit(t, captured, p), ErrDivergence)
	r.reopen(t, false)
	alarm := r.pending(t)
	require.Equal(t, branch.Root(), alarm.Resume.Root)
	require.Equal(t, uint64(4), alarm.Resume.Size)
	root, err := complete.SubtreeHash(0, 4)
	require.NoError(t, err)
	checkCut(t, alarm.Conflict, 4, 5, branch.Root(), root, complete.Root())
}
