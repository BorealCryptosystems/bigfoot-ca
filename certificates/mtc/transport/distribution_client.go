// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"math/bits"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var errMissingPublicObject = errors.New("MTC public object unavailable")

// DistributionClient reads C2SP resources from one pinned HTTPS origin.
// Resource limits bound decoded bytes. Gzip responses have a separate encoded
// limit derived from the resource limit; the client never follows redirects.
type DistributionClient struct {
	RPC                 *Client
	MirrorRPC           *Client
	MirrorLogPath       string
	State               *truststate.Store
	LogNumber           uint16
	MaxCheckpointBytes  int64
	MaxLandmarkBytes    int64
	MaxActiveLandmarks  int
	MaxTileRequests     int
	MaxPolicyBytes      int
	MaxEntryBundleBytes int64
	MaxCheckpointAge    time.Duration
	MaxFutureSkew       time.Duration
}

// VerifiedSubtree retains the authenticated policy used to fetch a subtree.
// Verification refuses a policy update between fetch and use.
type VerifiedSubtree struct {
	state          *truststate.Store
	version        uint64
	digest         [32]byte
	publicCRL      *truststate.CRLHighWater
	policyExpiry   int64
	trust          certificate.Trust
	tree           certificate.TrustedSubtree
	landmarkNumber uint64
}

// Landmark returns the number and expiry from the CA landmark listing while
// the durable policy and CRL state still match this handle. The listing came
// through the configured authenticated transport; the subtree hash was
// checked against the cosigned checkpoint. The caller must check the expiry
// again before selecting a relative TLS certificate.
func (verified VerifiedSubtree) Landmark() (uint64, time.Time, error) {
	if !verified.matchesCurrentState() {
		return 0, time.Time{}, ErrRemote
	}
	number := verified.tree.LandmarkNumber()
	expiresAt := verified.tree.ExpiresAt()
	if number == 0 || number != verified.landmarkNumber ||
		expiresAt.IsZero() || !time.Now().UTC().Before(expiresAt) ||
		!verified.matchesCurrentState() {
		return 0, time.Time{}, ErrRemote
	}
	return number, expiresAt, nil
}

func (verified VerifiedSubtree) matchesCurrentState() bool {
	if verified.state == nil {
		return false
	}
	if verified.policyExpiry != 0 && time.Now().Unix() >= verified.policyExpiry {
		return false
	}
	if verified.publicCRL != nil {
		current, crl, err := verified.state.PublicSnapshot()
		return err == nil && current.Version == verified.version &&
			current.Digest == verified.digest && crl == *verified.publicCRL
	}
	current, err := verified.state.Snapshot()
	return err == nil && current.Version == verified.version &&
		current.Digest == verified.digest
}

// VerifyProperties binds the ACME CertificatePropertyList to the exact
// landmark selected by the authenticated distribution validation. It does
// not replace verification of the relative certificate itself.
func (verified VerifiedSubtree) VerifyProperties(anchorID []byte,
	groups [][]byte,
) error {
	if !verified.matchesCurrentState() {
		return ErrRemote
	}
	encoded, err := LandmarkPropertiesPEM(verified.trust.CAID,
		verified.trust.LogNumber, verified.landmarkNumber)
	if err != nil {
		return ErrRemote
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(rest) != 0 {
		return ErrRemote
	}
	expectedID, expectedGroups, err := DecodeCertificateProperties(block.Bytes)
	if err != nil || !bytes.Equal(anchorID, expectedID) ||
		len(groups) != len(expectedGroups) {
		return ErrRemote
	}
	for i := range groups {
		if !bytes.Equal(groups[i], expectedGroups[i]) {
			return ErrRemote
		}
	}
	return nil
}

func (verified VerifiedSubtree) Verify(der []byte) (*x509.Certificate, error) {
	return verified.verify(der, false)
}

// VerifyStandalone checks the standalone form under the same policy and CRL
// as this subtree handle, so both forms of one issuance can be compared.
func (verified VerifiedSubtree) VerifyStandalone(der []byte) (
	*x509.Certificate, error,
) {
	if !verified.matchesCurrentState() {
		return nil, ErrRemote
	}
	trust := verified.trust
	trust.Now = time.Now().UTC()
	cert, err := certificate.VerifyStandalone(der, trust)
	if err != nil {
		return nil, err
	}
	if !verified.matchesCurrentState() {
		return nil, ErrRemote
	}
	return cert, nil
}

// CurrentTrust returns the authenticated policy and revocation state after
// verifying that neither durable domain changed. The caller must use it only
// for the issuance already checked with this subtree handle.
func (verified VerifiedSubtree) CurrentTrust() (certificate.Trust, error) {
	if !verified.matchesCurrentState() {
		return certificate.Trust{}, ErrRemote
	}
	trust, err := cloneCertificateTrust(verified.trust)
	if err != nil {
		return certificate.Trust{}, err
	}
	trust.Now = time.Now().UTC()
	if !verified.matchesCurrentState() {
		return certificate.Trust{}, ErrRemote
	}
	return trust, nil
}

// VerifyForLifecycle defers only an old leaf's expiry decision to the
// provisioner. Checkpoint continuity, policy version and every other MTC
// validation remain mandatory.
func (verified VerifiedSubtree) VerifyForLifecycle(der []byte) (*x509.Certificate, error) {
	return verified.verify(der, true)
}

func (verified VerifiedSubtree) verify(der []byte,
	allowExpiredLeaf bool,
) (*x509.Certificate, error) {
	if !verified.matchesCurrentState() {
		return nil, ErrRemote
	}
	verified.trust.Now = time.Now().UTC()
	var cert *x509.Certificate
	var err error
	if allowExpiredLeaf {
		cert, err = certificate.VerifyLandmarkRelativeForLifecycle(der,
			verified.trust, verified.tree)
	} else {
		cert, err = certificate.VerifyLandmarkRelative(der,
			verified.trust, verified.tree)
	}
	if err != nil {
		return nil, err
	}
	if !verified.matchesCurrentState() {
		return nil, ErrRemote
	}
	return cert, nil
}

func (client DistributionClient) read(ctx context.Context, resource string,
	maxBytes int64, contentType string,
) (data []byte, resultErr error) {
	if client.RPC == nil || ctx == nil || maxBytes <= 0 ||
		maxBytes >= 1<<63-1 || !strings.HasPrefix(resource, "/") {
		return nil, errInput
	}
	var maxCompressed int64
	if client.RPC.public {
		var err error
		maxCompressed, err = gzipEncodedLimit(maxBytes)
		if err != nil {
			return nil, err
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		client.RPC.base+resource, nil)
	if err != nil {
		return nil, err
	}
	if client.RPC.public {
		request.Header.Set("Accept-Encoding", "gzip")
	} else {
		request.Header.Set("Accept-Encoding", "identity")
	}
	response, err := client.RPC.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if client.RPC.public &&
		(response.StatusCode == http.StatusNotFound ||
			response.StatusCode == http.StatusGone) {
		return nil, errMissingPublicObject
	}
	if response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != contentType {
		return nil, ErrRemote
	}
	var body io.Reader = response.Body
	var compressed *io.LimitedReader
	switch response.Header.Get("Content-Encoding") {
	case "":
	case "gzip":
		if !client.RPC.public {
			return nil, ErrRemote
		}
		compressed = &io.LimitedReader{R: response.Body, N: maxCompressed + 1}
		decompressor, err := gzip.NewReader(compressed)
		if err != nil {
			return nil, errors.Join(ErrRemote, err, ctx.Err())
		}
		defer func() {
			if err := decompressor.Close(); err != nil {
				resultErr = errors.Join(resultErr, err)
			}
		}()
		body = decompressor
	default:
		return nil, ErrRemote
	}
	data, err = io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, errors.Join(ErrRemote, err, ctx.Err())
	}
	if int64(len(data)) > maxBytes ||
		compressed != nil && compressed.N == 0 {
		return nil, ErrRemote
	}
	return data, nil
}

// gzipEncodedLimit permits normal framing and incompressible data while
// bounding wire bytes independently of the decoded resource limit. The
// allowance is decodedLimit/16 + 1024 bytes. It is a local resource policy,
// not a maximum imposed by gzip.
func gzipEncodedLimit(decodedLimit int64) (int64, error) {
	const framingAllowance int64 = 1024
	allowance := decodedLimit/16 + framingAllowance
	if decodedLimit <= 0 || decodedLimit >= math.MaxInt64-allowance {
		return 0, errInput
	}
	return decodedLimit + allowance, nil
}

type verifiedTileReader struct {
	client    DistributionClient
	ctx       context.Context
	remaining int
	cache     map[tlog.Tile][]byte
}

func (reader *verifiedTileReader) Height() int { return 8 }

func (reader *verifiedTileReader) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	if len(tiles) > reader.remaining {
		return nil, ErrRemote
	}
	reader.remaining -= len(tiles)
	result := make([][]byte, len(tiles))
	for i, tile := range tiles {
		if tile.H != 8 || tile.L < 0 || tile.L > 5 ||
			tile.W <= 0 || tile.W > 256 || tile.N < 0 {
			return nil, ErrRemote
		}
		if cached, ok := reader.cache[tile]; ok {
			result[i] = cached
			continue
		}
		resource := strings.TrimPrefix(tile.Path(), "tile/8/")
		if resource == tile.Path() {
			return nil, ErrRemote
		}
		path := "/" + strconv.FormatUint(uint64(reader.client.LogNumber), 10) +
			"/tile/" + resource
		data, err := reader.client.read(reader.ctx, path, 8192,
			"application/octet-stream")
		fallback := false
		if errors.Is(err, errMissingPublicObject) &&
			reader.client.MirrorRPC != nil && tile.W < 256 {
			if reader.remaining == 0 {
				return nil, ErrRemote
			}
			reader.remaining--
			full := tile
			full.W = 256
			fullResource := strings.TrimPrefix(full.Path(), "tile/8/")
			data, err = reader.client.read(reader.ctx,
				"/"+strconv.FormatUint(uint64(reader.client.LogNumber), 10)+
					"/tile/"+fullResource, 8192, "application/octet-stream")
			if err != nil {
				return nil, err
			}
			if len(data) != 8192 {
				return nil, ErrRemote
			}
			fallback = true
		}
		if fallback {
			data = data[:tile.W*32]
		}
		if err != nil {
			return nil, err
		}
		if len(data) != tile.W*32 {
			return nil, ErrRemote
		}
		if reader.client.MirrorRPC != nil {
			mirrorReader := reader.client
			mirrorReader.RPC = reader.client.MirrorRPC
			mirrorResource := resource
			if fallback {
				full := tile
				full.W = 256
				mirrorResource = strings.TrimPrefix(full.Path(), "tile/8/")
			}
			mirrored, err := mirrorReader.read(reader.ctx,
				reader.client.MirrorLogPath+"/tile/"+mirrorResource,
				8192, "application/octet-stream")
			if fallback && len(mirrored) == 8192 {
				mirrored = mirrored[:tile.W*32]
			}
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(data, mirrored) {
				return nil, ErrRemote
			}
		}
		result[i] = data
	}
	return result, nil
}

func (reader *verifiedTileReader) SaveTiles(tiles []tlog.Tile,
	data [][]byte,
) {
	if len(tiles) != len(data) {
		return
	}
	for i, tile := range tiles {
		reader.cache[tile] = append([]byte(nil), data[i]...)
	}
}

func remoteHashRange(source tlog.HashReader,
	start, end uint64,
) (merkle.Hash, error) {
	if start >= end || end > merkle.MaxTreeSize {
		return merkle.Hash{}, ErrRemote
	}
	length := end - start
	if bits.OnesCount64(length) == 1 && start%length == 0 {
		level := bits.TrailingZeros64(length)
		index := tlog.StoredHashIndex(level, int64(start/length))
		hashes, err := source.ReadHashes([]int64{index})
		if err != nil || len(hashes) != 1 {
			return merkle.Hash{}, ErrRemote
		}
		return merkle.Hash(hashes[0]), nil
	}
	split := uint64(1) << (bits.Len64(length-1) - 1)
	left, err := remoteHashRange(source, start, start+split)
	if err != nil {
		return merkle.Hash{}, err
	}
	right, err := remoteHashRange(source, start+split, end)
	if err != nil {
		return merkle.Hash{}, err
	}
	return merkle.NodeHash(left, right), nil
}

func remoteConsistencyPath(source tlog.HashReader,
	base, size, start, end uint64, omitRoot bool,
) ([]merkle.Hash, error) {
	if start == 0 && end == size {
		if omitRoot {
			return nil, nil
		}
		root, err := remoteHashRange(source, base, base+size)
		if err != nil {
			return nil, err
		}
		return []merkle.Hash{root}, nil
	}
	split := uint64(1) << (bits.Len64(size-1) - 1)
	var path []merkle.Hash
	var sibling merkle.Hash
	var err error
	if end <= split {
		path, err = remoteConsistencyPath(source, base, split,
			start, end, omitRoot)
		if err != nil {
			return nil, err
		}
		sibling, err = remoteHashRange(source, base+split, base+size)
	} else if start >= split {
		path, err = remoteConsistencyPath(source, base+split,
			size-split, start-split, end-split, omitRoot)
		if err != nil {
			return nil, err
		}
		sibling, err = remoteHashRange(source, base, base+split)
	} else {
		path, err = remoteConsistencyPath(source, base+split,
			size-split, 0, end-split, false)
		if err != nil {
			return nil, err
		}
		sibling, err = remoteHashRange(source, base, base+split)
	}
	if err != nil {
		return nil, err
	}
	return append(path, sibling), nil
}

// fetchTrustedSubtree verifies the C2SP checkpoint and Merkle tiles under an
// exact policy already decoded from the durable trust-state snapshot.
func (client DistributionClient) fetchTrustedSubtree(ctx context.Context,
	trust certificate.Trust, index uint64,
) (certificate.TrustedSubtree, uint64, error) {
	return client.fetchTrustedSubtreeBound(ctx, trust, index, nil)
}

func (client DistributionClient) fetchTrustedSubtreeBound(ctx context.Context,
	trust certificate.Trust, index uint64, binding *subtreePolicyBinding,
) (certificate.TrustedSubtree, uint64, error) {
	if client.LogNumber == 0 || client.LogNumber != trust.LogNumber ||
		client.State == nil ||
		client.MaxCheckpointBytes <= 0 || client.MaxLandmarkBytes <= 0 ||
		client.MaxCheckpointBytes > math.MaxInt ||
		client.MaxLandmarkBytes > math.MaxInt ||
		client.MaxActiveLandmarks <= 0 || client.MaxTileRequests <= 0 ||
		client.MaxCheckpointAge <= 0 || client.MaxFutureSkew < 0 ||
		index >= merkle.MaxTreeSize || trust.Validate() != nil ||
		client.MirrorRPC != nil && (client.MirrorLogPath == "" ||
			!strings.HasPrefix(client.MirrorLogPath, "/")) {
		return certificate.TrustedSubtree{}, 0, errInput
	}
	prefix := "/" + strconv.FormatUint(uint64(client.LogNumber), 10)
	note, err := client.read(ctx, prefix+"/checkpoint",
		client.MaxCheckpointBytes, "text/plain; charset=utf-8")
	if err != nil {
		return certificate.TrustedSubtree{}, 0, err
	}
	return client.fetchTrustedSubtreeWithNoteBound(ctx, trust, index, note, binding)
}

func (client DistributionClient) fetchTrustedSubtreeWithNote(ctx context.Context,
	trust certificate.Trust, index uint64, note []byte,
) (certificate.TrustedSubtree, uint64, error) {
	return client.fetchTrustedSubtreeWithNoteBound(ctx, trust, index, note, nil)
}

func (client DistributionClient) fetchTrustedSubtreeWithNoteBound(ctx context.Context,
	trust certificate.Trust, index uint64, note []byte, binding *subtreePolicyBinding,
) (certificate.TrustedSubtree, uint64, error) {
	if ctx == nil || client.LogNumber == 0 || client.LogNumber != trust.LogNumber ||
		client.State == nil || client.MaxCheckpointBytes <= 0 ||
		client.MaxCheckpointBytes > math.MaxInt ||
		client.MaxLandmarkBytes <= 0 || client.MaxLandmarkBytes > math.MaxInt ||
		client.MaxTileRequests <= 0 ||
		client.MaxActiveLandmarks <= 0 || client.MaxCheckpointAge <= 0 ||
		client.MaxFutureSkew < 0 || index >= merkle.MaxTreeSize ||
		int64(len(note)) > client.MaxCheckpointBytes || len(note) == 0 ||
		trust.Validate() != nil || client.MirrorRPC != nil &&
		(client.MirrorLogPath == "" ||
			!strings.HasPrefix(client.MirrorLogPath, "/")) {
		return certificate.TrustedSubtree{}, 0, errInput
	}
	prefix := "/" + strconv.FormatUint(uint64(client.LogNumber), 10)
	origin, err := certificate.LogOrigin(trust.CAID, trust.LogNumber)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	stateIdentity, err := certificate.TrustStateIdentity(trust)
	if binding != nil {
		stateIdentity = binding.identity
	}
	if err != nil || client.State.Identity() != stateIdentity {
		return certificate.TrustedSubtree{}, 0, errInput
	}
	policy, err := client.State.Snapshot()
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	if binding != nil && (policy.Version != binding.snapshot.Version ||
		policy.Digest != binding.snapshot.Digest || !time.Now().Before(binding.expires)) {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	prior, priorFound, err := client.State.Checkpoint()
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	caName, err := certificate.Name(trust.CAID)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	mirrorName, err := certificate.Name(trust.MirrorID)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	checkpoint, caSignature, err := cosign.ParseCheckpointNote(note, origin,
		caName, trust.CAPublic)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	mirrorCheckpoint, mirrorSignature, err := cosign.ParseCheckpointNote(note, origin,
		mirrorName, trust.MirrorPublic)
	if err != nil || checkpoint != mirrorCheckpoint ||
		priorFound && prior.Size > checkpoint.Size ||
		!freshSignature(caSignature.Timestamp, trust.Now,
			client.MaxCheckpointAge, client.MaxFutureSkew) ||
		!freshSignature(mirrorSignature.Timestamp, trust.Now,
			client.MaxCheckpointAge, client.MaxFutureSkew) {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	landmarkWire, err := client.read(ctx, prefix+"/landmarks",
		client.MaxLandmarkBytes, "text/plain; charset=utf-8")
	if err != nil {
		return certificate.TrustedSubtree{}, 0, err
	}
	_, active, err := ledger.ParseActiveLandmarks(landmarkWire, trust.Now,
		int(client.MaxLandmarkBytes), client.MaxActiveLandmarks)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	selected := -1
	for i := len(active) - 2; i >= 0; i-- {
		if active[i].Size > index {
			selected = i
			break
		}
	}
	if selected < 0 || !active[selected].ActiveAt(trust.Now) ||
		active[selected].Size > checkpoint.Size {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	window := certificate.LandmarkWindow{
		Number:       active[selected].Number,
		PreviousSize: active[selected+1].Size,
		Size:         active[selected].Size,
		Expires:      active[selected].Expires,
	}
	if index < window.PreviousSize || index >= window.Size {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	left, right, err := merkle.Cover(window.PreviousSize, window.Size)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	interval := left
	if index >= left.End {
		interval = right
	}
	var root tlog.Hash
	copy(root[:], checkpoint.Root[:])
	tiles := &verifiedTileReader{
		client: client, ctx: ctx, remaining: client.MaxTileRequests,
		cache: make(map[tlog.Tile][]byte),
	}
	source := tlog.TileHashReader(tlog.Tree{
		N: int64(checkpoint.Size), Hash: root,
	}, tiles)
	hash, err := remoteHashRange(source, interval.Start, interval.End)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, err
	}
	consistency, err := remoteConsistencyPath(source, 0,
		checkpoint.Size, interval.Start, interval.End, true)
	if err != nil {
		return certificate.TrustedSubtree{}, 0, err
	}
	trusted, err := certificate.AuthenticateLandmarkSubtree(note, trust,
		window, interval, hash, consistency, int(client.MaxCheckpointBytes))
	if err != nil {
		return certificate.TrustedSubtree{}, 0, err
	}
	if client.MirrorRPC != nil {
		if err := verifyPublicEntryBundle(ctx, client, source,
			checkpoint.Size, index); err != nil {
			return certificate.TrustedSubtree{}, 0, err
		}
	}
	var continuity []merkle.Hash
	if priorFound && prior.Size < checkpoint.Size {
		continuity, err = remoteConsistencyPath(source, 0,
			checkpoint.Size, 0, prior.Size, true)
		if err != nil {
			return certificate.TrustedSubtree{}, 0, err
		}
	}
	if err := ctx.Err(); err != nil {
		return certificate.TrustedSubtree{}, 0, err
	}
	if binding != nil && !time.Now().Before(binding.expires) {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	if err := client.State.AdvanceCheckpointForPolicy(policy.Version, policy.Digest, truststate.Checkpoint{
		Size: checkpoint.Size, Root: checkpoint.Root,
	}, continuity); err != nil {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	currentPolicy, err := client.State.Snapshot()
	if err != nil || currentPolicy.Version != policy.Version ||
		currentPolicy.Digest != policy.Digest {
		return certificate.TrustedSubtree{}, 0, ErrRemote
	}
	return trusted, active[selected].Number, nil
}

// FetchTrustedSubtree derives the complete validation policy from the exact
// durable snapshot. The returned handle cannot be verified with an unrelated
// or outdated certificate.Trust supplied by the caller.
func (client DistributionClient) FetchTrustedSubtree(ctx context.Context,
	index uint64,
) (VerifiedSubtree, error) {
	if client.State == nil {
		return VerifiedSubtree{}, errInput
	}
	policy, err := client.State.Snapshot()
	if err != nil {
		return VerifiedSubtree{}, ErrRemote
	}
	trust, err := DecodeTrustPolicy(policy.Payload, time.Now().UTC(),
		client.MaxPolicyBytes)
	if err != nil {
		return VerifiedSubtree{}, ErrRemote
	}
	tree, landmarkNumber, err := client.fetchTrustedSubtree(ctx, trust, index)
	if err != nil {
		return VerifiedSubtree{}, err
	}
	return VerifiedSubtree{
		state: client.State, version: policy.Version,
		digest: policy.Digest, trust: trust, tree: tree, landmarkNumber: landmarkNumber,
	}, nil
}

func freshSignature(timestamp uint64, now time.Time,
	maxAge, futureSkew time.Duration,
) bool {
	if timestamp == 0 || timestamp > uint64(math.MaxInt64) ||
		maxAge <= 0 || futureSkew < 0 {
		return false
	}
	signed := time.Unix(int64(timestamp), 0)
	return !signed.Before(now.Add(-maxAge)) &&
		!signed.After(now.Add(futureSkew))
}
