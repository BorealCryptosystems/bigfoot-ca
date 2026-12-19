// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package issuer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
)

// The codepoint and vector syntax are from draft-ietf-tls-trust-anchor-ids-08
// §5.1 (2 December 2026), which MTC-09 §8 uses for certificate selection.
const trustAnchorsExtension = 51764
const maxCapturedClientHello = 5 + (1 << 14)

type helloObservation struct {
	port                int
	requestedAnchorIDs  [][]byte
	trustAnchorsPresent bool
	serverName          string
	err                 error
}

type clientHelloRecordingListener struct {
	net.Listener
	observations chan helloObservation
}

func newClientHelloRecordingListener(listener net.Listener) *clientHelloRecordingListener {
	return &clientHelloRecordingListener{
		Listener:     listener,
		observations: make(chan helloObservation, 16),
	}
}

func (l *clientHelloRecordingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &clientHelloRecordingConn{
		Conn: conn,
		sink: l.observations,
	}, nil
}

type clientHelloRecordingConn struct {
	net.Conn
	sink chan<- helloObservation
	mu   sync.Mutex
	buf  []byte
	done bool
}

func (c *clientHelloRecordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.capture(p[:n])
	}
	return n, err
}

func (c *clientHelloRecordingConn) capture(chunk []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	remaining := maxCapturedClientHello - len(c.buf)
	if len(chunk) > remaining {
		c.finish(helloObservation{err: errors.New("ClientHello record exceeds capture bound")})
		return
	}
	c.buf = append(c.buf, chunk...)
	if len(c.buf) < 5 {
		return
	}
	length := int(binary.BigEndian.Uint16(c.buf[3:5]))
	if length == 0 || length > 1<<14 {
		c.finish(helloObservation{err: errors.New("invalid ClientHello record length")})
		return
	}
	if len(c.buf) < 5+length {
		return
	}
	observation := parseClientHelloRecord(c.buf[:5+length])
	c.finish(observation)
}

func (c *clientHelloRecordingConn) finish(observation helloObservation) {
	if remote, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		observation.port = remote.Port
	} else if observation.err == nil {
		observation.err = errors.New("ClientHello did not arrive over TCP")
	}
	c.buf = nil
	c.done = true
	c.sink <- observation
}

type helloCursor struct {
	data []byte
	off  int
}

func (c *helloCursor) take(n int) ([]byte, error) {
	if n < 0 || n > len(c.data)-c.off {
		return nil, errors.New("truncated ClientHello")
	}
	part := c.data[c.off : c.off+n]
	c.off += n
	return part, nil
}

func (c *helloCursor) takeVector(lengthBytes int) ([]byte, error) {
	prefix, err := c.take(lengthBytes)
	if err != nil {
		return nil, err
	}
	length := 0
	for _, b := range prefix {
		length = length<<8 | int(b)
	}
	return c.take(length)
}

func parseClientHelloRecord(record []byte) helloObservation {
	bad := func(err error) helloObservation { return helloObservation{err: err} }
	if len(record) < 9 || record[0] != 22 || record[5] != 1 {
		return bad(errors.New("first TLS record is not a ClientHello"))
	}
	handshakeLength := int(record[6])<<16 | int(record[7])<<8 | int(record[8])
	if handshakeLength != len(record)-9 {
		return bad(errors.New("ClientHello spans records or has trailing data"))
	}
	c := helloCursor{data: record[9:]}
	if _, err := c.take(2 + 32); err != nil {
		return bad(err)
	}
	if _, err := c.takeVector(1); err != nil {
		return bad(err)
	}
	if _, err := c.takeVector(2); err != nil {
		return bad(err)
	}
	if _, err := c.takeVector(1); err != nil {
		return bad(err)
	}
	extensions, err := c.takeVector(2)
	if err != nil || c.off != len(c.data) {
		return bad(errors.New("invalid ClientHello extensions length"))
	}
	e := helloCursor{data: extensions}
	var observation helloObservation
	seenSNI := false
	for e.off < len(e.data) {
		header, err := e.take(2)
		if err != nil {
			return bad(err)
		}
		data, err := e.takeVector(2)
		if err != nil {
			return bad(err)
		}
		switch binary.BigEndian.Uint16(header) {
		case 0: // RFC 6066 server_name
			if seenSNI {
				return bad(errors.New("duplicate server_name extension"))
			}
			seenSNI = true
			observation.serverName, err = parseServerName(data)
			if err != nil {
				return bad(err)
			}
		case trustAnchorsExtension:
			if observation.trustAnchorsPresent {
				return bad(errors.New("duplicate trust_anchors extension"))
			}
			observation.trustAnchorsPresent = true
			observation.requestedAnchorIDs, err = parseRequestedAnchors(data)
			if err != nil {
				return bad(err)
			}
		}
	}
	return observation
}

func parseServerName(data []byte) (string, error) {
	c := helloCursor{data: data}
	names, err := c.takeVector(2)
	if err != nil || c.off != len(c.data) {
		return "", errors.New("invalid server_name list")
	}
	c = helloCursor{data: names}
	var name string
	for c.off < len(c.data) {
		typ, err := c.take(1)
		if err != nil {
			return "", err
		}
		value, err := c.takeVector(2)
		if err != nil {
			return "", err
		}
		if typ[0] == 0 {
			if name != "" || len(value) == 0 {
				return "", errors.New("duplicate or empty DNS server_name")
			}
			name = string(value)
		}
	}
	if name == "" {
		return "", errors.New("missing DNS server_name")
	}
	return name, nil
}

func parseRequestedAnchors(data []byte) ([][]byte, error) {
	c := helloCursor{data: data}
	items, err := c.takeVector(2)
	if err != nil || c.off != len(c.data) {
		return nil, errors.New("invalid trust_anchors list")
	}
	c = helloCursor{data: items}
	var ids [][]byte
	for c.off < len(c.data) {
		id, err := c.takeVector(1)
		if err != nil || len(id) == 0 || len(id) > 32 {
			return nil, errors.New("invalid trust anchor ID")
		}
		for _, previous := range ids {
			if bytes.Equal(previous, id) {
				return nil, errors.New("duplicate trust anchor ID")
			}
		}
		ids = append(ids, bytes.Clone(id))
	}
	return ids, nil
}

func TestClientHelloRecorderRejectsMalformedInput(t *testing.T) {
	for _, data := range [][]byte{
		nil,
		{0, 1, 0},
		{0, 4, 1, 0x2c, 1, 0x2c},
		{0, 2, 1, 0x2c, 0},
	} {
		if _, err := parseRequestedAnchors(data); err == nil {
			t.Fatal("malformed trust_anchors list accepted")
		}
	}
	if observation := parseClientHelloRecord([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0}); observation.err == nil {
		t.Fatal("non-ClientHello TLS record accepted")
	}
}
