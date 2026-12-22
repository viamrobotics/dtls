// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v2/connctx"
	"github.com/viamrobotics/dtls/v2/internal/ciphersuite"
	"github.com/viamrobotics/dtls/v2/pkg/protocol"
	"github.com/viamrobotics/dtls/v2/pkg/protocol/handshake"
	"github.com/viamrobotics/dtls/v2/pkg/protocol/recordlayer"
)

func TestHandshakeCacheSinglePush(t *testing.T) {
	for _, test := range []struct {
		Name     string
		Rule     []handshakeCachePullRule
		Input    []handshakeCacheItem
		Expected []byte
	}{
		{
			Name: "Single Push",
			Input: []handshakeCacheItem{
				{0, true, 0, 0, []byte{0x00}},
			},
			Rule: []handshakeCachePullRule{
				{0, 0, true, false},
			},
			Expected: []byte{0x00},
		},
		{
			Name: "Multi Push",
			Input: []handshakeCacheItem{
				{0, true, 0, 0, []byte{0x00}},
				{1, true, 0, 1, []byte{0x01}},
				{2, true, 0, 2, []byte{0x02}},
			},
			Rule: []handshakeCachePullRule{
				{0, 0, true, false},
				{1, 0, true, false},
				{2, 0, true, false},
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},
		{
			Name: "Multi Push, Rules set order",
			Input: []handshakeCacheItem{
				{2, true, 0, 2, []byte{0x02}},
				{0, true, 0, 0, []byte{0x00}},
				{1, true, 0, 1, []byte{0x01}},
			},
			Rule: []handshakeCachePullRule{
				{0, 0, true, false},
				{1, 0, true, false},
				{2, 0, true, false},
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},

		{
			Name: "Multi Push, Dupe Seqnum",
			Input: []handshakeCacheItem{
				{0, true, 0, 0, []byte{0x00}},
				{1, true, 0, 1, []byte{0x01}},
				{1, true, 0, 1, []byte{0x01}},
			},
			Rule: []handshakeCachePullRule{
				{0, 0, true, false},
				{1, 0, true, false},
			},
			Expected: []byte{0x00, 0x01},
		},
		{
			Name: "Multi Push, Dupe Seqnum Client/Server",
			Input: []handshakeCacheItem{
				{0, true, 0, 0, []byte{0x00}},
				{1, true, 0, 1, []byte{0x01}},
				{1, false, 0, 1, []byte{0x02}},
			},
			Rule: []handshakeCachePullRule{
				{0, 0, true, false},
				{1, 0, true, false},
				{1, 0, false, false},
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},
		{
			Name: "Multi Push, Dupe Seqnum with Unique HandshakeType",
			Input: []handshakeCacheItem{
				{1, true, 0, 0, []byte{0x00}},
				{2, true, 0, 1, []byte{0x01}},
				{3, false, 0, 0, []byte{0x02}},
			},
			Rule: []handshakeCachePullRule{
				{1, 0, true, false},
				{2, 0, true, false},
				{3, 0, false, false},
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},
		{
			Name: "Multi Push, Wrong epoch",
			Input: []handshakeCacheItem{
				{1, true, 0, 0, []byte{0x00}},
				{2, true, 1, 1, []byte{0x01}},
				{2, true, 0, 2, []byte{0x11}},
				{3, false, 0, 0, []byte{0x02}},
				{3, false, 1, 0, []byte{0x12}},
				{3, false, 2, 0, []byte{0x12}},
			},
			Rule: []handshakeCachePullRule{
				{1, 0, true, false},
				{2, 1, true, false},
				{3, 0, false, false},
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},
	} {
		h := newHandshakeCache()
		for _, i := range test.Input {
			if err := h.push(i.data, i.epoch, i.messageSequence, i.typ, i.isClient); err != nil {
				t.Fatal(err)
			}
		}
		verifyData := h.pullAndMerge(test.Rule...)
		if !bytes.Equal(verifyData, test.Expected) {
			t.Errorf("handshakeCache '%s' exp: % 02x actual % 02x", test.Name, test.Expected, verifyData)
		}
	}
}

func TestHandshakeCacheSessionHash(t *testing.T) {
	for _, test := range []struct {
		Name     string
		Rule     []handshakeCachePullRule
		Input    []handshakeCacheItem
		Expected []byte
	}{
		{
			Name: "Standard Handshake",
			Input: []handshakeCacheItem{
				{handshake.TypeClientHello, true, 0, 0, []byte{0x00}},
				{handshake.TypeServerHello, false, 0, 1, []byte{0x01}},
				{handshake.TypeCertificate, false, 0, 2, []byte{0x02}},
				{handshake.TypeServerKeyExchange, false, 0, 3, []byte{0x03}},
				{handshake.TypeServerHelloDone, false, 0, 4, []byte{0x04}},
				{handshake.TypeClientKeyExchange, true, 0, 5, []byte{0x05}},
			},
			Expected: []byte{0x17, 0xe8, 0x8d, 0xb1, 0x87, 0xaf, 0xd6, 0x2c, 0x16, 0xe5, 0xde, 0xbf, 0x3e, 0x65, 0x27, 0xcd, 0x00, 0x6b, 0xc0, 0x12, 0xbc, 0x90, 0xb5, 0x1a, 0x81, 0x0c, 0xd8, 0x0c, 0x2d, 0x51, 0x1f, 0x43},
		},
		{
			Name: "Handshake With Client Cert Request",
			Input: []handshakeCacheItem{
				{handshake.TypeClientHello, true, 0, 0, []byte{0x00}},
				{handshake.TypeServerHello, false, 0, 1, []byte{0x01}},
				{handshake.TypeCertificate, false, 0, 2, []byte{0x02}},
				{handshake.TypeServerKeyExchange, false, 0, 3, []byte{0x03}},
				{handshake.TypeCertificateRequest, false, 0, 4, []byte{0x04}},
				{handshake.TypeServerHelloDone, false, 0, 5, []byte{0x05}},
				{handshake.TypeClientKeyExchange, true, 0, 6, []byte{0x06}},
			},
			Expected: []byte{0x57, 0x35, 0x5a, 0xc3, 0x30, 0x3c, 0x14, 0x8f, 0x11, 0xae, 0xf7, 0xcb, 0x17, 0x94, 0x56, 0xb9, 0x23, 0x2c, 0xde, 0x33, 0xa8, 0x18, 0xdf, 0xda, 0x2c, 0x2f, 0xcb, 0x93, 0x25, 0x74, 0x9a, 0x6b},
		},
		{
			Name: "Handshake Ignores after ClientKeyExchange",
			Input: []handshakeCacheItem{
				{handshake.TypeClientHello, true, 0, 0, []byte{0x00}},
				{handshake.TypeServerHello, false, 0, 1, []byte{0x01}},
				{handshake.TypeCertificate, false, 0, 2, []byte{0x02}},
				{handshake.TypeServerKeyExchange, false, 0, 3, []byte{0x03}},
				{handshake.TypeCertificateRequest, false, 0, 4, []byte{0x04}},
				{handshake.TypeServerHelloDone, false, 0, 5, []byte{0x05}},
				{handshake.TypeClientKeyExchange, true, 0, 6, []byte{0x06}},
				{handshake.TypeCertificateVerify, true, 0, 7, []byte{0x07}},
				{handshake.TypeFinished, true, 1, 7, []byte{0x08}},
				{handshake.TypeFinished, false, 1, 7, []byte{0x09}},
			},
			Expected: []byte{0x57, 0x35, 0x5a, 0xc3, 0x30, 0x3c, 0x14, 0x8f, 0x11, 0xae, 0xf7, 0xcb, 0x17, 0x94, 0x56, 0xb9, 0x23, 0x2c, 0xde, 0x33, 0xa8, 0x18, 0xdf, 0xda, 0x2c, 0x2f, 0xcb, 0x93, 0x25, 0x74, 0x9a, 0x6b},
		},
		{
			Name: "Handshake Ignores wrong epoch",
			Input: []handshakeCacheItem{
				{handshake.TypeClientHello, true, 0, 0, []byte{0x00}},
				{handshake.TypeServerHello, false, 0, 1, []byte{0x01}},
				{handshake.TypeCertificate, false, 0, 2, []byte{0x02}},
				{handshake.TypeServerKeyExchange, false, 0, 3, []byte{0x03}},
				{handshake.TypeCertificateRequest, false, 0, 4, []byte{0x04}},
				{handshake.TypeServerHelloDone, false, 0, 5, []byte{0x05}},
				{handshake.TypeClientKeyExchange, true, 0, 6, []byte{0x06}},
				{handshake.TypeCertificateVerify, true, 0, 7, []byte{0x07}},
				{handshake.TypeFinished, true, 0, 7, []byte{0xf0}},
				{handshake.TypeFinished, false, 0, 7, []byte{0xf1}},
				{handshake.TypeFinished, true, 1, 7, []byte{0x08}},
				{handshake.TypeFinished, false, 1, 7, []byte{0x09}},
				{handshake.TypeFinished, true, 0, 7, []byte{0xf0}},
				{handshake.TypeFinished, false, 0, 7, []byte{0xf1}},
			},
			Expected: []byte{0x57, 0x35, 0x5a, 0xc3, 0x30, 0x3c, 0x14, 0x8f, 0x11, 0xae, 0xf7, 0xcb, 0x17, 0x94, 0x56, 0xb9, 0x23, 0x2c, 0xde, 0x33, 0xa8, 0x18, 0xdf, 0xda, 0x2c, 0x2f, 0xcb, 0x93, 0x25, 0x74, 0x9a, 0x6b},
		},
	} {
		h := newHandshakeCache()
		for _, i := range test.Input {
			if err := h.push(i.data, i.epoch, i.messageSequence, i.typ, i.isClient); err != nil {
				t.Fatal(err)
			}
		}

		cipherSuite := ciphersuite.TLSEcdheEcdsaWithAes128GcmSha256{}
		verifyData, err := h.sessionHash(cipherSuite.HashFunc(), 0)
		if err != nil {
			t.Error(err)
		}
		if !bytes.Equal(verifyData, test.Expected) {
			t.Errorf("handshakeCacheSesssionHassh '%s' exp: % 02x actual % 02x", test.Name, test.Expected, verifyData)
		}
	}
}

func TestHandshakeCacheLimits(t *testing.T) {
	t.Run("duplicates preserve original transcript", func(t *testing.T) {
		cache := newHandshakeCache()
		original := []byte{1, 2, 3}
		if err := cache.push(original, 1, 4, handshake.TypeFinished, true); err != nil {
			t.Fatal(err)
		}
		original[0] = 9
		for i := 0; i <= handshakeCacheMaxCount; i++ {
			if err := cache.push([]byte{4}, 1, 4, handshake.TypeCertificate, true); err != nil {
				t.Fatal(err)
			}
		}
		if len(cache.cache) != 1 || !bytes.Equal(cache.cache[0].data, []byte{1, 2, 3}) || cache.size != 3 {
			t.Fatalf("duplicate changed the cache: %d items, data %v, size %d", len(cache.cache), cache.cache[0].data, cache.size)
		}
		if err := cache.push([]byte{4}, 1, 4, handshake.TypeFinished, false); err != nil {
			t.Fatal(err)
		}
		if err := cache.push([]byte{4}, 2, 4, handshake.TypeFinished, true); err != nil {
			t.Fatal(err)
		}
		if len(cache.cache) != 3 {
			t.Fatalf("expected 3 items, got %d", len(cache.cache))
		}
	})
	t.Run("empty messages have a count limit", func(t *testing.T) {
		cache := newHandshakeCache()
		for i := uint16(0); i < handshakeCacheMaxCount; i++ {
			if err := cache.push(nil, 0, i, handshake.TypeServerHelloDone, false); err != nil {
				t.Fatal(err)
			}
		}
		if err := cache.push(nil, 0, handshakeCacheMaxCount, handshake.TypeServerHelloDone, false); !errors.Is(err, errHandshakeCacheOverflow) {
			t.Fatalf("expected %v, got %v", errHandshakeCacheOverflow, err)
		}
		if len(cache.cache) != handshakeCacheMaxCount {
			t.Fatalf("expected %d items, got %d", handshakeCacheMaxCount, len(cache.cache))
		}
	})
	t.Run("payload bytes have a limit", func(t *testing.T) {
		cache := newHandshakeCache()
		if err := cache.push(make([]byte, handshakeCacheMaxSize), 0, 0, handshake.TypeCertificate, false); err != nil {
			t.Fatal(err)
		}
		if err := cache.push([]byte{1}, 0, 1, handshake.TypeCertificate, true); !errors.Is(err, errHandshakeCacheOverflow) {
			t.Fatalf("expected %v, got %v", errHandshakeCacheOverflow, err)
		}
		if len(cache.cache) != 1 || cache.size != handshakeCacheMaxSize {
			t.Fatalf("overflowing push changed the cache: %d items, size %d", len(cache.cache), cache.size)
		}
	})
}

type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error)      { return len(b), nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

func newHandshakeCacheTestConn() *Conn {
	return &Conn{
		handshakeCache:          newHandshakeCache(),
		fragmentBuffer:          newFragmentBuffer(),
		log:                     logging.NewDefaultLoggerFactory().NewLogger("dtls"),
		replayProtectionWindow:  64,
		nextConn:                connctx.New(discardConn{}),
		maximumTransmissionUnit: defaultMTU,
	}
}

// Exercise both paths into the cache after handshake completion: fresh inbound
// messages across sequence wraparound, and repeated outbound Finished messages.
func TestHandshakeCachePostHandshakeFlood(t *testing.T) {
	conn := newHandshakeCacheTestConn()
	if err := conn.handshakeCache.push([]byte{1}, 1, 0, handshake.TypeFinished, false); err != nil {
		t.Fatal(err)
	}
	conn.setHandshakeCompletedSuccessfully()

	// 1<<16 + 1 messages wraps the message sequence.
	for i := uint64(0); i <= 1<<16; i++ {
		header := handshake.Header{Type: handshake.TypeServerHelloDone, MessageSequence: uint16(i)}
		payload, err := header.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		record := recordlayer.Header{
			ContentType:    protocol.ContentTypeHandshake,
			Version:        protocol.Version1_2,
			SequenceNumber: i,
			ContentLen:     handshake.HeaderLength,
		}
		raw, err := record.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		isHandshake, alert, err := conn.handleIncomingPacket(context.Background(), append(raw, payload...), false)
		if err != nil || alert != nil || !isHandshake {
			t.Fatalf("message %d: handshake %v, alert %v, err %v", i, isHandshake, alert, err)
		}
	}

	finished := &handshake.Handshake{Message: &handshake.MessageFinished{VerifyData: []byte{1}}}
	pkt := &packet{record: &recordlayer.RecordLayer{
		Header: recordlayer.Header{Version: protocol.Version1_2, Epoch: 1}, Content: finished,
	}}
	for i := 0; i <= handshakeCacheMaxCount; i++ {
		if err := conn.writePackets(context.Background(), []*packet{pkt}); err != nil {
			t.Fatalf("outbound message %d: %v", i, err)
		}
	}

	if len(conn.handshakeCache.cache) != 1 || conn.handshakeCache.size != 1 {
		t.Fatalf("cache grew after the handshake: %d items, size %d", len(conn.handshakeCache.cache), conn.handshakeCache.size)
	}
	if !bytes.Equal(conn.handshakeCache.cache[0].data, []byte{1}) {
		t.Fatalf("cached transcript changed after the handshake: %v", conn.handshakeCache.cache[0].data)
	}
}

func TestHandshakeCacheOverflowAbortsHandshake(t *testing.T) {
	conn := newHandshakeCacheTestConn()
	for i := uint16(0); i < handshakeCacheMaxCount; i++ {
		if err := conn.handshakeCache.push(nil, 0, i+1, handshake.TypeClientHello, true); err != nil {
			t.Fatal(err)
		}
	}
	record := &recordlayer.RecordLayer{
		Header:  recordlayer.Header{Version: protocol.Version1_2},
		Content: &handshake.Handshake{Message: &handshake.MessageServerHelloDone{}},
	}
	raw, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	_, fatalAlert, err := conn.handleIncomingPacket(context.Background(), raw, false)
	if !errors.Is(err, errHandshakeCacheOverflow) || fatalAlert == nil {
		t.Fatalf("expected %v with an alert, got alert %v, err %v", errHandshakeCacheOverflow, fatalAlert, err)
	}
	if len(conn.handshakeCache.cache) != handshakeCacheMaxCount {
		t.Fatalf("expected %d items, got %d", handshakeCacheMaxCount, len(conn.handshakeCache.cache))
	}

	if err := conn.writePackets(context.Background(), []*packet{{record: record}}); !errors.Is(err, errHandshakeCacheOverflow) {
		t.Fatalf("writePackets: expected %v, got %v", errHandshakeCacheOverflow, err)
	}
}
