// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"context"
	"testing"

	"github.com/pion/logging"
	"github.com/viamrobotics/dtls/v2/internal/ciphersuite"
	"github.com/viamrobotics/dtls/v2/pkg/protocol/handshake"
)

func TestSessionUsable(t *testing.T) {
	suite := &ciphersuite.TLSEcdheEcdsaWithAes128GcmSha256{}
	valid := Session{ID: []byte{1}, Secret: make([]byte, 48), Version: 1, CipherSuiteID: suite.ID()}
	clientSession := valid
	clientSession.IsClient = true
	legacy := Session{ID: valid.ID, Secret: valid.Secret}
	shortSecret := valid
	shortSecret.Secret = make([]byte, 47)
	otherSuite := valid
	otherSuite.CipherSuiteID = TLS_PSK_WITH_AES_128_GCM_SHA256

	for _, test := range []struct {
		name       string
		session    Session
		clientAuth ClientAuthType
		isClient   bool
		usable     bool
	}{
		{name: "server session on server", session: valid, usable: true},
		{name: "client session on client", session: clientSession, isClient: true, usable: true},
		{name: "client session on server", session: clientSession},
		{name: "server session on client", session: valid, isClient: true},
		{name: "legacy entry", session: legacy},
		{name: "short secret", session: shortSecret},
		{name: "cipher suite not configured", session: otherSuite},
		{name: "server now requires a client certificate", session: valid, clientAuth: RequireAndVerifyClientCert},
		{name: "server requests a client certificate", session: valid, clientAuth: RequestClientCert, usable: true},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			cfg := &handshakeConfig{localCipherSuites: []CipherSuite{suite}, clientAuth: test.clientAuth}
			if usable := test.session.usable(cfg, test.isClient); usable != test.usable {
				t.Fatalf("usable = %v, want %v", usable, test.usable)
			}
		})
	}
}

type countingSessionStore struct {
	SessionStore
	sets int
}

func (s *countingSessionStore) Set([]byte, Session) error {
	s.sets++
	return nil
}

func TestFlight4DoesNotSaveSessionBeforeFinished(t *testing.T) {
	store := &countingSessionStore{}
	cfg := &handshakeConfig{
		sessionStore:     store,
		log:              logging.NewDefaultLoggerFactory().NewLogger("dtls"),
		localPSKCallback: func([]byte) ([]byte, error) { return []byte("test key"), nil },
	}
	state := &State{cipherSuite: &ciphersuite.TLSPskWithAes128GcmSha256{}, SessionID: []byte("session")}
	cache := newHandshakeCache()
	message := &handshake.MessageClientKeyExchange{IdentityHint: []byte("peer")}
	raw, err := (&handshake.Handshake{Message: message}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cache.push(raw, 0, 0, message.Type(), true)

	flight, alertPtr, err := flight4Parse(context.Background(), &flight4TestMockFlightConn{}, state, cache, cfg)
	if err != nil || alertPtr != nil || flight != 0 {
		t.Fatalf("flight4Parse: flight %v, alert %v, err %v", flight, alertPtr, err)
	}
	if !state.cipherSuite.IsInitialized() {
		t.Fatal("expected the key exchange to be processed")
	}
	if store.sets != 0 {
		t.Fatalf("session saved %d times before the client Finished", store.sets)
	}
}
