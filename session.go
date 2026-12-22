// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

// Session store data needed in resumption.
// Entries without authentication metadata are ignored. Sessions are rechecked
// against the current authentication policy.
type Session struct {
	// ID store session id
	ID []byte
	// Secret store session master secret
	Secret []byte
	// Version identifies sessions carrying authentication and negotiation metadata.
	Version              uint8
	IsClient             bool
	CipherSuiteID        CipherSuiteID
	ExtendedMasterSecret bool
	PeerCertificates     [][]byte
	IdentityHint         []byte
}

func (s *State) session() Session {
	return Session{
		ID:                   append([]byte(nil), s.SessionID...),
		Secret:               append([]byte(nil), s.masterSecret...),
		Version:              1,
		IsClient:             s.isClient,
		CipherSuiteID:        s.cipherSuite.ID(),
		ExtendedMasterSecret: s.extendedMasterSecret,
		PeerCertificates:     s.PeerCertificates,
		IdentityHint:         append([]byte(nil), s.IdentityHint...),
	}
}

// Legacy entries lack the metadata needed to authenticate a resumed session.
func (s Session) usable(cfg *handshakeConfig, isClient bool) bool {
	if s.Version != 1 || s.IsClient != isClient || len(s.ID) == 0 || len(s.Secret) != 48 {
		return false
	}
	var suite CipherSuite
	for _, candidate := range cfg.localCipherSuites {
		if candidate.ID() == s.CipherSuiteID {
			suite = candidate
			break
		}
	}
	if suite == nil {
		return false
	}
	if isClient {
		return true
	}

	// Client-authenticated sessions are not stored by this implementation.
	return cfg.clientAuth == NoClientCert || cfg.clientAuth == RequestClientCert
}

// SessionStore defines methods needed for session resumption.
// Stores must preserve every Session field, including authentication metadata.
// Entries containing only an ID and Secret are ignored and require a full handshake.
type SessionStore interface {
	// Set save a session.
	// For client, use server name as key.
	// For server, use session id.
	Set(key []byte, s Session) error
	// Get fetch a session.
	Get(key []byte) (Session, error)
	// Del clean saved session.
	Del(key []byte) error
}
