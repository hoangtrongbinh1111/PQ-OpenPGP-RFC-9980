// Package pinning implements the sender policies R2, R3 and R4 of the paper as a
// wrapper around ProtonMail go-crypto's v2 API (no fork, no patch).
//
// store.go: the pin store. It records, per recipient primary fingerprint, every
// encryption subkey the sender has validated, with the LOCAL time it was first
// validated and stored (the model's store4 transition; stored(A,B,PKM,PKE,cut)).
// The creation time inside the key is never used: a forger can backdate it.
//
// Integrity: the JSON file carries an HMAC-SHA256 over its body, keyed by a
// 32-byte local secret kept in a separate file (mode 0600). Load fails with
// ErrStoreTampered if the MAC does not verify. This detects edits by anything that
// can write the store but cannot read the secret (sync, backup, a careless tool).
// It does not protect against malware running as the user, and it does not stop
// rollback to an older store signed with the same secret.
package pinning

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Binding says how a subkey is bound to its primary key.
type Binding string

const (
	// BindingClassical: the binding signature is classical only (e.g. Ed25519, v4 or v6).
	BindingClassical Binding = "classical"
	// BindingComposite: the binding signature is ML-DSA+EdDSA (or SLH-DSA); go-crypto
	// verifies both components of a composite signature (mldsa_eddsa.Verify).
	BindingComposite Binding = "composite"
)

// PinnedSubkey is one record of the store.
type PinnedSubkey struct {
	Fingerprint string                    `json:"fpr"`
	Algo        packet.PublicKeyAlgorithm `json:"algo"`
	PQ          bool                      `json:"pq"`
	Binding     Binding                   `json:"binding"`
	StoredAt    time.Time                 `json:"stored_at"` // local clock, first validation
}

// Contact holds the records for one primary fingerprint.
type Contact struct {
	Subkeys []PinnedSubkey `json:"subkeys"`
}

type storeBody struct {
	Version  int                 `json:"version"`
	Contacts map[string]*Contact `json:"contacts"` // key: primary fingerprint (hex)
}

type storeFile struct {
	storeBody
	MAC string `json:"mac"`
}

// ErrStoreTampered is returned by OpenStore if the HMAC does not verify.
var ErrStoreTampered = errors.New("pinning: store HMAC mismatch (tampered or wrong secret)")

// Store is the pin store. It is not safe for concurrent use.
type Store struct {
	path   string // "" for an in-memory store
	secret []byte
	body   storeBody
	dirty  bool
}

// NewMemStore returns an empty in-memory store (tests, benchmarks).
func NewMemStore(secret []byte) *Store {
	return &Store{secret: secret, body: storeBody{Version: 1, Contacts: map[string]*Contact{}}}
}

// OpenStore loads the store at path, creating the secret at keyPath if absent.
// A missing store file yields an empty store.
func OpenStore(path, keyPath string) (*Store, error) {
	secret, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		secret = make([]byte, 32)
		if _, err = rand.Read(secret); err != nil {
			return nil, err
		}
		if err = os.WriteFile(keyPath, secret, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	s := NewMemStore(secret)
	s.path = path
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return nil, err
	}
	var f storeFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("pinning: parse store: %w", err)
	}
	if f.Contacts == nil {
		f.Contacts = map[string]*Contact{}
	}
	s.body = f.storeBody
	want, err := hex.DecodeString(f.MAC)
	if err != nil || !hmac.Equal(want, s.mac()) {
		return nil, ErrStoreTampered
	}
	return s, nil
}

// mac is HMAC-SHA256(secret, json(body)); encoding/json sorts map keys, so the
// encoding is deterministic.
func (s *Store) mac() []byte {
	b, _ := json.Marshal(s.body)
	m := hmac.New(sha256.New, s.secret)
	m.Write(b)
	return m.Sum(nil)
}

// Bytes returns the serialized store (as written by Save).
func (s *Store) Bytes() ([]byte, error) {
	return json.Marshal(storeFile{storeBody: s.body, MAC: hex.EncodeToString(s.mac())})
}

// Save writes the store atomically (temp file + rename, mode 0600).
func (s *Store) Save() error {
	if s.path == "" {
		s.dirty = false
		return nil
	}
	b, err := s.Bytes()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".pinstore-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Chmod(0o600)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), s.path); err == nil {
		s.dirty = false
	}
	return err
}

// Lookup returns the record of subkey sub of primary.
func (s *Store) Lookup(primary, sub string) (PinnedSubkey, bool) {
	if c := s.body.Contacts[primary]; c != nil {
		for _, r := range c.Subkeys {
			if r.Fingerprint == sub {
				return r, true
			}
		}
	}
	return PinnedSubkey{}, false
}

// HasPQ reports whether the store holds any PQ encryption subkey for primary.
func (s *Store) HasPQ(primary string) bool {
	if c := s.body.Contacts[primary]; c != nil {
		for _, r := range c.Subkeys {
			if r.PQ {
				return true
			}
		}
	}
	return false
}

// record stores a validated subkey the first time it is seen (store4). Later
// sightings never change StoredAt.
func (s *Store) record(primary string, r PinnedSubkey) {
	if _, ok := s.Lookup(primary, r.Fingerprint); ok {
		return
	}
	c := s.body.Contacts[primary]
	if c == nil {
		c = &Contact{}
		s.body.Contacts[primary] = c
	}
	c.Subkeys = append(c.Subkeys, r)
	s.dirty = true
}

// Len returns the number of contacts.
func (s *Store) Len() int { return len(s.body.Contacts) }
