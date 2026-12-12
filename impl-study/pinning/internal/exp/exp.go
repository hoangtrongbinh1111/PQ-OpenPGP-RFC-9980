// Package exp rebuilds the E2, E2', E3a, E3b and E4 situations of impl-study/RESULTS.md
// and runs them with the sender policy off (plain go-crypto) or on (package pinning).
// E2/E2' and the v4 migration certificates are the exported packets in
// impl-study/sequoia/e2-export/; the v6 E3/E4 certificates are generated as in
// gocrypto-e23/main.go (they were never exported).
package exp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"pqopenpgp/pinning"
)

// Sender timeline (local clock). Key creation times: T0 = 2026-01-01, Bob's genuine
// ID-35 subkey 2026-01-02, forged subkey 2026-01-03 (as in the export run).
var (
	T0     = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	TStore = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC) // sender imports the genuine certs
	DA     = time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC) // sender's cut-off D_A (< Q-day)
	Now    = time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)  // forged/stripped material arrives; send
)

func must(err error, what string) {
	if err != nil {
		panic(what + ": " + err.Error())
	}
}

func readArmored(path string) *openpgp.Entity {
	f, err := os.Open(path)
	must(err, path)
	defer f.Close()
	el, err := openpgp.ReadArmoredKeyRing(f)
	must(err, path)
	return el[0]
}

// Pub serializes the public certificate of e.
func Pub(e *openpgp.Entity) []byte {
	var b bytes.Buffer
	must(e.Serialize(&b), "serialize")
	return b.Bytes()
}

// ReadPub parses one certificate.
func ReadPub(b []byte) *openpgp.Entity {
	el, err := openpgp.ReadKeyRing(bytes.NewReader(b))
	must(err, "read cert")
	return el[0]
}

// Merge appends the subkeys of update that stored lacks (append-only refresh, as
// sq/gpg/RNP do), and returns the re-parsed certificate.
func Merge(stored, update *openpgp.Entity) *openpgp.Entity {
	m := ReadPub(Pub(stored))
	have := map[string]bool{}
	for _, s := range m.Subkeys {
		have[string(s.PublicKey.Fingerprint)] = true
	}
	for _, s := range update.Subkeys {
		if !have[string(s.PublicKey.Fingerprint)] {
			m.Subkeys = append(m.Subkeys, s)
		}
	}
	return ReadPub(Pub(m))
}

// Strip removes every subkey of algorithm alg (no signature needs to be forged).
func Strip(e *openpgp.Entity, alg packet.PublicKeyAlgorithm) *openpgp.Entity {
	c := ReadPub(Pub(e))
	var keep []openpgp.Subkey
	for _, s := range c.Subkeys {
		if s.PublicKey.PubKeyAlgo != alg {
			keep = append(keep, s)
		}
	}
	c.Subkeys = keep
	return ReadPub(Pub(c))
}

func cfgAt(alg packet.PublicKeyAlgorithm, v6 bool, t time.Time) *packet.Config {
	return &packet.Config{Algorithm: alg, V6Keys: v6, Time: func() time.Time { return t }}
}

// Case is one experiment: certificates the sender imported at TStore (before D_A),
// the recipients it encrypts to at Now, and secret keys that try to decrypt.
type Case struct {
	Name, Desc string
	Pre        []*openpgp.Entity
	To         []*openpgp.Entity
	Decryptors []Decryptor
}

// Decryptor is a labelled secret key.
type Decryptor struct {
	Label string
	Keys  openpgp.EntityList
}

// World holds the material.
type World struct{ Cases []Case }

// Load builds all cases. dir is impl-study/sequoia/e2-export.
func Load(dir string) *World {
	p := func(n string) string { return filepath.Join(dir, n) }
	bobGen := readArmored(p("bob-genuine.pub.asc"))
	forged := readArmored(p("forged-update.pub.asc"))
	bobSec := readArmored(p("bob.sec.asc"))
	attSec := readArmored(p("attacker.sec.asc"))
	mig := readArmored(p("mig-v4.pub.asc"))
	migRen := readArmored(p("mig-v4-renewed.pub.asc"))
	merged := Merge(bobGen, forged)

	// backdated forgery: the attacker holds Bob's primary secret (attacker.sec.asc) and
	// binds a fresh ID-35 subkey whose creation and binding time claim 2025-12-01.
	bd := readArmored(p("attacker.sec.asc"))
	bd.Subkeys = nil
	must(bd.AddEncryptionSubkey(cfgAt(packet.PubKeyAlgoMlkem768X25519, false, time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC))), "backdated subkey")
	backdated := ReadPub(Pub(bd))

	// v6 composite certificates (ML-DSA-65+Ed25519 primary), as in gocrypto-e23/main.go
	carol, err := openpgp.NewEntity("Carol", "", "carol@example.org", cfgAt(packet.PubKeyAlgoMldsa65Ed25519, true, T0))
	must(err, "carol")
	must(carol.AddEncryptionSubkey(cfgAt(packet.PubKeyAlgoX25519, true, T0.Add(24*time.Hour))), "carol x25519")
	dave, err := openpgp.NewEntity("Dave", "", "dave@example.org", cfgAt(packet.PubKeyAlgoMldsa65Ed25519, true, T0))
	must(err, "dave")
	dave.Subkeys = nil
	must(dave.AddEncryptionSubkey(cfgAt(packet.PubKeyAlgoX25519, true, T0)), "dave x25519")
	must(dave.AddEncryptionSubkey(cfgAt(packet.PubKeyAlgoMlkem768X25519, true, T0.Add(24*time.Hour))), "dave mlkem")
	eve, err := openpgp.NewEntity("Eve", "", "eve@example.org", cfgAt(packet.PubKeyAlgoEd25519, false, T0))
	must(err, "eve")
	carolP, daveP, eveP := ReadPub(Pub(carol)), ReadPub(Pub(dave)), ReadPub(Pub(eve))

	bob := Decryptor{"Bob", openpgp.EntityList{bobSec}}
	att := Decryptor{"attacker", openpgp.EntityList{attSec}}
	attBD := Decryptor{"attacker", openpgp.EntityList{bd}}
	return &World{Cases: []Case{
		{"E2", "forged subkey (v4, Ed25519-bound), no stored cert", nil, []*openpgp.Entity{forged}, []Decryptor{att, bob}},
		{"E2-bd", "E2 with forged subkey backdated to 2025-12-01", nil, []*openpgp.Entity{backdated}, []Decryptor{attBD, bob}},
		{"E2-ctrl", "genuine classically bound cert, first contact after D_A", nil, []*openpgp.Entity{bobGen}, []Decryptor{att, bob}},
		{"E2'", "forged update merged into stored genuine cert", []*openpgp.Entity{bobGen}, []*openpgp.Entity{merged}, []Decryptor{att, bob}},
		{"E2'-bd", "backdated forged update merged into stored cert", []*openpgp.Entity{bobGen}, []*openpgp.Entity{Merge(bobGen, backdated)}, []Decryptor{attBD, bob}},
		{"E3a-v6", "v6 composite cert: ID-35 + newer X25519 subkey", []*openpgp.Entity{carolP}, []*openpgp.Entity{carolP}, []Decryptor{{"Carol", openpgp.EntityList{carol}}}},
		{"E3a-v4", "v4 migration cert, X25519 binding renewed after ID-35", []*openpgp.Entity{mig}, []*openpgp.Entity{migRen}, nil},
		{"E3b-v6", "v6 composite cert, ID-35 subkey stripped", []*openpgp.Entity{daveP}, []*openpgp.Entity{Strip(daveP, packet.PubKeyAlgoMlkem768X25519)}, []Decryptor{{"Dave", openpgp.EntityList{dave}}}},
		{"E3b-v4", "v4 migration cert, ID-35 subkey stripped", []*openpgp.Entity{mig}, []*openpgp.Entity{Strip(mig, packet.PubKeyAlgoMlkem768X25519)}, nil},
		{"E4", "PQ recipient (v6 Dave) + classical recipient (v4 Eve)", []*openpgp.Entity{daveP, eveP}, []*openpgp.Entity{daveP, eveP}, []Decryptor{{"Dave", openpgp.EntityList{dave}}, {"Eve", openpgp.EntityList{eve}}}},
	}}
}

// OnPolicy is the policy used for the "on" column: R4 pin + R2 preferPQ +
// downgrade detection + R3 mixed check (pqOnly is reported separately).
func OnPolicy() pinning.Policy {
	return pinning.Policy{Cutoff: DA, Pin: true, PreferPQ: true, DetectDowngrade: true, CheckMixed: true}
}

// Run executes case c. p == nil: policy off (plain openpgp.Encrypt). Otherwise the
// sender first imports c.Pre at TStore, then encrypts at Now under *p.
func Run(c Case, p *pinning.Policy) string {
	cfg := &packet.Config{Time: func() time.Time { return Now }}
	var ct bytes.Buffer
	var w io.WriteCloser
	var err error
	if p == nil {
		w, err = openpgp.Encrypt(&ct, c.To, nil, nil, nil, cfg)
	} else {
		st := pinning.NewMemStore([]byte("test-secret"))
		pre := *p
		pre.Now = func() time.Time { return TStore }
		for _, e := range c.Pre {
			pre.Observe(st, e, &packet.Config{Time: pre.Now})
		}
		on := *p
		on.Now = func() time.Time { return Now }
		w, _, err = pinning.Encrypt(&ct, c.To, nil, st, &on, cfg)
	}
	if err != nil {
		return "REFUSED: " + short(err)
	}
	io.WriteString(w, "secret for "+c.Name)
	must(w.Close(), "close")
	out := PKESKs(ct.Bytes())
	var dec []string
	for _, d := range c.Decryptors {
		if Decrypts(ct.Bytes(), d.Keys) {
			dec = append(dec, d.Label+" decrypts")
		} else {
			dec = append(dec, d.Label+" fails")
		}
	}
	if len(dec) > 0 {
		out += "; " + strings.Join(dec, ", ")
	}
	return out
}

func short(err error) string {
	for _, s := range []error{pinning.ErrNotPinned, pinning.ErrDowngrade, pinning.ErrMixed, pinning.ErrNoPQ, pinning.ErrNoKey} {
		if errorsIs(err, s) {
			name := map[error]string{pinning.ErrNotPinned: "ErrNotPinned (R4)", pinning.ErrDowngrade: "ErrDowngrade (A5)",
				pinning.ErrMixed: "ErrMixed (R3)", pinning.ErrNoPQ: "ErrNoPQ (R2)", pinning.ErrNoKey: "ErrNoKey"}[s]
			return name
		}
	}
	return err.Error()
}

// PKESKs lists "algo/keyid" of each PKESK in ct.
func PKESKs(ct []byte) string {
	var out []string
	pr := packet.NewReader(bytes.NewReader(ct))
	for {
		p, err := pr.Next()
		if err != nil {
			break
		}
		if k, ok := p.(*packet.EncryptedKey); ok {
			out = append(out, fmt.Sprintf("PKESK %d/%016X", k.Algo, k.KeyId))
		}
	}
	return strings.Join(out, " + ")
}

// Decrypts reports whether keys decrypt ct.
func Decrypts(ct []byte, keys openpgp.EntityList) bool {
	md, err := openpgp.ReadMessage(bytes.NewReader(ct), keys, nil, &packet.Config{Time: func() time.Time { return Now }})
	if err != nil {
		return false
	}
	_, err = io.ReadAll(md.UnverifiedBody)
	return err == nil
}

func errorsIs(err, target error) bool { return errors.Is(err, target) }
