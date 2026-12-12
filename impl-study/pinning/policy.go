package pinning

// policy.go: sender policy and encryption-key selection.
//
// Per recipient, the policy
//  1. lists the encryption subkeys that go-crypto itself considers valid now
//     (binding signature, flags, expiry, revocation; composite bindings need both
//     components), and classifies each as PQ/classical and composite/classical bound;
//  2. records every such subkey in the store with the local time (store4);
//  3. drops subkeys the rules forbid:
//     R4 pin:  after D_A, a classically bound PQ subkey is usable only if the store
//              recorded it before D_A (c-pin4). Composite-bound subkeys need no pin.
//     R2 pqOnly: classical subkeys are never used.
//  4. chooses one subkey: with PreferPQ (R2, no silent fallback) a usable PQ subkey
//     always wins over a classical one (composite-bound first, then newest binding);
//  5. refuses classical-only encryption if the store already holds a PQ subkey for
//     this primary (DetectDowngrade, the stripping defense for A5);
// and across recipients it refuses a PQ/classical mix unless confirmed (R3).
// It then calls openpgp.Encrypt with each recipient restricted to the chosen subkey.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// Policy configures the sender rules. The zero value disables all of them, and
// Encrypt then behaves exactly like openpgp.Encrypt.
type Policy struct {
	Cutoff          time.Time        // D_A (local clock); zero: never passed
	Pin             bool             // R4
	PQOnly          bool             // R2 strict: never encrypt to a classical subkey
	PreferPQ        bool             // R2: never pick classical when a usable PQ subkey exists
	DetectDowngrade bool             // A5: classical-only cert, but store holds a PQ subkey
	CheckMixed      bool             // R3: refuse PQ + classical recipients ...
	ConfirmMixed    bool             // ... unless the user confirmed the mix
	Now             func() time.Time // local clock; nil: time.Now
}

func (p *Policy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Policy) active() bool {
	return p.Pin || p.PQOnly || p.PreferPQ || p.DetectDowngrade || p.CheckMixed
}

// CutPassed reports whether D_A has passed at local time t.
func (p *Policy) CutPassed(t time.Time) bool { return !p.Cutoff.IsZero() && !t.Before(p.Cutoff) }

// Sentinel errors (wrapped with details).
var (
	ErrNotPinned = errors.New("pinning: classically bound PQ subkey not stored before D_A; ask for a composite-bound certificate (R4)")
	ErrNoPQ      = errors.New("pinning: no usable PQ subkey and PQ-only is set (R2)")
	ErrDowngrade = errors.New("pinning: certificate offers only classical encryption but a PQ subkey is on record: possible stripping (A5)")
	ErrMixed     = errors.New("pinning: recipients mix PQ and classical encryption; confirmation required (R3)")
	ErrNoKey     = errors.New("pinning: no valid encryption subkey")
)

// Candidate is a currently valid encryption subkey of a recipient.
type Candidate struct {
	Subkey      *openpgp.Subkey
	Fingerprint string
	Algo        packet.PublicKeyAlgorithm
	PQ          bool
	Binding     Binding
	BindingTime time.Time
}

// Choice is the outcome for one recipient.
type Choice struct {
	Primary  string
	Chosen   Candidate
	Warnings []string
}

func fpr(b []byte) string { return hex.EncodeToString(b) }

func isPQEnc(a packet.PublicKeyAlgorithm) bool {
	return a == packet.PubKeyAlgoMlkem768X25519 || a == packet.PubKeyAlgoMlkem1024X448
}

func isPQSig(a packet.PublicKeyAlgorithm) bool {
	switch a {
	case packet.PubKeyAlgoMldsa65Ed25519, packet.PubKeyAlgoMldsa87Ed448,
		packet.PubKeyAlgoSlhdsaShake128s, packet.PubKeyAlgoSlhdsaShake128f, packet.PubKeyAlgoSlhdsaShake256s:
		return true
	}
	return false
}

// only returns a shallow copy of e whose only subkey is e.Subkeys[i]. Bindings are
// shared, so go-crypto's cached signature validity is reused.
func only(e *openpgp.Entity, i int) *openpgp.Entity {
	c := *e
	c.Subkeys = e.Subkeys[i : i+1 : i+1]
	return &c
}

// Candidates lists the encryption subkeys of e that go-crypto accepts at time now.
func Candidates(e *openpgp.Entity, now time.Time, cfg *packet.Config) []Candidate {
	var out []Candidate
	for i := range e.Subkeys {
		s := &e.Subkeys[i]
		k, err := only(e, i).EncryptionKeyWithError(now, cfg)
		if err != nil || k.PublicKey != s.PublicKey || k.SelfSignature == nil {
			continue
		}
		b := BindingClassical
		if isPQSig(k.SelfSignature.PubKeyAlgo) {
			b = BindingComposite
		}
		out = append(out, Candidate{s, fpr(s.PublicKey.Fingerprint), s.PublicKey.PubKeyAlgo,
			isPQEnc(s.PublicKey.PubKeyAlgo), b, k.SelfSignature.CreationTime})
	}
	return out
}

// Observe records every valid encryption subkey of e at the local time (store4).
// Call it on import and refresh; Select calls it too.
func (p *Policy) Observe(st *Store, e *openpgp.Entity, cfg *packet.Config) []Candidate {
	now := p.now()
	cands := Candidates(e, now, cfg)
	for _, c := range cands {
		st.record(fpr(e.PrimaryKey.Fingerprint), PinnedSubkey{c.Fingerprint, c.Algo, c.PQ, c.Binding, now})
	}
	return cands
}

// usable applies R4 and pqOnly to one candidate; it returns "" or the reason.
func (p *Policy) usable(st *Store, primary string, c Candidate, now time.Time) string {
	if !c.PQ {
		if p.PQOnly {
			return "classical subkey refused (pqOnly)"
		}
		return ""
	}
	if p.Pin && c.Binding == BindingClassical && p.CutPassed(now) {
		r, ok := st.Lookup(primary, c.Fingerprint)
		if !ok || !r.StoredAt.Before(p.Cutoff) {
			return "classically bound PQ subkey first stored at " + r.StoredAt.UTC().Format(time.RFC3339) + ", not before D_A"
		}
	}
	return ""
}

// better orders candidates: PQ first (if preferPQ), composite-bound first, newest binding.
func better(a, b Candidate, preferPQ bool) bool {
	if preferPQ && a.PQ != b.PQ {
		return a.PQ
	}
	if a.PQ && b.PQ && a.Binding != b.Binding {
		return a.Binding == BindingComposite
	}
	return a.BindingTime.After(b.BindingTime)
}

// Select chooses one encryption subkey per recipient under the policy.
func (p *Policy) Select(st *Store, to []*openpgp.Entity, cfg *packet.Config) ([]Choice, error) {
	now := p.now()
	var choices []Choice
	nPQ, nClassical := 0, 0
	for _, e := range to {
		primary := fpr(e.PrimaryKey.Fingerprint)
		cands := p.Observe(st, e, cfg)
		ch := Choice{Primary: primary}
		var ok []Candidate
		pinRefused := false
		for _, c := range cands {
			if why := p.usable(st, primary, c, now); why != "" {
				ch.Warnings = append(ch.Warnings, c.Fingerprint+": "+why)
				pinRefused = pinRefused || c.PQ
				continue
			}
			ok = append(ok, c)
		}
		if len(ok) == 0 {
			switch {
			case pinRefused:
				return nil, fmt.Errorf("%w: %s %v", ErrNotPinned, primary, ch.Warnings)
			case p.DetectDowngrade && st.HasPQ(primary):
				return nil, fmt.Errorf("%w: %s", ErrDowngrade, primary)
			case p.PQOnly && len(cands) > 0:
				return nil, fmt.Errorf("%w: %s", ErrNoPQ, primary)
			}
			return nil, fmt.Errorf("%w: %s", ErrNoKey, primary)
		}
		sort.SliceStable(ok, func(i, j int) bool { return better(ok[i], ok[j], p.PreferPQ || p.PQOnly) })
		ch.Chosen = ok[0]
		if !ch.Chosen.PQ && p.DetectDowngrade && st.HasPQ(primary) {
			return nil, fmt.Errorf("%w: %s", ErrDowngrade, primary)
		}
		if ch.Chosen.PQ {
			nPQ++
		} else {
			nClassical++
		}
		choices = append(choices, ch)
	}
	if p.CheckMixed && !p.ConfirmMixed && nPQ > 0 && nClassical > 0 {
		return nil, fmt.Errorf("%w: %d PQ, %d classical", ErrMixed, nPQ, nClassical)
	}
	return choices, nil
}

// Encrypt applies the policy, then encrypts with go-crypto to the chosen subkeys.
// New store records are saved before encryption. With a zero Policy it is
// openpgp.Encrypt unchanged.
func Encrypt(w io.Writer, to, signers []*openpgp.Entity, st *Store, p *Policy, cfg *packet.Config) (io.WriteCloser, []Choice, error) {
	if !p.active() {
		pt, err := openpgp.Encrypt(w, to, nil, signers, nil, cfg)
		return pt, nil, err
	}
	var c packet.Config
	if cfg != nil {
		c = *cfg
	}
	c.Time = p.now // validation and selection use the sender's clock
	choices, err := p.Select(st, to, &c)
	if err != nil {
		return nil, nil, err
	}
	if st.dirty {
		if err := st.Save(); err != nil {
			return nil, nil, err
		}
	}
	restricted := make([]*openpgp.Entity, len(to))
	for i, e := range to {
		r := *e
		r.Subkeys = []openpgp.Subkey{*choices[i].Chosen.Subkey}
		restricted[i] = &r
	}
	pt, err := openpgp.Encrypt(w, restricted, nil, signers, nil, &c)
	return pt, choices, err
}
