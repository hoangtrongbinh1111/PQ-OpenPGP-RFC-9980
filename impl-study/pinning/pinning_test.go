package pinning_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"pqopenpgp/pinning"
	"pqopenpgp/pinning/internal/exp"
)

var world = exp.Load(materialDir())

func materialDir() string {
	if d := os.Getenv("E2_EXPORT_DIR"); d != "" {
		return d
	}
	return "../sequoia/e2-export"
}

func cases() map[string]exp.Case {
	m := map[string]exp.Case{}
	for _, c := range world.Cases {
		m[c.Name] = c
	}
	return m
}

func expect(t *testing.T, name string, p *pinning.Policy, want ...string) {
	t.Helper()
	got := exp.Run(cases()[name], p)
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s: got %q, want substring %q", name, got, w)
		}
	}
}

// Policy off reproduces the earlier go-crypto results (RESULTS.md, gocrypto-e23).
func TestPolicyOffReproducesBaseline(t *testing.T) {
	expect(t, "E2", nil, "PKESK 35/95CC8097ECCAF370", "attacker decrypts", "Bob fails")
	expect(t, "E2'", nil, "PKESK 35/95CC8097ECCAF370", "attacker decrypts", "Bob fails")
	expect(t, "E3a-v6", nil, "PKESK 25/")
	expect(t, "E3a-v4", nil, "PKESK 25/A7AB1E863D259472")
	expect(t, "E3b-v6", nil, "PKESK 25/")
	expect(t, "E3b-v4", nil, "PKESK 25/A7AB1E863D259472")
	expect(t, "E4", nil, "PKESK 35/", "PKESK 25/", "Dave decrypts", "Eve decrypts")
}

func TestPolicyOn(t *testing.T) {
	on := exp.OnPolicy()
	expect(t, "E2", &on, "REFUSED: ErrNotPinned")
	expect(t, "E2-bd", &on, "REFUSED: ErrNotPinned")   // creation time is not trusted
	expect(t, "E2-ctrl", &on, "REFUSED: ErrNotPinned") // limitation: new contact after D_A
	expect(t, "E2'", &on, "PKESK 35/E38387DDA784B9FD", "attacker fails", "Bob decrypts")
	expect(t, "E2'-bd", &on, "PKESK 35/E38387DDA784B9FD", "attacker fails", "Bob decrypts")
	expect(t, "E3a-v6", &on, "PKESK 35/", "Carol decrypts")
	expect(t, "E3a-v4", &on, "PKESK 35/BE563978CCEE9243")
	expect(t, "E3b-v6", &on, "REFUSED: ErrDowngrade")
	expect(t, "E3b-v4", &on, "REFUSED: ErrDowngrade")
	expect(t, "E4", &on, "REFUSED: ErrMixed")
	on.ConfirmMixed = true
	expect(t, "E4", &on, "PKESK 35/", "PKESK 25/")
}

func TestPQOnly(t *testing.T) {
	p := pinning.Policy{PQOnly: true}
	expect(t, "E3a-v4", &p, "PKESK 35/BE563978CCEE9243")
	expect(t, "E3b-v6", &p, "REFUSED: ErrNoPQ")
	expect(t, "E4", &p, "REFUSED: ErrNoPQ")
	expect(t, "E2'", &p, "PKESK 35/95CC8097ECCAF370") // pqOnly alone does not stop A2
}

// Before D_A, c-pin4 holds for every subkey: a new subkey is usable.
func TestBeforeCutoffNoPinEffect(t *testing.T) {
	c := cases()["E2'"]
	st := pinning.NewMemStore([]byte("k"))
	p := exp.OnPolicy()
	p.Cutoff = exp.Now.Add(time.Hour)
	p.Now = func() time.Time { return exp.Now }
	var b bytes.Buffer
	_, ch, err := pinning.Encrypt(&b, c.To, nil, st, &p, nil)
	if err != nil || ch[0].Chosen.Fingerprint[24:] != "95cc8097eccaf370" {
		t.Fatalf("before D_A the newest subkey should be used: %v %v", err, ch)
	}
}

// StoredAt is the first sighting; later sightings after D_A do not refresh it, and
// a subkey first seen after D_A stays refused even if seen again.
func TestStoredAtIsFirstSighting(t *testing.T) {
	c := cases()["E2'"]
	st := pinning.NewMemStore([]byte("k"))
	p := exp.OnPolicy()
	p.Now = func() time.Time { return exp.TStore }
	p.Observe(st, c.Pre[0], nil)
	p.Now = func() time.Time { return exp.Now }
	p.Observe(st, c.To[0], &packet.Config{Time: p.Now})
	p.Now = func() time.Time { return exp.Now.Add(48 * time.Hour) }
	p.Observe(st, c.To[0], &packet.Config{Time: p.Now})
	var b bytes.Buffer
	_, ch, err := pinning.Encrypt(&b, c.To, nil, st, &p, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := st.Lookup(ch[0].Primary, ch[0].Chosen.Fingerprint)
	if !ok || !r.StoredAt.Equal(exp.TStore) || r.Binding != pinning.BindingClassical || !r.PQ {
		t.Fatalf("bad record %+v", r)
	}
	if len(ch[0].Warnings) != 1 {
		t.Fatalf("want one warning for the forged subkey, got %v", ch[0].Warnings)
	}
}

func TestCompositeBindingRecorded(t *testing.T) {
	c := cases()["E3a-v6"]
	st := pinning.NewMemStore([]byte("k"))
	p := exp.OnPolicy()
	p.Now = func() time.Time { return exp.Now }
	for _, cand := range p.Observe(st, c.To[0], nil) {
		if cand.Binding != pinning.BindingComposite {
			t.Fatalf("v6 ML-DSA+Ed25519 binding classified as %s", cand.Binding)
		}
	}
}

func TestStoreHMAC(t *testing.T) {
	dir := t.TempDir()
	sp, kp := filepath.Join(dir, "pins.json"), filepath.Join(dir, "pins.key")
	st, err := pinning.OpenStore(sp, kp)
	if err != nil {
		t.Fatal(err)
	}
	p := exp.OnPolicy()
	p.Now = func() time.Time { return exp.TStore }
	p.Observe(st, cases()["E2'"].Pre[0], nil)
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	st2, err := pinning.OpenStore(sp, kp)
	if err != nil || st2.Len() != 1 {
		t.Fatalf("reload: %v len=%d", err, st2.Len())
	}
	raw, _ := os.ReadFile(sp)
	// move the stored-at time back by a year: the attack an adversary would try
	bad := bytes.Replace(raw, []byte("2026-01-02T12"), []byte("2025-01-02T12"), 1)
	if bytes.Equal(bad, raw) {
		t.Fatal("tamper pattern not found")
	}
	os.WriteFile(sp, bad, 0o600)
	if _, err := pinning.OpenStore(sp, kp); !errors.Is(err, pinning.ErrStoreTampered) {
		t.Fatalf("tampered store accepted: %v", err)
	}
}

// The zero Policy is go-crypto unchanged.
func TestZeroPolicyPassThrough(t *testing.T) {
	c := cases()["E3a-v4"]
	var b bytes.Buffer
	w, ch, err := pinning.Encrypt(&b, c.To, nil, pinning.NewMemStore(nil), &pinning.Policy{}, &packet.Config{Time: func() time.Time { return exp.Now }})
	if err != nil || ch != nil {
		t.Fatal(err)
	}
	w.Write([]byte("m"))
	w.Close()
	if got := exp.PKESKs(b.Bytes()); !strings.Contains(got, "PKESK 25/A7AB1E863D259472") {
		t.Fatalf("got %s", got)
	}
}
