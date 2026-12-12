// Reruns E2, E2', E3a, E3b, E4 with the sender policy off and on, an ablation per
// rule, and measures overhead (median encryption time, store size per contact).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"pqopenpgp/pinning"
	"pqopenpgp/pinning/internal/exp"
)

func main() {
	dir := flag.String("material", "../sequoia/e2-export", "e2-export directory")
	runs := flag.Int("n", 1000, "runs per timing")
	flag.Parse()
	w := exp.Load(*dir)

	fmt.Println("== Experiments: policy off (go-crypto v1.5.2 default) vs on (pin R4 + preferPQ R2 + downgrade A5 + mixed R3)")
	fmt.Printf("   timeline (sender clock): import %s, D_A %s, send %s\n", exp.TStore.Format(time.RFC3339), exp.DA.Format(time.RFC3339), exp.Now.Format(time.RFC3339))
	on := exp.OnPolicy()
	for _, c := range w.Cases {
		fmt.Printf("%-8s %s\n   off: %s\n   on:  %s\n", c.Name, c.Desc, exp.Run(c, nil), exp.Run(c, &on))
	}
	conf := exp.OnPolicy()
	conf.ConfirmMixed = true
	for _, c := range w.Cases {
		if c.Name == "E4" {
			fmt.Printf("E4       on + user confirmed mix: %s\n", exp.Run(c, &conf))
		}
	}

	fmt.Println("\n== Ablation: one rule at a time (Cutoff = D_A)")
	rules := []struct {
		n string
		p pinning.Policy
	}{
		{"pin", pinning.Policy{Cutoff: exp.DA, Pin: true}},
		{"preferPQ", pinning.Policy{PreferPQ: true}},
		{"pqOnly", pinning.Policy{PQOnly: true}},
		{"downgrade", pinning.Policy{DetectDowngrade: true}},
		{"mixed", pinning.Policy{CheckMixed: true}},
	}
	for _, c := range w.Cases {
		var cells []string
		for _, r := range rules {
			p := r.p
			cells = append(cells, r.n+"="+exp.Run(c, &p))
		}
		fmt.Printf("%-8s %s\n", c.Name, strings.Join(cells, " | "))
	}

	fmt.Println("\n== Overhead")
	byName := map[string]exp.Case{}
	for _, c := range w.Cases {
		byName[c.Name] = c
	}
	for _, fresh := range []bool{false, true} {
		timing("v4 Bob (ID-35, classically bound, pinned)", byName["E2'"].Pre[0], *runs, fresh)
		timing("v6 Dave (ML-DSA+Ed25519; X25519 + ID-35)", byName["E4"].Pre[0], *runs, fresh)
	}
	storeSize(byName)
}

func median(d []time.Duration) time.Duration {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[len(d)/2]
}

// timing: interleaved runs of plain openpgp.Encrypt and pinning.Encrypt (store
// already holds the recipient; in-memory store, no disk write per message).
// fresh=false reuses one parsed cert (go-crypto caches binding-signature validity
// on it); fresh=true parses the cert anew in every run, so every run verifies the
// signatures again (parse time included in both columns).
func timing(label string, cert *openpgp.Entity, n int, fresh bool) {
	raw := exp.Pub(cert)
	cfg := &packet.Config{Time: func() time.Time { return exp.Now }}
	st := pinning.NewMemStore([]byte("bench"))
	p := exp.OnPolicy()
	p.Now = func() time.Time { return exp.TStore }
	p.Observe(st, cert, nil)
	p.Now = func() time.Time { return exp.Now }
	msg := bytes.Repeat([]byte("x"), 1024)
	var off, on []time.Duration
	var b bytes.Buffer
	enc := func(policy bool) time.Duration {
		b.Reset()
		t := time.Now()
		if fresh {
			cert = exp.ReadPub(raw)
		}
		var w io.WriteCloser
		var err error
		if policy {
			w, _, err = pinning.Encrypt(&b, []*openpgp.Entity{cert}, nil, st, &p, cfg)
		} else {
			w, err = openpgp.Encrypt(&b, []*openpgp.Entity{cert}, nil, nil, nil, cfg)
		}
		if err != nil {
			panic(err)
		}
		w.Write(msg)
		w.Close()
		return time.Since(t)
	}
	for i := 0; i < 20; i++ { // warm-up
		enc(false)
		enc(true)
	}
	for i := 0; i < n; i++ {
		off = append(off, enc(false))
		on = append(on, enc(true))
	}
	mo, mn := median(off), median(on)
	// selection alone (no encryption)
	var sel []time.Duration
	for i := 0; i < n; i++ {
		t := time.Now()
		if fresh {
			cert = exp.ReadPub(raw)
		}
		if _, err := p.Select(st, []*openpgp.Entity{cert}, &packet.Config{Time: p.Now}); err != nil {
			panic(err)
		}
		sel = append(sel, time.Since(t))
	}
	mode := "cached cert"
	if fresh {
		mode = "fresh parse"
	}
	fmt.Printf("%s, %s, 1 KiB, n=%d: median off %v, on %v, diff %v (%+.1f%%); policy selection alone median %v\n",
		label, mode, n, mo.Round(time.Microsecond), mn.Round(time.Microsecond), (mn - mo).Round(time.Microsecond),
		100*float64(mn-mo)/float64(mo), median(sel).Round(time.Microsecond))
}

func storeSize(byName map[string]exp.Case) {
	empty := pinning.NewMemStore([]byte("k"))
	e0, _ := empty.Bytes()
	p := exp.OnPolicy()
	p.Now = func() time.Time { return exp.TStore }
	for _, c := range []struct {
		l string
		e *openpgp.Entity
	}{{"v4 contact, 1 subkey (Bob)", byName["E2'"].Pre[0]}, {"v6 contact, 2 subkeys (Dave)", byName["E4"].Pre[0]}} {
		st := pinning.NewMemStore([]byte("k"))
		p.Observe(st, c.e, nil)
		b, _ := st.Bytes()
		fmt.Printf("store size, %s: %d bytes (empty store %d bytes)\n", c.l, len(b)-len(e0), len(e0))
	}
	// load time for a 1000-contact store (HMAC verify + JSON parse)
	dir, _ := os.MkdirTemp("", "pins")
	defer os.RemoveAll(dir)
	sp, kp := filepath.Join(dir, "pins.json"), filepath.Join(dir, "pins.key")
	st, _ := pinning.OpenStore(sp, kp)
	bob := byName["E2'"].Pre[0]
	for i := 0; i < 1000; i++ {
		c := exp.ReadPub(exp.Pub(bob))
		c.PrimaryKey.Fingerprint = []byte(fmt.Sprintf("%020d", i)) // distinct synthetic keys
		p.Observe(st, c, nil)
	}
	if err := st.Save(); err != nil {
		panic(err)
	}
	fi, _ := os.Stat(sp)
	var lt []time.Duration
	for i := 0; i < 50; i++ {
		t := time.Now()
		if _, err := pinning.OpenStore(sp, kp); err != nil {
			panic(err)
		}
		lt = append(lt, time.Since(t))
	}
	fmt.Printf("store with 1000 v4 contacts: %d bytes (%.0f B/contact); OpenStore (parse + HMAC) median %v\n",
		fi.Size(), float64(fi.Size())/1000, median(lt).Round(time.Microsecond))
}
