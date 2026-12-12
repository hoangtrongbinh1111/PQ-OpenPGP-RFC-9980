// End-to-end run of E8 with the sender policy. A local WKD host (nginx, private CA)
// serves the certificates that this program writes into its web root. The sender
// fetches them over HTTPS, refreshes its stored certificate, and encrypts with the
// policy off (plain go-crypto v2) and on (package pinning). STRICT LOCAL.
package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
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

const zb32 = "ybndrfg8ejkmcpqxot1uwisza345h769"

func zbase32(b []byte) string {
	var out []byte
	var buf, bits uint
	for _, x := range b {
		buf = buf<<8 | uint(x)
		bits += 8
		for bits >= 5 {
			out = append(out, zb32[(buf>>(bits-5))&31])
			bits -= 5
		}
	}
	return string(out)
}

var (
	www    = flag.String("www", "/www", "web root of the WKD host (rw)")
	ca     = flag.String("ca", "/tls/ca.crt", "private CA")
	host   = flag.String("host", "openpgpkey.example.org", "WKD host name")
	mat    = flag.String("material", "/material", "e2-export directory")
	runs   = flag.Int("n", 200, "runs per timing")
	client *http.Client
)

func huPath(local string) string {
	h := zbase32(func() []byte { s := sha1.Sum([]byte(strings.ToLower(local))); return s[:] }())
	return filepath.Join(*www, ".well-known/openpgpkey/example.org/hu", h)
}

func publish(local string, e *openpgp.Entity) {
	p := huPath(local)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(p, exp.Pub(e), 0o644); err != nil {
		panic(err)
	}
}

func fetch(local string) (*openpgp.Entity, error) {
	h := filepath.Base(huPath(local))
	u := fmt.Sprintf("https://%s/.well-known/openpgpkey/example.org/hu/%s?l=%s", *host, h, local)
	r, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", r.StatusCode)
	}
	b, _ := io.ReadAll(r.Body)
	return exp.ReadPub(b), nil
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	flag.Parse()
	pem, err := os.ReadFile(*ca)
	must(err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}

	w := exp.Load(*mat)
	byName := map[string]exp.Case{}
	for _, c := range w.Cases {
		byName[c.Name] = c
	}
	on := exp.OnPolicy()
	conf := exp.OnPolicy()
	conf.ConfirmMixed = true

	fmt.Println("== End-to-end: WKD fetch over HTTPS (private CA), refresh, encrypt; policy off vs on")
	fmt.Printf("   sender clock: first sighting %s, D_A %s, send %s\n", exp.TStore.Format(time.RFC3339), exp.DA.Format(time.RFC3339), exp.Now.Format(time.RFC3339))

	type flow struct {
		name    string
		src     string // case name
		refresh string // merge | replace | none
	}
	flows := []flow{
		{"F1 known contact, forged update served by WKD, refresh merges", "E2'", "merge"},
		{"F1-bd same with backdated forged subkey", "E2'-bd", "merge"},
		{"F2 known contact, WKD serves stripped v4 cert, refresh merges", "E3b-v4", "merge"},
		{"F3 known contact, WKD serves stripped v4 cert, cache lost (replace)", "E3b-v4", "replace"},
		{"F3-v6 same for the v6 contact", "E3b-v6", "replace"},
		{"F4 new contact after D_A, WKD serves forged cert", "E2", "none"},
		{"F4-ctrl new contact after D_A, WKD serves genuine classically bound cert", "E2-ctrl", "none"},
		{"F5 PQ + classical recipient fetched from WKD", "E4", "none"},
	}
	for fi, f := range flows {
		c := byName[f.src]
		loc := func(i int, pre bool) string {
			k := "to"
			if pre {
				k = "pre"
			}
			return fmt.Sprintf("u%d%s%d", fi, k, i)
		}
		var cached []*openpgp.Entity
		for i, e := range c.Pre { // phase 1: first sighting before D_A (E4 uses Pre too)
			if f.src == "E4" {
				break
			}
			publish(loc(i, true), e)
			g, err := fetch(loc(i, true))
			must(err)
			cached = append(cached, g)
		}
		var to []*openpgp.Entity
		for i, e := range c.To { // phase 2: after D_A the host serves the update
			publish(loc(i, false), e)
			g, err := fetch(loc(i, false))
			must(err)
			switch f.refresh {
			case "merge":
				g = exp.Merge(cached[i], g)
			}
			to = append(to, g)
		}
		pre := cached
		if f.src == "E4" {
			pre = to
		}
		c2 := exp.Case{Name: c.Name, Desc: c.Desc, Pre: pre, To: to, Decryptors: c.Decryptors}
		fmt.Printf("%s\n   off: %s\n   on:  %s\n", f.name, exp.Run(c2, nil), exp.Run(c2, &on))
		if f.src == "E4" {
			fmt.Printf("   on + confirmed mix: %s\n", exp.Run(c2, &conf))
		}
	}

	// F6 legitimate rotation: Bob adds a new genuine ID-35 subkey after D_A.
	bobSec := exp.LoadSecret(*mat, "bob.sec.asc")
	bobGen := byName["E2'"].Pre[0]
	rot, rotSec := exp.RotateSubkey(bobSec, exp.Now)
	publish("rot", bobGen)
	g0, err := fetch("rot")
	must(err)
	publish("rot", exp.Merge(bobGen, rot))
	g1, err := fetch("rot")
	must(err)
	cr := exp.Case{Name: "F6", Desc: "rotation", Pre: []*openpgp.Entity{g0}, To: []*openpgp.Entity{exp.Merge(g0, g1)}, Decryptors: []exp.Decryptor{{Label: "Bob", Keys: openpgp.EntityList{bobSec, rotSec}}}}
	fmt.Printf("F6 known contact rotates to a new genuine classically bound ID-35 subkey after D_A\n   off: %s\n   on:  %s\n", exp.Run(cr, nil), exp.Run(cr, &on))

	// Timings
	fmt.Printf("\n== Timings, n=%d each, median [p5-p95]; 1 KiB message; WKD host on the local network\n", *runs)
	pubBob := byName["E2'"].Pre[0]
	publish("lat", pubBob)
	var tFetch, tParse, tOff, tOn, tFirst, tOpen []time.Duration
	raw := exp.Pub(pubBob)
	cfg := &packet.Config{Time: func() time.Time { return exp.Now }}
	msg := bytes.Repeat([]byte("x"), 1024)
	dir, _ := os.MkdirTemp("", "e2e")
	defer os.RemoveAll(dir)
	// persistent store holding Bob
	pol := exp.OnPolicy()
	pol.Now = func() time.Time { return exp.TStore }
	st0, err := pinning.OpenStore(filepath.Join(dir, "pins.json"), filepath.Join(dir, "pins.key"))
	must(err)
	pol.Observe(st0, pubBob, nil)
	must(st0.Save())
	pol.Now = func() time.Time { return exp.Now }
	enc := func(policy bool, st *pinning.Store, cert *openpgp.Entity) time.Duration {
		var b bytes.Buffer
		t := time.Now()
		var wc io.WriteCloser
		var err error
		if policy {
			wc, _, err = pinning.Encrypt(&b, []*openpgp.Entity{cert}, nil, st, &pol, cfg)
		} else {
			wc, err = openpgp.Encrypt(&b, []*openpgp.Entity{cert}, nil, nil, nil, cfg)
		}
		must(err)
		wc.Write(msg)
		wc.Close()
		return time.Since(t)
	}
	// cached: one parsed certificate reused (go-crypto caches binding-signature validity),
	// warmed once, so both columns see the same cache state.
	warm := exp.ReadPub(raw)
	enc(false, nil, warm)
	enc(true, st0, warm)
	var tOffF, tOnF []time.Duration
	for i := 0; i < 20+*runs; i++ {
		t := time.Now()
		_, err := fetch("lat")
		must(err)
		df := time.Since(t)
		t = time.Now()
		cert := exp.ReadPub(raw)
		dp := time.Since(t)
		t = time.Now()
		st, err := pinning.OpenStore(filepath.Join(dir, "pins.json"), filepath.Join(dir, "pins.key"))
		must(err)
		dopen := time.Since(t)
		var doff, don, dofff, donf time.Duration
		if i%2 == 0 { // alternate the order to cancel order effects
			doff = enc(false, nil, warm)
			don = enc(true, st, warm)
		} else {
			don = enc(true, st, warm)
			doff = enc(false, nil, warm)
		}
		// fresh: each column parses and verifies the certificate itself
		c1, c2 := exp.ReadPub(raw), exp.ReadPub(raw)
		if i%2 == 0 {
			dofff = enc(false, nil, c1)
			donf = enc(true, st, c2)
		} else {
			donf = enc(true, st, c2)
			dofff = enc(false, nil, c1)
		}
		_ = cert
		// first sighting: empty store, the policy records the subkey and saves to disk
		d2, _ := os.MkdirTemp(dir, "fs")
		sf, err := pinning.OpenStore(filepath.Join(d2, "p.json"), filepath.Join(d2, "p.key"))
		must(err)
		cert2 := exp.ReadPub(raw)
		pol2 := exp.OnPolicy()
		pol2.Cutoff = time.Time{} // before D_A the first sighting is accepted
		pol2.Now = func() time.Time { return exp.TStore }
		var b bytes.Buffer
		t = time.Now()
		wc, _, err := pinning.Encrypt(&b, []*openpgp.Entity{cert2}, nil, sf, &pol2, &packet.Config{Time: pol2.Now})
		must(err)
		wc.Write(msg)
		wc.Close()
		dfirst := time.Since(t)
		os.RemoveAll(d2)
		if i >= 20 {
			tFetch = append(tFetch, df)
			tParse = append(tParse, dp)
			tOpen = append(tOpen, dopen)
			tOff = append(tOff, doff)
			tOn = append(tOn, don)
			tOffF = append(tOffF, dofff)
			tOnF = append(tOnF, donf)
			tFirst = append(tFirst, dfirst)
		}
	}
	fmt.Printf("HTTPS WKD fetch (new connection each time): %s\n", exp.MedianMs(tFetch))
	fmt.Printf("parse certificate:                          %s\n", exp.Spread(tParse))
	fmt.Printf("open store from disk (HMAC verify):         %s\n", exp.Spread(tOpen))
	fmt.Printf("encrypt, policy off (cached cert):           %s\n", exp.Spread(tOff))
	fmt.Printf("encrypt, policy on, known contact (cached): %s\n", exp.Spread(tOn))
	fmt.Printf("encrypt, policy off (cert parsed per run):  %s\n", exp.Spread(tOffF))
	fmt.Printf("encrypt, policy on, known contact (parsed): %s\n", exp.Spread(tOnF))
	fmt.Printf("encrypt, policy on, first sighting + save:  %s\n", exp.Spread(tFirst))
	for _, pr := range []struct {
		l      string
		off, on []time.Duration
	}{{"cached", tOff, tOn}, {"parsed per run", tOffF, tOnF}} {
		var d2 []float64
		for i := range pr.off {
			d2 = append(d2, float64((pr.on[i]-pr.off[i]).Nanoseconds())/1000)
		}
		fmt.Printf("paired difference on-off, %s (median, mean): %.1f us, %.1f us\n", pr.l, medianF(d2), meanF(d2))
	}
}

func medianF(x []float64) float64 {
	s := append([]float64(nil), x...)
	sort.Float64s(s)
	return s[len(s)/2]
}

func meanF(x []float64) float64 {
	t := 0.0
	for _, v := range x {
		t += v
	}
	return t / float64(len(x))
}
