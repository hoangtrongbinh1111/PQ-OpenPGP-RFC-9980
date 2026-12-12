// IRF / surreptitious forwarding (A4) on ProtonMail go-crypto v1.5.2 (engine of GopenPGP v3.5.2).
// A signs-and-encrypts M to B; B (the forwarder) decrypts only the outer layer and re-encrypts the
// unchanged inner signed message (one-pass sig, literal data, signature) to C. C decrypts and verifies.
// Tested with go-crypto's two APIs: openpgp/v2 (used by GopenPGP v3) and the legacy openpgp (v1).
// Optional: /x/<name>.inner + /x/<signer>.pub produced by other engines (sq) are re-wrapped to C too.
package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	v1 "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func must(err error, what string) {
	if err != nil {
		panic(what + ": " + err.Error())
	}
}

var pqCfg = &packet.Config{V6Keys: true, Algorithm: packet.PubKeyAlgoMldsa65Ed25519}

func gen(name string) *openpgp.Entity {
	e, err := openpgp.NewEntity(name, "", name+"@example.org", pqCfg)
	must(err, "keygen")
	return e
}

func priv(e *openpgp.Entity) []byte { var b bytes.Buffer; must(e.SerializePrivate(&b, nil), "ser"); return b.Bytes() }
func pubb(e *openpgp.Entity) []byte { var b bytes.Buffer; must(e.Serialize(&b), "ser"); return b.Bytes() }
func asV1(b []byte) v1.EntityList { el, err := v1.ReadKeyRing(bytes.NewReader(b)); must(err, "v1 read"); return el }
func asV2(b []byte) openpgp.EntityList { el, err := openpgp.ReadKeyRing(bytes.NewReader(b)); must(err, "v2 read"); return el }

func fpr(e *openpgp.Entity) string { return fmt.Sprintf("%X", e.PrimaryKey.Fingerprint)[:16] + "..." }

// sign-and-encrypt with the v2 API
func encV2(to, signer *openpgp.Entity, cfg *packet.Config) []byte {
	var b bytes.Buffer
	w, err := openpgp.Encrypt(&b, []*openpgp.Entity{to}, nil, []*openpgp.Entity{signer}, nil, cfg)
	must(err, "v2 encrypt")
	io.WriteString(w, "hello from A\n")
	must(w.Close(), "close")
	return b.Bytes()
}

// sign-and-encrypt with the legacy v1 API
func encV1(to, signer []byte) []byte {
	var b bytes.Buffer
	w, err := v1.Encrypt(&b, asV1(to), asV1(signer)[0], nil, nil)
	must(err, "v1 encrypt")
	io.WriteString(w, "hello from A\n")
	must(w.Close(), "close")
	return b.Bytes()
}

// inline sign only (no encryption) with the v2 API
func signOnly(signer *openpgp.Entity) []byte {
	var b bytes.Buffer
	w, err := openpgp.Sign(&b, []*openpgp.Entity{signer}, nil, nil)
	must(err, "sign")
	io.WriteString(w, "hello from A\n")
	must(w.Close(), "close")
	return b.Bytes()
}

// unwrap: the forwarder decrypts PKESK + SEIPD and returns the raw inner packet stream (unchanged)
func unwrap(msg []byte, me *openpgp.Entity) []byte {
	pr := packet.NewReader(bytes.NewReader(msg))
	var eks []*packet.EncryptedKey
	for {
		p, err := pr.Next()
		must(err, "unwrap next")
		switch p := p.(type) {
		case *packet.EncryptedKey:
			eks = append(eks, p)
		case *packet.SymmetricallyEncrypted:
			for _, ek := range eks {
				for _, sk := range me.Subkeys {
					if sk.PrivateKey != nil && sk.PublicKey.KeyId == ek.KeyId {
						must(ek.Decrypt(sk.PrivateKey, nil), "pkesk decrypt")
						rc, err := p.Decrypt(ek.CipherFunc, ek.Key)
						must(err, "seipd")
						inner, err := io.ReadAll(rc)
						must(err, "read inner")
						rc.Close()
						return inner
					}
				}
			}
			panic("no PKESK for forwarder")
		}
	}
}

// rewrap: encrypt the raw inner packet stream to C (v6 PKESK + SEIPD v2, AES-256/OCB), no literal wrapping
func rewrap(inner []byte, c *openpgp.Entity) []byte {
	k, ok := c.EncryptionKey(time.Now(), nil)
	if !ok {
		panic("no encryption key")
	}
	key := make([]byte, 32)
	rand.Read(key)
	var b bytes.Buffer
	must(packet.SerializeEncryptedKeyAEAD(&b, k.PublicKey, packet.CipherAES256, true, key, &packet.Config{}), "pkesk")
	w, err := packet.SerializeSymmetricallyEncrypted(&b, packet.CipherAES256, true,
		packet.CipherSuite{Cipher: packet.CipherAES256, Mode: packet.AEADModeOCB}, key, &packet.Config{})
	must(err, "seipd")
	w.Write(inner)
	must(w.Close(), "close")
	return b.Bytes()
}

// IRF subpackets of the inner signature(s) (parsed with go-crypto's packet reader)
func irfOf(inner []byte) string {
	pr := packet.NewReader(bytes.NewReader(inner))
	var out []string
	for {
		p, err := pr.Next()
		if err != nil {
			break
		}
		if s, ok := p.(*packet.Signature); ok {
			if len(s.IntendedRecipients) == 0 {
				out = append(out, "signature v"+fmt.Sprint(s.Version)+": NO IRF subpacket")
			}
			for _, r := range s.IntendedRecipients {
				out = append(out, fmt.Sprintf("signature v%d: IRF v%d %X", s.Version, r.KeyVersion, r.Fingerprint))
			}
		}
		if l, ok := p.(*packet.LiteralData); ok {
			io.ReadAll(l.Body)
		}
		if c, ok := p.(*packet.Compressed); ok { // descend into compressed data (gpg, RNP)
			b, _ := io.ReadAll(c.Body)
			return "compressed{" + irfOf(b) + "}"
		}
	}
	return strings.Join(out, "; ")
}

// receiver C, v2 API (default config, i.e. CheckIntendedRecipients unset = enabled)
func readV2(msg []byte, ring openpgp.EntityList, cfg *packet.Config) string {
	md, err := openpgp.ReadMessage(bytes.NewReader(msg), ring, nil, cfg)
	if err != nil {
		return "ReadMessage error: " + err.Error()
	}
	body, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		return "read error: " + err.Error()
	}
	if md.SignatureError != nil {
		return fmt.Sprintf("body=%q signature REJECTED: %v", strings.TrimSpace(string(body)), md.SignatureError)
	}
	return fmt.Sprintf("body=%q signature ACCEPTED (IsVerified=%v)", strings.TrimSpace(string(body)), md.IsVerified)
}

// receiver C, legacy v1 API
func readV1(msg []byte, ring v1.EntityList) string {
	md, err := v1.ReadMessage(bytes.NewReader(msg), ring, nil, nil)
	if err != nil {
		return "ReadMessage error: " + err.Error()
	}
	body, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		return "read error: " + err.Error()
	}
	if md.SignatureError != nil {
		return fmt.Sprintf("body=%q signature REJECTED: %v", strings.TrimSpace(string(body)), md.SignatureError)
	}
	if md.Signature == nil {
		return fmt.Sprintf("body=%q signature not verified (signer unknown?)", strings.TrimSpace(string(body)))
	}
	return fmt.Sprintf("body=%q signature ACCEPTED", strings.TrimSpace(string(body)))
}

func dearmor(b []byte) []byte {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN")) {
		blk, err := armor.Decode(bytes.NewReader(b))
		must(err, "armor")
		d, _ := io.ReadAll(blk.Body)
		return d
	}
	return b
}

// forward mode: the forwarder re-wraps every /x/*.inner to every /x/C-*.pub that go-crypto can parse
func forward() {
	ents, _ := os.ReadDir("/x")
	for _, c := range ents {
		cn := c.Name()
		if !strings.HasPrefix(cn, "C-") || !strings.HasSuffix(cn, ".pub") || cn == "C-gpg.pub" {
			continue
		}
		cb, _ := os.ReadFile("/x/" + cn)
		ring, err := openpgp.ReadKeyRing(bytes.NewReader(dearmor(cb)))
		if err != nil {
			fmt.Printf("   %s: cannot parse (%v)\n", cn, err)
			continue
		}
		for _, i := range ents {
			in := i.Name()
			if !strings.HasSuffix(in, ".inner") {
				continue
			}
			ib, _ := os.ReadFile("/x/" + in)
			out := "/x/fwd/" + strings.TrimSuffix(in, ".inner") + "__" + strings.TrimSuffix(cn, ".pub") + ".pgp"
			must(os.WriteFile(out, rewrap(dearmor(ib), ring[0]), 0644), "write")
			fmt.Printf("   %s -> %s\n", in, out)
		}
	}
}

// export mode: IRF-carrying inner messages signed by go-crypto keys, for the other receivers (gpg can only
// verify classical signatures, so a v4 EdDSA signer is included)
func export() {
	B := gen("goB")
	ed, err := openpgp.NewEntity("goA-ed", "", "goA-ed@example.org", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	must(err, "keygen ed")
	for name, A := range map[string]*openpgp.Entity{"goA-ed": ed, "goA-pq": gen("goA-pq")} {
		inner := unwrap(encV2(B, A, nil), B)
		must(os.WriteFile("/x/irf_"+name+".inner", inner, 0644), "w")
		must(os.WriteFile("/x/"+name+".pub", pubb(A), 0644), "w")
		fmt.Printf("   %s (primary v%d algo %d) -> /x/irf_%s.inner: %s\n", name, A.PrimaryKey.Version, A.PrimaryKey.PubKeyAlgo, name, irfOf(inner))
	}
	fmt.Printf("   goB fingerprint %X\n", B.PrimaryKey.Fingerprint)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "export" {
		fmt.Println("== E go-crypto v2 API signers for the other receivers (A signs-and-encrypts to goB, goB unwraps)")
		export()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "forward" {
		fmt.Println("== F go-crypto forwarder: raw inner packets re-encrypted to C (v6 PKESK + SEIPD v2 AES-256/OCB)")
		forward()
		return
	}
	f := false
	noIRF := &packet.Config{CheckIntendedRecipients: &f}
	A, B, C := gen("alice"), gen("bob"), gen("carol")
	fmt.Println("go-crypto v1.5.2; keys: v6 ML-DSA-65+Ed25519 (30) primary + ML-KEM-768+X25519 (35) subkey")
	fmt.Printf("A=%s B=%s C=%s\n", fpr(A), fpr(B), fpr(C))
	// C's keyring holds C's secret key and A's public certificate
	ringC2 := append(asV2(priv(C)), asV2(pubb(A))...)
	ringC1 := append(asV1(priv(C)), asV1(pubb(A))...)
	ringB2 := append(asV2(priv(B)), asV2(pubb(A))...)

	fmt.Println("\n== I1 (a) does the signer emit IRF by default?")
	m2 := encV2(B, A, nil)
	fmt.Println("   v2 API openpgp.Encrypt(to B, signers A, config nil):", irfOf(unwrap(m2, B)))
	m1 := encV1(pubb(B), priv(A))
	fmt.Println("   v1 API openpgp.Encrypt(to B, signed A):              ", irfOf(unwrap(m1, B)))
	m0 := encV2(B, A, noIRF)
	fmt.Println("   v2 API with CheckIntendedRecipients=false:           ", irfOf(unwrap(m0, B)))
	fmt.Println("   B reads the v2 message (v2 API):", readV2(m2, ringB2, nil))

	fmt.Println("\n== I2 control: A signs-and-encrypts directly to C (IRF = C)")
	fmt.Println("   C v2 API:", readV2(encV2(C, A, nil), ringC2, nil))

	fmt.Println("\n== I3 (b) surreptitious forwarding of a signature WITH IRF=B: B unwraps, re-encrypts inner to C")
	fwd := rewrap(unwrap(m2, B), C)
	fmt.Println("   forwarded inner:", irfOf(unwrap(fwd, C)))
	fmt.Println("   C v2 API (default):                    ", readV2(fwd, ringC2, nil))
	fmt.Println("   C v2 API, CheckIntendedRecipients=false:", readV2(fwd, ringC2, noIRF))
	fmt.Println("   C v1 API:                              ", readV1(fwd, ringC1))

	fmt.Println("\n== I4 (c) forwarding of signatures WITHOUT IRF")
	fwd0 := rewrap(unwrap(m0, B), C)
	fmt.Println("   (c1) v2 sign+encrypt with IRF disabled, forwarded:", irfOf(unwrap(fwd0, C)))
	fmt.Println("        C v2 API:", readV2(fwd0, ringC2, nil))
	fmt.Println("        C v1 API:", readV1(fwd0, ringC1))
	fwd1 := rewrap(unwrap(m1, B), C)
	fmt.Println("   (c2) v1-API message (no IRF), forwarded:", irfOf(unwrap(fwd1, C)))
	fmt.Println("        C v2 API:", readV2(fwd1, ringC2, nil))
	so := signOnly(A)
	fwdS := rewrap(so, C)
	fmt.Println("   (c3) A's sign-only message (openpgp.Sign) wrapped to C:", irfOf(so))
	fmt.Println("        C v2 API:", readV2(fwdS, ringC2, nil))
	fmt.Println("        C v1 API:", readV1(fwdS, ringC1))

	// Optional: inner signed messages from other engines (written by ../sq-step.sh)
	if ents, err := os.ReadDir("/x"); err == nil {
		fmt.Println("\n== I5 inner messages of the other signers (sq, RNP, gpg, go export) re-wrapped to C by the forwarder, read by go-crypto")
		for _, e := range ents {
			n := e.Name()
			if !strings.HasSuffix(n, ".inner") {
				continue
			}
			signer := strings.SplitN(strings.TrimSuffix(n, ".inner"), "_", 2)[1] // e.g. irf_sqA-pq.inner -> sqA-pq
			in, _ := os.ReadFile("/x/" + n)
			sp, err := os.ReadFile("/x/" + signer + ".pub")
			if err != nil {
				continue
			}
			in = dearmor(in)
			fw := rewrap(in, C)
			r2 := asV2(priv(C))
			if el, err := openpgp.ReadKeyRing(bytes.NewReader(dearmor(sp))); err == nil {
				r2 = append(r2, el...)
			} else {
				fmt.Printf("   (v2 API cannot parse %s.pub: %v)\n", signer, err)
			}
			v1res := ""
			if el, err := v1.ReadKeyRing(bytes.NewReader(dearmor(sp))); err == nil {
				v1res = readV1(fw, append(asV1(priv(C)), el...))
			} else {
				v1res = "signer cert not parseable by the v1 API: " + err.Error()
			}
			fmt.Printf("   %s [%s]\n      C v2 API: %s\n      C v1 API: %s\n", n, irfOf(in), readV2(fw, r2, nil), v1res)
		}
	}
}
