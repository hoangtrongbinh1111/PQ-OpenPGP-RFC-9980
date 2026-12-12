// E2/E3 on ProtonMail go-crypto v1.5.2 (the OpenPGP engine of GopenPGP v3.5.2).
// E2: v4 Ed25519 primary + ML-KEM-768+X25519 (ID 35) subkey, as permitted by RFC 9980 s3.5/s4.3.2.
//     The post-Q-day forger is SIMULATED by giving the attacker the victim's Ed25519 primary
//     secret: this is exactly the capability a CRQC provides. The attacker binds its own ID-35
//     subkey to the victim's primary and publishes the modified certificate.
// E3: subkey selection with a classical and a PQ subkey; stripping the PQ subkey.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func at(t time.Time) *packet.Config { return &packet.Config{Time: func() time.Time { return t }} }

func cfg(alg packet.PublicKeyAlgorithm, v6 bool, t time.Time) *packet.Config {
	return &packet.Config{Algorithm: alg, V6Keys: v6, Time: func() time.Time { return t }}
}

func must(err error, what string) {
	if err != nil {
		panic(what + ": " + err.Error())
	}
}

// public certificate bytes of e
func pub(e *openpgp.Entity) []byte {
	var b bytes.Buffer
	must(e.Serialize(&b), "serialize")
	return b.Bytes()
}

// read one entity from public-key bytes
func readPub(b []byte) *openpgp.Entity {
	el, err := openpgp.ReadKeyRing(bytes.NewReader(b))
	must(err, "read cert")
	return el[0]
}

func describe(e *openpgp.Entity) {
	fmt.Printf("   primary v%d algo=%d\n", e.PrimaryKey.Version, e.PrimaryKey.PubKeyAlgo)
	for _, s := range e.Subkeys {
		fmt.Printf("   subkey  v%d algo=%d keyid=%s created=%s\n", s.PublicKey.Version, s.PublicKey.PubKeyAlgo, s.PublicKey.KeyIdString(), s.PublicKey.CreationTime.UTC().Format("2006-01-02"))
	}
}

// sender: encrypt to cert, return ciphertext and the PKESK algorithms/key ids
func send(cert *openpgp.Entity, msg string, now time.Time) ([]byte, string) {
	return sendTo([]*openpgp.Entity{cert}, msg, at(now))
}

func sendTo(certs []*openpgp.Entity, msg string, c *packet.Config) ([]byte, string) {
	var ct bytes.Buffer
	w, err := openpgp.Encrypt(&ct, certs, nil, nil, nil, c)
	if err != nil {
		return nil, "ENCRYPT REJECTED: " + err.Error()
	}
	io.WriteString(w, msg)
	must(w.Close(), "close")
	out := ""
	pr := packet.NewReader(bytes.NewReader(ct.Bytes()))
	for {
		p, err := pr.Next()
		if err != nil {
			break
		}
		if k, ok := p.(*packet.EncryptedKey); ok {
			out += fmt.Sprintf("PKESK algo=%d to keyid=%X; ", k.Algo, k.KeyId)
		}
	}
	return ct.Bytes(), out
}

// exportArmored writes b as an ASCII-armored block to dir/name (used only when
// E2_EXPORT_DIR is set; normal output is unchanged).
func exportArmored(dir, name, blockType string, b []byte) {
	f, err := os.Create(filepath.Join(dir, name))
	must(err, "create "+name)
	defer f.Close()
	w, err := armor.Encode(f, blockType, nil)
	must(err, "armor")
	_, err = w.Write(b)
	must(err, "write")
	must(w.Close(), "armor close")
	fmt.Fprintln(os.Stderr, "exported", filepath.Join(dir, name))
}

func priv(e *openpgp.Entity) []byte {
	var b bytes.Buffer
	must(e.SerializePrivateWithoutSigning(&b, nil), "serialize private")
	return b.Bytes()
}

func decrypt(ct []byte, keys openpgp.EntityList, now time.Time) string {
	md, err := openpgp.ReadMessage(bytes.NewReader(ct), keys, nil, at(now))
	if err != nil {
		return "decrypt FAILED: " + err.Error()
	}
	b, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		return "decrypt FAILED: " + err.Error()
	}
	return "decrypted: " + string(b)
}

// drop every subkey of e whose algorithm is alg (simulates an attacker editing the
// certificate in transit or on a key server: no signature needs to be forged)
func strip(e *openpgp.Entity, alg packet.PublicKeyAlgorithm) {
	var keep []openpgp.Subkey
	for _, s := range e.Subkeys {
		if s.PublicKey.PubKeyAlgo != alg {
			keep = append(keep, s)
		}
	}
	e.Subkeys = keep
}

func main() {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)
	t2 := t0.Add(48 * time.Hour)
	now := t0.Add(72 * time.Hour)

	fmt.Println("========== E2: v4 certificate with an ML-KEM-768+X25519 subkey ==========")
	victim, err := openpgp.NewEntity("Bob", "", "bob@example.org", cfg(packet.PubKeyAlgoEd25519, false, t0))
	must(err, "victim v4")
	strip(victim, packet.PubKeyAlgoX25519) // keep only the PQ subkey added below
	err = victim.AddEncryptionSubkey(cfg(packet.PubKeyAlgoMlkem768X25519, false, t1))
	fmt.Println("E2 add ID-35 subkey to v4 Ed25519 primary (migration path):", map[bool]string{true: "ACCEPTED", false: "REJECTED " + fmt.Sprint(err)}[err == nil])
	victimCert := pub(victim)
	describe(readPub(victimCert))
	_, p := send(readPub(victimCert), "hello Bob", now)
	fmt.Println("E2 honest send to genuine v4 cert:", p)

	// --- simulated post-Q-day forger ---
	// The attacker starts from Bob's PUBLIC certificate and is given ONLY Bob's primary
	// Ed25519 secret key: exactly what a CRQC computes from the public primary key.
	// No subkey secret of Bob is available to it.
	forged := readPub(victimCert)
	forged.PrivateKey = victim.PrivateKey // primary key only
	strip(forged, packet.PubKeyAlgoMlkem768X25519)
	for _, s := range forged.Subkeys {
		if s.PrivateKey != nil {
			panic("attacker must not hold subkey secrets")
		}
	}
	must(forged.AddEncryptionSubkey(cfg(packet.PubKeyAlgoMlkem768X25519, false, t2)), "attacker subkey")
	forgedCert := pub(forged)
	fmt.Println("E2 forged certificate (Bob's primary, attacker's ID-35 subkey, Ed25519 binding):")
	fc := readPub(forgedCert)
	describe(fc)
	fmt.Println("   same primary fingerprint as Bob's:", bytes.Equal(fc.PrimaryKey.Fingerprint, victim.PrimaryKey.Fingerprint))
	ct, p := send(fc, "secret for Bob", now)
	fmt.Println("E2 sender with no prior certificate encrypts to forged cert:", p)
	fmt.Println("E2 attacker:", decrypt(ct, openpgp.EntityList{forged}, now))
	fmt.Println("E2 Bob (genuine keys):", decrypt(ct, openpgp.EntityList{victim}, now))

	// --- E2': the sender already holds Bob's GENUINE certificate and refreshes it ---
	// OpenPGP certificates are append-only; a refresh from a key server or WKD merges new
	// packets into the stored certificate. The attacker publishes an update that appends
	// its subkey (with the forged Ed25519 binding) to Bob's certificate.
	stored := readPub(victimCert)
	for _, s := range readPub(forgedCert).Subkeys {
		stored.Subkeys = append(stored.Subkeys, s) // merge the update
	}
	merged := readPub(pub(stored))
	fmt.Println("E2' sender's certificate after merging the update:")
	describe(merged)
	ct, p = send(merged, "secret for Bob after refresh", now)
	fmt.Println("E2' sender encrypts to:", p)
	fmt.Println("E2' attacker:", decrypt(ct, openpgp.EntityList{forged}, now))

	// Optional: export the certificates so that a REAL client merge (Sequoia, sq) can be
	// tested on exactly these packets. Set E2_EXPORT_DIR; stdout is unchanged.
	if dir := os.Getenv("E2_EXPORT_DIR"); dir != "" {
		must(os.MkdirAll(dir, 0o755), "mkdir export")
		exportArmored(dir, "bob-genuine.pub.asc", "PGP PUBLIC KEY BLOCK", victimCert)
		exportArmored(dir, "forged-update.pub.asc", "PGP PUBLIC KEY BLOCK", forgedCert)
		exportArmored(dir, "bob.sec.asc", "PGP PRIVATE KEY BLOCK", priv(victim))
		exportArmored(dir, "attacker.sec.asc", "PGP PRIVATE KEY BLOCK", priv(forged))
		migrationExport(dir, t0, t1, t2, now)
	}

	fmt.Println("\n========== E3: classical and PQ subkeys on one v6 certificate ==========")
	// v6 PQC primary (ML-DSA-65+Ed25519) with ID-35 subkey created at t0, and an X25519
	// subkey added later at t1 (e.g. for legacy correspondents)
	pq, err := openpgp.NewEntity("Carol", "", "carol@example.org", cfg(packet.PubKeyAlgoMldsa65Ed25519, true, t0))
	must(err, "v6 pqc")
	must(pq.AddEncryptionSubkey(cfg(packet.PubKeyAlgoX25519, true, t1)), "add x25519")
	c := readPub(pub(pq))
	describe(c)
	_, p = send(c, "m", now)
	fmt.Println("E3a newer classical subkey present ->", p)

	pq2, err := openpgp.NewEntity("Dave", "", "dave@example.org", cfg(packet.PubKeyAlgoMldsa65Ed25519, true, t0))
	must(err, "v6 pqc 2")
	strip(pq2, packet.PubKeyAlgoMlkem768X25519)
	must(pq2.AddEncryptionSubkey(cfg(packet.PubKeyAlgoX25519, true, t0)), "add x25519")
	must(pq2.AddEncryptionSubkey(cfg(packet.PubKeyAlgoMlkem768X25519, true, t1)), "add mlkem")
	d := readPub(pub(pq2))
	describe(d)
	_, p = send(d, "m", now)
	fmt.Println("E3a newer PQ subkey present       ->", p)
	ds := readPub(pub(pq2))
	strip(ds, packet.PubKeyAlgoMlkem768X25519)
	// round-trip the stripped certificate through serialization, as a key server would deliver it
	ds = readPub(pub(ds))
	describe(ds)
	_, p = send(ds, "m", now)
	fmt.Println("E3b PQ subkey stripped in transit ->", p)

	// ---------------- E6: the same situations with a PQ-only deny-list ----------------
	// go-crypto's packet.Config.RejectPublicKeyAlgorithms is checked when an encryption
	// (sub)key is selected (v2/keys.go, checkKeyRequirements). Rejecting every classical
	// encryption algorithm gives the model's pqOnly policy. It is not the default, and
	// GopenPGP's profiles do not set it.
	fmt.Println("\n========== E6: PQ-only policy via RejectPublicKeyAlgorithms ==========")
	pqOnly := &packet.Config{Time: func() time.Time { return now }, RejectPublicKeyAlgorithms: map[packet.PublicKeyAlgorithm]bool{
		packet.PubKeyAlgoRSA: true, packet.PubKeyAlgoRSAEncryptOnly: true, packet.PubKeyAlgoElGamal: true, packet.PubKeyAlgoDSA: true,
		packet.PubKeyAlgoECDH: true, packet.PubKeyAlgoX25519: true, packet.PubKeyAlgoX448: true}}
	_, p = sendTo([]*openpgp.Entity{c}, "m", pqOnly)
	fmt.Println("E6/E3a PQ subkey + newer X25519 subkey ->", p)
	_, p = sendTo([]*openpgp.Entity{ds}, "m", pqOnly)
	fmt.Println("E6/E3b PQ subkey stripped              ->", p)
	classical, err := openpgp.NewEntity("Eve", "", "eve@example.org", cfg(packet.PubKeyAlgoEd25519, false, t0))
	must(err, "classical")
	cl := readPub(pub(classical))
	_, p = sendTo([]*openpgp.Entity{d, cl}, "m", at(now))
	fmt.Println("E4  (go-crypto, default) PQ + classical recipient ->", p)
	_, p = sendTo([]*openpgp.Entity{d, cl}, "m", pqOnly)
	fmt.Println("E6/E4 PQ + classical recipient          ->", p)
}

// migrationExport (export mode only): a v4 "migration" certificate as a user obtains it by
// adding an ID-35 subkey to an existing v4 Ed25519 key that already has an X25519 subkey,
// and the same certificate after the user renews the expiry of ONLY the classical subkey
// (a fresh binding signature on the X25519 subkey, no new key material). Prints go-crypto's
// selection for both (lines prefixed "EXPORT-MODE"), and exports both for the Sequoia run.
func migrationExport(dir string, t0, t1, t2, now time.Time) {
	fmt.Println("\n========== EXPORT-MODE: v4 migration certificate (X25519 + ID-35) ==========")
	mig, err := openpgp.NewEntity("Mia", "", "mia@example.org", cfg(packet.PubKeyAlgoEd25519, false, t0))
	must(err, "mig v4")
	must(mig.AddEncryptionSubkey(cfg(packet.PubKeyAlgoMlkem768X25519, false, t1)), "mig add id35")
	m := readPub(pub(mig))
	describe(m)
	_, p := send(m, "m", now)
	fmt.Println("EXPORT-MODE go-crypto, migration cert (X25519 t0, ID-35 t1) ->", p)
	exportArmored(dir, "mig-v4.pub.asc", "PGP PUBLIC KEY BLOCK", pub(mig))
	exportArmored(dir, "mig-v4.sec.asc", "PGP PRIVATE KEY BLOCK", priv(mig))

	// renew the expiry of the X25519 subkey only: append a new binding signature dated t2
	for i := range mig.Subkeys {
		s := &mig.Subkeys[i]
		if s.PublicKey.PubKeyAlgo != packet.PubKeyAlgoX25519 {
			continue
		}
		old, err := s.LatestValidBindingSignature(time.Time{}, nil)
		must(err, "old binding")
		ns := *old
		ns.CreationTime = t2
		life := uint32(2 * 365 * 24 * 3600)
		ns.KeyLifetimeSecs = &life
		must(ns.SignKey(s.PublicKey, mig.PrivateKey, at(t2)), "renew binding")
		s.Bindings = append(s.Bindings, packet.NewVerifiableSig(&ns))
	}
	r := readPub(pub(mig))
	for _, s := range r.Subkeys {
		fmt.Printf("   subkey algo=%d keyid=%s binding sigs=%d\n", s.PublicKey.PubKeyAlgo, s.PublicKey.KeyIdString(), len(s.Bindings))
	}
	_, p = send(r, "m", now)
	fmt.Println("EXPORT-MODE go-crypto, after renewing only the X25519 subkey's expiry (t2) ->", p)
	pqOnly := &packet.Config{Time: func() time.Time { return now }, RejectPublicKeyAlgorithms: map[packet.PublicKeyAlgorithm]bool{
		packet.PubKeyAlgoRSA: true, packet.PubKeyAlgoRSAEncryptOnly: true, packet.PubKeyAlgoElGamal: true, packet.PubKeyAlgoDSA: true,
		packet.PubKeyAlgoECDH: true, packet.PubKeyAlgoX25519: true, packet.PubKeyAlgoX448: true}}
	_, p = sendTo([]*openpgp.Entity{r}, "m", pqOnly)
	fmt.Println("EXPORT-MODE go-crypto + PQ-only deny-list, renewed migration cert ->", p)
	exportArmored(dir, "mig-v4-renewed.pub.asc", "PGP PUBLIC KEY BLOCK", pub(mig))
}
