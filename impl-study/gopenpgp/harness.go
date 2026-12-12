package main

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

func algoName(a packet.PublicKeyAlgorithm) string {
	m := map[packet.PublicKeyAlgorithm]string{
		packet.PubKeyAlgoECDH: "ECDH(18)", packet.PubKeyAlgoX25519: "X25519(25)",
		packet.PubKeyAlgoEd25519: "Ed25519(27)", packet.PubKeyAlgoEdDSA: "EdDSA(22)",
		packet.PubKeyAlgoMldsa65Ed25519: "ML-DSA-65+Ed25519(30)", packet.PubKeyAlgoMldsa87Ed448: "ML-DSA-87+Ed448(31)",
		packet.PubKeyAlgoMlkem768X25519: "ML-KEM-768+X25519(35)", packet.PubKeyAlgoMlkem1024X448: "ML-KEM-1024+X448(36)",
	}
	if s, ok := m[a]; ok {
		return s
	}
	return fmt.Sprintf("algo(%d)", a)
}

func dumpKey(label string, k *crypto.Key) {
	e := k.GetEntity()
	fmt.Printf("%s: version=v%d primary=%s\n", label, k.GetVersion(), algoName(e.PrimaryKey.PubKeyAlgo))
	for _, sk := range e.Subkeys {
		fmt.Printf("   subkey: v%d algo=%s isPQ=%v\n", sk.PublicKey.Version, algoName(sk.PublicKey.PubKeyAlgo), sk.IsPQ())
	}
}

func main() {
	pqp := crypto.PGPWithProfile(profile.PQC())

	fmt.Println("\n========== E1: profile.PQC() default key ==========")
	k, err := pqp.KeyGeneration().AddUserId("Victim", "victim@example.com").New().GenerateKey()
	if err != nil { fmt.Println("E1 gen err:", err); return }
	dumpKey("PQC default", k)

	fmt.Println("\n========== E1 migration: v4 Ed25519 primary + PQ subkey via public API? ==========")
	fmt.Println("profile.PQC() generates v6 keys. The v4 migration path (ID-35 subkey on a v4 Ed25519 primary via go-crypto AddEncryptionSubkey) is tested in ../gocrypto-e23.")

	fmt.Println("\n========== E4: mixed recipients (PQC + classical-only) ==========")
	// classical recipient (RFC9580 Ed25519/v6? use RFC4880 for v4 classical, i.e. truly classical-only)
	classicalPGP := crypto.PGPWithProfile(profile.RFC4880())
	ck, err := classicalPGP.KeyGeneration().AddUserId("Classical", "c@example.com").New().GenerateKey()
	if err != nil { fmt.Println("classical gen err:", err) }
	dumpKey("classical recipient", ck)
	ckPub, _ := ck.ToPublic()
	kPub, _ := k.ToPublic()
	recips, _ := crypto.NewKeyRing(kPub)
	_ = recips.AddKey(ckPub)
	encHandle, err := pqp.Encryption().Recipients(recips).New()
	if err != nil { fmt.Println("E4 enc build err:", err) }
	if encHandle != nil {
		msg, err := encHandle.Encrypt([]byte("top secret"))
		if err != nil {
			fmt.Println("E4 encrypt ERROR (rejected mixed?):", err)
		} else {
			fmt.Println("E4: mixed-recipient encryption ACCEPTED (no error/warning returned by API)")
			dumpPKESK(msg.Bytes())
		}
	}

	fmt.Println("\n========== E5: composite signature verification (corrupt components) ==========")
	e5(pqp, k)

	fmt.Println("\n========== E6: symmetric cipher when encrypting to PQC key ==========")
	kp, _ := k.ToPublic()
	eh, _ := pqp.Encryption().Recipient(kp).New()
	m2, err := eh.Encrypt([]byte("x"))
	if err != nil { fmt.Println("E6 enc err:", err) } else {
		fmt.Println("E6 profile.PQC CipherEncryption = AES-256 (packet.CipherAES256). SEIPD bytes len:", len(m2.Bytes()))
		dumpSEIPD(m2.Bytes())
	}
	fmt.Println("\n=== GOPENPGP HARNESS DONE ===")
}

func dumpPKESK(data []byte) {
	r := packet.NewReader(bytes.NewReader(data))
	n := 0
	for {
		p, err := r.Next()
		if err != nil { break }
		if pk, ok := p.(*packet.EncryptedKey); ok {
			n++
			fmt.Printf("   PKESK #%d: version=%d algo=%s keyID=%x\n", n, pk.Version, algoName(pk.Algo), pk.KeyId)
		}
	}
	fmt.Printf("   total PKESK packets=%d (one per recipient; classical PKESK => HNDL-recoverable)\n", n)
}

func dumpSEIPD(data []byte) {
	r := packet.NewReader(bytes.NewReader(data))
	for {
		p, err := r.Next()
		if err != nil { break }
		switch pp := p.(type) {
		case *packet.SymmetricallyEncrypted:
			fmt.Printf("   SEIPD: version=%d cipher=%d aead=%d\n", pp.Version, pp.Cipher, pp.Mode)
		}
	}
}

func e5(pqp *crypto.PGPHandle, signer *crypto.Key) {
	signHandle, err := pqp.Sign().SigningKey(signer).Detached().New()
	if err != nil { fmt.Println("E5 sign build err:", err); return }
	sig, err := signHandle.Sign([]byte("message"), crypto.Bytes)
	if err != nil { fmt.Println("E5 sign err:", err); return }

	pub, _ := signer.ToPublic()
	verify := func(label string, sigBytes []byte) {
		vh, _ := pqp.Verify().VerificationKey(pub).New()
		res, err := vh.VerifyDetached([]byte("message"), sigBytes, crypto.Bytes)
		if err != nil { fmt.Printf("   %s => verify err: %v\n", label, err); return }
		if res.SignatureError() != nil {
			fmt.Printf("   %s => REJECTED: %v\n", label, res.SignatureError())
		} else {
			fmt.Printf("   %s => ACCEPTED (valid)\n", label)
		}
	}
	verify("E5 baseline (untampered)", sig)

	// Parse the signature packet to locate component signature bytes.
	r := packet.NewReader(bytes.NewReader(sig))
	for {
		p, err := r.Next()
		if err != nil { break }
		if s, ok := p.(*packet.Signature); ok {
			fmt.Printf("   signature packet: version=%d algo=%s\n", s.Version, algoName(s.PubKeyAlgo))
		}
	}
	// Byte-level tamper: flip a byte near the start (Ed25519 region) and near the end (ML-DSA region) of the signature body.
	tamper := func(label string, pos int) {
		c := make([]byte, len(sig))
		copy(c, sig)
		// find the signature MPI/native region heuristically: flip at given offset from end/start of packet body
		idx := pos
		if idx < 0 { idx = len(c) + idx }
		if idx >= 0 && idx < len(c) {
			c[idx] ^= 0xFF
		}
		verify(label, c)
	}
	// These offsets are heuristic; the goal is to show that altering either end breaks verification.
	tamper("E5 corrupt early bytes (Ed25519 region)", len(sig)/4)
	tamper("E5 corrupt late bytes (ML-DSA region)", -40)

	_ = strings.TrimSpace
}
