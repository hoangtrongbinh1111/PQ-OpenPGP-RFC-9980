package exp

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// Spread summarizes durations as "median [p5-p95]" in microseconds with one decimal.
func Spread(d []time.Duration) string {
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	us := func(x time.Duration) float64 { return float64(x.Nanoseconds()) / 1000 }
	return fmt.Sprintf("%.1f [%.1f-%.1f] us", us(s[len(s)/2]), us(s[len(s)*5/100]), us(s[len(s)*95/100]))
}

// MedianMs is the median in milliseconds with two decimals.
func MedianMs(d []time.Duration) string {
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return fmt.Sprintf("%.2f [%.2f-%.2f] ms", float64(s[len(s)/2].Microseconds())/1000, float64(s[len(s)*5/100].Microseconds())/1000, float64(s[len(s)*95/100].Microseconds())/1000)
}

// LoadSecret reads an armored secret key from dir.
func LoadSecret(dir, name string) *openpgp.Entity { return readArmored(filepath.Join(dir, name)) }

// RotateSubkey returns the public certificate and a secret copy of sec whose subkeys
// are replaced by one new genuine ID-35 subkey created at t.
func RotateSubkey(sec *openpgp.Entity, t time.Time) (*openpgp.Entity, *openpgp.Entity) {
	c := readArmoredCopy(sec)
	c.Subkeys = nil
	must(c.AddEncryptionSubkey(cfgAt(packet.PubKeyAlgoMlkem768X25519, false, t)), "rotate")
	return ReadPub(Pub(c)), c
}

func readArmoredCopy(e *openpgp.Entity) *openpgp.Entity {
	var b bytes.Buffer
	must(e.SerializePrivate(&b, nil), "serialize secret")
	el, err := openpgp.ReadKeyRing(&b)
	must(err, "reread secret")
	return el[0]
}
