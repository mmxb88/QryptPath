package mlkem768

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Independent draft Go implementation versus OpenSSL. Not final-FIPS qualification.
func TestQryptPathInterop(t *testing.T) {
	dir := t.TempDir()
	path := func(s string) string { return filepath.Join(dir, s) }
	run := func(t *testing.T, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "openssl", args...).CombinedOutput(); err != nil {
			t.Fatalf("openssl %s: %v (%s)", args[0], err, out)
		}
	}
	put := func(t *testing.T, n string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path(n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	get := func(t *testing.T, n string) []byte {
		t.Helper()
		b, err := os.ReadFile(path(n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	run(t, "genpkey", "-algorithm", "ML-KEM-768", "-out", path("openssl.pem"))
	run(t, "pkey", "-in", path("openssl.pem"), "-pubout", "-outform", "DER", "-out", path("openssl.der"))
	var pub spki
	rest, err := asn1.Unmarshal(get(t, "openssl.der"), &pub)
	if err != nil || len(rest) != 0 || !pub.Algorithm.Algorithm.Equal(oid) || len(pub.Algorithm.Parameters.FullBytes) != 0 || pub.PublicKey.BitLength != 1184*8 || len(pub.PublicKey.Bytes) != 1184 {
		t.Fatal("invalid OpenSSL SPKI")
	}
	t.Run("Go_encaps_OpenSSL_decaps", func(t *testing.T) {
		for i := 0; i < 8; i++ {
			ct, ss, err := Encapsulate(pub.PublicKey.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			put(t, "ct", ct)
			run(t, "pkeyutl", "-decap", "-inkey", path("openssl.pem"), "-in", path("ct"), "-secret", path("ss"))
			if len(ss) != 32 || !bytes.Equal(ss, get(t, "ss")) {
				t.Fatal("secret mismatch")
			}
		}
	})
	t.Run("OpenSSL_encaps_Go_decaps", func(t *testing.T) {
		dk, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		ek := dk.EncapsulationKey()
		der, err := asn1.Marshal(spki{pkix.AlgorithmIdentifier{Algorithm: oid}, asn1.BitString{Bytes: ek, BitLength: len(ek) * 8}})
		if err != nil {
			t.Fatal(err)
		}
		put(t, "go.der", der)
		for i := 0; i < 8; i++ {
			run(t, "pkeyutl", "-encap", "-pubin", "-keyform", "DER", "-inkey", path("go.der"), "-out", path("ct"), "-secret", path("ss"))
			ct := get(t, "ct")
			ss, err := Decapsulate(dk, ct)
			if err != nil || len(ss) != 32 || !bytes.Equal(ss, get(t, "ss")) {
				t.Fatal("secret mismatch")
			}
			ct[0] ^= 1
			bad, err := Decapsulate(dk, ct)
			if err != nil || len(bad) != 32 || bytes.Equal(ss, bad) {
				t.Fatal("implicit rejection mismatch")
			}
		}
	})
}
