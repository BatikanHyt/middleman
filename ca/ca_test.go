package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func newAuthority(t *testing.T) *Authority {
	t.Helper()
	a, err := New("test CA")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func leaf(t *testing.T, a *Authority, host string) *tls.Certificate {
	t.Helper()
	c, err := a.Leaf(host)
	if err != nil {
		t.Fatalf("Leaf(%q): %v", host, err)
	}
	return c
}

func verify(t *testing.T, a *Authority, c *tls.Certificate, name string) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	if _, err := c.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
		t.Errorf("verify %q: %v", name, err)
	}
}

func TestLeafVerifies(t *testing.T) {
	a := newAuthority(t)
	long := strings.Repeat("a", 50) + "." + strings.Repeat("b", 45) + ".com"

	tests := []struct {
		host, name, commonName string
	}{
		{"example.com", "example.com", "example.com"},
		{"EXAMPLE.com.", "example.com", "example.com"},
		{"127.0.0.1", "127.0.0.1", "127.0.0.1"},
		{"[::1]", "::1", "::1"},
		{long, long, ""},
	}
	for _, tt := range tests {
		c := leaf(t, a, tt.host)
		verify(t, a, c, tt.name)
		if got := c.Leaf.Subject.CommonName; got != tt.commonName {
			t.Errorf("Leaf(%q) common name = %q, want %q", tt.host, got, tt.commonName)
		}
	}

	for _, host := range []string{"", ".", "[]", "exämple.com"} {
		if _, err := a.Leaf(host); err == nil {
			t.Errorf("Leaf(%q) succeeded, want error", host)
		}
	}
}

// A client chooses the name, so a long one must not fill the memory.
func TestLeafNameLimit(t *testing.T) {
	a := newAuthority(t)
	longest := strings.Repeat("a.", 126) + "a"
	leaf(t, a, longest+".") // the final dot does not count
	if _, err := a.Leaf(longest + "b"); err == nil {
		t.Errorf("a name of %d characters got a certificate", len(longest)+1)
	}
	if n := a.recent.Len(); n != 1 {
		t.Errorf("%d names are cached, want 1", n)
	}
}

func TestLeafCached(t *testing.T) {
	a := newAuthority(t)
	first := leaf(t, a, "example.com")
	if leaf(t, a, "EXAMPLE.com.") != first {
		t.Error("same host gave a new leaf")
	}
	for i := range 1024 {
		leaf(t, a, fmt.Sprintf("host%d.test", i))
	}
	if leaf(t, a, "example.com") == first {
		t.Error("leaf was not evicted")
	}
}

func TestLeafRenewed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		first := leaf(t, a, "example.com")
		time.Sleep(397 * 24 * time.Hour)
		second := leaf(t, a, "example.com")
		if second == first {
			t.Fatal("expired leaf was not renewed")
		}
		verify(t, a, second, "example.com")

		// Under 24 hours left is renewed, more is kept.
		time.Sleep(time.Until(second.Leaf.NotAfter) - 25*time.Hour)
		if leaf(t, a, "example.com") != second {
			t.Error("leaf with 25 hours left was renewed")
		}
		time.Sleep(2 * time.Hour)
		if leaf(t, a, "example.com") == second {
			t.Error("leaf with 23 hours left was kept")
		}
	})
}

// keyPair makes a self-signed certificate that expires after lifetime.
func keyPair(t *testing.T, key crypto.Signer, isCA bool, lifetime time.Duration) tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "own CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(lifetime),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestFromKeyPair(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const year = 365 * 24 * time.Hour
	mismatched := keyPair(t, ecKey, true, year)
	mismatched.PrivateKey = otherKey

	tests := []struct {
		name string
		pair tls.Certificate
		ok   bool
	}{
		{"RSA", keyPair(t, rsaKey, true, year), true},
		{"ECDSA", keyPair(t, ecKey, true, year), true},
		{"CA about to expire", keyPair(t, ecKey, true, time.Hour), true},
		{"not a CA", keyPair(t, ecKey, false, year), false},
		{"wrong key", mismatched, false},
		{"empty", tls.Certificate{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := FromKeyPair(tt.pair)
			if !tt.ok {
				if err == nil {
					t.Fatal("got no error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c := leaf(t, a, "example.com")
			verify(t, a, c, "example.com")
			if c.Leaf.NotAfter.After(a.Certificate().NotAfter) {
				t.Error("leaf outlives its CA")
			}
			if len(c.Certificate) != 2 || !bytes.Equal(c.Certificate[1], tt.pair.Certificate[0]) {
				t.Error("CA is missing from the chain")
			}
		})
	}

	t.Run("expired", func(t *testing.T) {
		a, err := FromKeyPair(keyPair(t, ecKey, true, -time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Leaf("example.com"); err == nil {
			t.Error("expired CA issued a leaf")
		}
	})
}

func TestLoadOrCreate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")

	first, err := LoadOrCreate(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreate(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Certificate().Equal(first.Certificate()) {
		t.Error("second call gave another certificate")
	}
	verify(t, first, leaf(t, second, "example.com"), "example.com")

	info, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no such modes.
	if mode := info.Mode().Perm(); mode != 0o600 && runtime.GOOS != "windows" {
		t.Errorf("key mode = %o, want 600", mode)
	}
}

// snapshot returns the name and content of every file in dir.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s: %q\n", e.Name(), data)
	}
	return b.String()
}

func TestLoadOrCreateNeverOverwrites(t *testing.T) {
	corrupt := func(name string) error { return os.WriteFile(name, []byte("junk"), 0o600) }

	tests := []struct {
		name   string
		damage func(certFile, keyFile string) error
	}{
		{"certificate missing", func(c, _ string) error { return os.Remove(c) }},
		{"key missing", func(_, k string) error { return os.Remove(k) }},
		{"certificate corrupt", func(c, _ string) error { return corrupt(c) }},
		{"key corrupt", func(_, k string) error { return corrupt(k) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
			if _, err := LoadOrCreate(certFile, keyFile); err != nil {
				t.Fatal(err)
			}
			if err := tt.damage(certFile, keyFile); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, dir)
			if _, err := LoadOrCreate(certFile, keyFile); err == nil {
				t.Error("got no error")
			}
			if after := snapshot(t, dir); after != before {
				t.Errorf("files changed:\n%s\nwas:\n%s", after, before)
			}
		})
	}

	t.Run("key cannot be written", func(t *testing.T) {
		dir := t.TempDir()
		_, err := LoadOrCreate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "none", "ca.key"))
		if err == nil {
			t.Error("got no error")
		}
		if left := snapshot(t, dir); left != "" {
			t.Errorf("files left behind:\n%s", left)
		}
	})
}

func TestLeafParallel(t *testing.T) {
	a := newAuthority(t)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			if _, err := a.Leaf(fmt.Sprintf("host%d.test", i%5)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}
