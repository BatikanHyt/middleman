// Package ca issues TLS certificates for intercepted hosts, signed by a local
// certificate authority.
package ca

import (
	"container/list"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	caYears = 10
	// backdate covers clients whose clocks run behind.
	backdate = 72 * time.Hour
)

// Authority is a certificate authority that issues leaf certificates.
// It is safe for concurrent use.
type Authority struct {
	cert  *x509.Certificate
	key   crypto.Signer
	chain [][]byte // the CA certificate, then any issuers that came with it

	mu     sync.Mutex
	leaves map[string]*list.Element // of *entry
	recent *list.List               // most recently used first
}

// New makes an authority with a fresh key and a self-signed certificate.
// The certificate and key live only in memory.
func New(commonName string) (*Authority, error) {
	if commonName == "" {
		return nil, errors.New("ca: empty common name")
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	notBefore := time.Now().Add(-backdate)
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notBefore.AddDate(caYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("ca: create certificate: %w", err)
	}
	return FromKeyPair(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
}

// FromKeyPair makes an authority from an existing CA certificate and its key.
func FromKeyPair(pair tls.Certificate) (*Authority, error) {
	if len(pair.Certificate) == 0 {
		return nil, errors.New("ca: no certificate")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("ca: parse certificate: %w", err)
	}
	if !cert.IsCA || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
		return nil, errors.New("ca: certificate cannot sign certificates")
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("ca: private key cannot sign")
	}
	public, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(cert.PublicKey) {
		return nil, errors.New("ca: private key does not match certificate")
	}
	return &Authority{
		cert:   cert,
		key:    key,
		chain:  slices.Clone(pair.Certificate),
		leaves: make(map[string]*list.Element),
		recent: list.New(),
	}, nil
}

// LoadOrCreate loads the authority stored in the two PEM files. If neither file
// exists, it makes a new authority and writes them. The directories must exist.
// Existing files are never overwritten.
//
// Only the current user can read a new key file. On Windows it gets the access
// rights of its directory instead, so choose one that others cannot read.
func LoadOrCreate(certFile, keyFile string) (*Authority, error) {
	_, certErr := os.Stat(certFile)
	_, keyErr := os.Stat(keyFile)
	if errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist) {
		return create(certFile, keyFile)
	}
	if err := errors.Join(certErr, keyErr); err != nil {
		return nil, fmt.Errorf("ca: load: %w", err)
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("ca: load: %w", err)
	}
	return FromKeyPair(pair)
}

// Certificate returns the CA certificate, which clients must trust.
// The caller must not modify it.
func (a *Authority) Certificate() *x509.Certificate {
	return a.cert
}

func create(certFile, keyFile string) (*Authority, error) {
	a, err := New("middleman")
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, fmt.Errorf("ca: encode key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := writeNewFile(certFile, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("ca: write certificate: %w", err)
	}
	if err := writeNewFile(keyFile, keyPEM, 0o600); err != nil {
		// A certificate without its key would make every later load fail.
		return nil, fmt.Errorf("ca: write key: %w", errors.Join(err, os.Remove(certFile)))
	}
	return a, nil
}

// writeNewFile writes a file that must not exist yet. On failure it leaves
// nothing behind.
func writeNewFile(name string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(name))
	}
	return nil
}

func newKey() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ca: generate key: %w", err)
	}
	return key, nil
}
