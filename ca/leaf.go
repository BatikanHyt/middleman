package ca

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	leafLifetime = 397 * 24 * time.Hour // the most that browsers accept
	renewBefore  = 24 * time.Hour
	cacheSize    = 1024
	maxCN        = 64  // the X.509 limit on a common name
	maxHost      = 253 // the DNS limit on a name; clients choose it, and the cache keeps it
)

type entry struct {
	host string
	cert *tls.Certificate
}

// Leaf returns a server certificate for host, which is a DNS name or an IP
// address. A name of more than 253 characters is an error. Certificates are cached
// and shared, so the caller must not modify them.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	host = normalize(host)
	if host == "" {
		return nil, errors.New("ca: empty host")
	}
	if len(host) > maxHost {
		return nil, fmt.Errorf("ca: host has %d characters, more than %d", len(host), maxHost)
	}

	// Held while issuing too, so that a host is only issued once.
	a.mu.Lock()
	defer a.mu.Unlock()

	element, ok := a.leaves[host]
	if ok {
		a.recent.MoveToFront(element)
		if cert := element.Value.(*entry).cert; time.Until(cert.Leaf.NotAfter) >= renewBefore {
			return cert, nil
		}
	}

	cert, err := a.issue(host)
	if err != nil {
		return nil, err
	}
	if ok {
		element.Value.(*entry).cert = cert
		return cert, nil
	}
	a.leaves[host] = a.recent.PushFront(&entry{host, cert})
	if a.recent.Len() > cacheSize {
		oldest := a.recent.Remove(a.recent.Back()).(*entry)
		delete(a.leaves, oldest.host)
	}
	return cert, nil
}

// GetCertificate returns a certificate for the name that a TLS client asks for.
// It fits tls.Config.GetCertificate, for a server that uses this authority.
func (a *Authority) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := hello.ServerName
	if host == "" { // clients that connect to an IP address send no name
		var err error
		if host, _, err = net.SplitHostPort(hello.Conn.LocalAddr().String()); err != nil {
			return nil, err
		}
	}
	return a.Leaf(host)
}

func (a *Authority) issue(host string) (*tls.Certificate, error) {
	now := time.Now()
	if !now.Before(a.cert.NotAfter) {
		return nil, errors.New("ca: CA certificate has expired")
	}
	notBefore := now.Add(-backdate)
	notAfter := notBefore.Add(leafLifetime)
	if notAfter.After(a.cert.NotAfter) {
		notAfter = a.cert.NotAfter
	}
	template := &x509.Certificate{
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(host) <= maxCN {
		template.Subject = pkix.Name{CommonName: host}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		template.IPAddresses = append(template.IPAddresses, ip.AsSlice())
	} else {
		template.DNSNames = []string{host}
	}

	key, err := newKey()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, key.Public(), a.key)
	if err != nil {
		return nil, fmt.Errorf("ca: create certificate for %q: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: parse certificate for %q: %w", host, err)
	}
	return &tls.Certificate{
		Certificate: append([][]byte{der}, a.chain...),
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

// normalize makes equal hosts compare equal.
func normalize(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return host
}
