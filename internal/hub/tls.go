package hub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// NormalizeFingerprint normalizes a certificate fingerprint into canonical
// lowercase "sha256:<64-hex>" form.
func NormalizeFingerprint(fp string) string {
	s := strings.TrimSpace(strings.ToLower(fp))
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.ReplaceAll(s, ":", "")
	if len(s) != 64 {
		return strings.TrimSpace(strings.ToLower(fp))
	}
	return "sha256:" + s
}

// CertFingerprint returns the canonical SHA-256 fingerprint of raw DER cert bytes.
func CertFingerprint(rawDER []byte) string {
	sum := sha256.Sum256(rawDER)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// EnsureTLSCert loads an existing TLS keypair from certPath/keyPath or
// generates a new 10-year ECDSA P-256 self-signed certificate. It also writes
// the canonical fingerprint to <dir>/tls.fingerprint for SSH deploy discovery.
func EnsureTLSCert(certPath, keyPath, hostHint string) (tls.Certificate, string, error) {
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil && len(cert.Certificate) > 0 {
		fp := CertFingerprint(cert.Certificate[0])
		_ = writeFingerprintFile(filepath.Dir(certPath), fp)
		return cert, fp, nil
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return tls.Certificate{}, "", err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("生成 TLS 私钥失败: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "frpdeck-hub",
			Organization: []string{"frpdeck"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		},
		DNSNames: []string{"localhost"},
	}

	hint := strings.TrimSpace(hostHint)
	if hint != "" {
		if ip := net.ParseIP(hint); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, hint)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("签发自签 TLS 证书失败: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	fp := CertFingerprint(der)
	_ = writeFingerprintFile(filepath.Dir(certPath), fp)
	return cert, fp, nil
}

func writeFingerprintFile(dir, fp string) error {
	return os.WriteFile(filepath.Join(dir, "tls.fingerprint"), []byte(fp+"\n"), 0o644)
}
