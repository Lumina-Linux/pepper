package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pepper/internal/config"
	"pepper/internal/protocol"
)

func createTestCAAndSigner(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, []byte) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, caKey, caPEM
}

func TestEnsureCertificatesMasterFingerPinning(t *testing.T) {
	caCert, caKey, caPEM := createTestCAAndSigner(t)
	goodFinger := protocol.CertFingerprintSHA256(caCert.Raw)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var csrBuf [64 * 1024]byte
		n, _ := r.Body.Read(csrBuf[:])
		block, _ := pem.Decode(csrBuf[:n])
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		clientTmpl := x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		clientDER, err := x509.CreateCertificate(rand.Reader, &clientTmpl, caCert, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, "sign error", http.StatusInternalServerError)
			return
		}
		clientPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
		_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{
			CA:   string(caPEM),
			Cert: string(clientPEM),
		})
	}))
	defer srv.Close()

	// 1. Wrong master_finger MUST abort and leave ca.crt/client.crt unwritten
	badDir := t.TempDir()
	err := ensureCertificates(config.MinionConfig{
		EnrollURL:    srv.URL + "/enroll",
		MinionID:     "web-01",
		CertDir:      badDir,
		MasterFinger: "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
	})
	if err == nil {
		t.Fatal("expected enrollment to fail on master_finger mismatch")
	}
	if _, statErr := os.Stat(filepath.Join(badDir, "ca.crt")); !os.IsNotExist(statErr) {
		t.Fatal("ca.crt must not be saved when master_finger mismatches")
	}

	// 2. Matching master_finger succeeds and writes ca.crt + client.crt
	goodDir := t.TempDir()
	err = ensureCertificates(config.MinionConfig{
		EnrollURL:    srv.URL + "/enroll",
		MinionID:     "web-01",
		CertDir:      goodDir,
		MasterFinger: goodFinger,
	})
	if err != nil {
		t.Fatalf("expected enrollment to succeed with matching master_finger, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(goodDir, "client.crt")); statErr != nil {
		t.Fatalf("expected client.crt to be saved: %v", statErr)
	}
}
