package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/serverhub/agent/internal/collector"
)

func TestRetryBufferPersistenceAndBounds(t *testing.T) {
	bufPath := filepath.Join(t.TempDir(), "buffer.jsonl")
	buf, err := NewRetryBuffer(bufPath, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := buf.Enqueue(collector.TelemetrySample{
			CollectedAt:   time.Unix(int64(1700000000+i), 0).UTC(),
			UptimeSeconds: float64(100 + i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if buf.Len() != 3 {
		t.Fatalf("expected max 3 items, got %d", buf.Len())
	}

	reloaded, err := NewRetryBuffer(bufPath, 3)
	if err != nil {
		t.Fatal(err)
	}
	batch := reloaded.PeekBatch(2)
	if len(batch) != 2 || batch[0].UptimeSeconds != 102 || batch[1].UptimeSeconds != 103 {
		t.Fatalf("unexpected reloaded batch: %+v", batch)
	}
	if err := reloaded.Ack(2); err != nil {
		t.Fatal(err)
	}
	if reloaded.Len() != 1 {
		t.Fatalf("expected 1 remaining after ack, got %d", reloaded.Len())
	}
}

func TestEnrollIngestAndAutoRenewalOverMTLS(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvTLSCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	serialSeq := int64(10)
	signCSR := func(csrPEM string, notAfter time.Time) (string, string) {
		block, _ := pem.Decode([]byte(csrPEM))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			t.Fatalf("invalid CSR: %v", err)
		}
		serialSeq++
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serialSeq),
			Subject:      pkix.Name{CommonName: "server:srv-1"},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), tmpl.SerialNumber.Text(16)
	}

	ingestedBatches := 0
	renewCount := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Token != "one-time-token" {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		// Issue short-lived cert (2 days left) so renewal triggers immediately!
		certPEM, serial := signCSR(req.CSRPEM, time.Now().Add(48*time.Hour))
		_ = json.NewEncoder(w).Encode(EnrollResponse{
			ServerID:            "srv-1",
			TenantID:            "ten-1",
			CertificatePEM:      certPEM,
			CACertificatePEM:    string(caPEM),
			SerialNumber:        serial,
			ExpiresAt:           time.Now().Add(48 * time.Hour).Format(time.RFC3339),
			PushIntervalSeconds: 5,
		})
	})
	mux.HandleFunc("/agent/ingest", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "mTLS required", http.StatusUnauthorized)
			return
		}
		var batch IngestBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ingestedBatches += len(batch.Samples)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/agent/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "mTLS required", http.StatusUnauthorized)
			return
		}
		var req RenewRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		certPEM, serial := signCSR(req.CSRPEM, time.Now().Add(30*24*time.Hour))
		renewCount++
		_ = json.NewEncoder(w).Encode(RenewResponse{
			CertificatePEM:   certPEM,
			CACertificatePEM: string(caPEM),
			SerialNumber:     serial,
			ExpiresAt:        time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339),
		})
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvTLSCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
	}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg, err := Enroll(context.Background(), EnrollOptions{
		ConfigPath:   cfgPath,
		APIURL:       srv.URL,
		IngestURL:    srv.URL,
		Token:        "one-time-token",
		CAPEM:        caPEM,
		AgentVersion: "0.1.0",
		CertPath:     filepath.Join(dir, "agent.crt"),
		KeyPath:      filepath.Join(dir, "agent.key"),
		CAPath:       filepath.Join(dir, "ca.crt"),
		BufferPath:   filepath.Join(dir, "buffer.jsonl"),
	})
	if err != nil {
		t.Fatalf("enroll failed: %v", err)
	}

	buf, err := NewRetryBuffer(cfg.BufferPath, 100)
	if err != nil {
		t.Fatal(err)
	}
	_ = buf.Enqueue(collector.TelemetrySample{CollectedAt: time.Now().UTC(), UptimeSeconds: 50})
	_ = buf.Enqueue(collector.TelemetrySample{CollectedAt: time.Now().UTC(), UptimeSeconds: 55})

	ac, err := NewAgentClient(cfg, "0.1.0", nil, buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := ac.FlushBuffer(context.Background()); err != nil {
		t.Fatalf("flush failed: %v", err)
	}
	if ingestedBatches != 2 || buf.Len() != 0 {
		t.Fatalf("expected 2 ingested and 0 buffered, got ingested=%d buffered=%d", ingestedBatches, buf.Len())
	}

	renewed, err := ac.MaybeRenewCertificate(context.Background(), time.Now().UTC())
	if err != nil || !renewed || renewCount != 1 {
		t.Fatalf("expected auto-renewal, renewed=%v renewCount=%d err=%v", renewed, renewCount, err)
	}
	// Verify renewed cert works for subsequent push and doesn't immediately re-renew.
	renewedAgain, err := ac.MaybeRenewCertificate(context.Background(), time.Now().UTC())
	if err != nil || renewedAgain {
		t.Fatalf("expected no immediate second renewal, renewed=%v err=%v", renewedAgain, err)
	}
	if _, err := os.ReadFile(cfg.CertPath); err != nil {
		t.Fatal(err)
	}
}
