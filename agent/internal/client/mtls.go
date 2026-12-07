package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/serverhub/agent/internal/collector"
	"github.com/serverhub/agent/internal/config"
)

type EnrollRequest struct {
	Token        string            `json:"token"`
	CSRPEM       string            `json:"csrPem"`
	AgentVersion string            `json:"agentVersion"`
	OS           *collector.OSInfo `json:"os,omitempty"`
}

type EnrollResponse struct {
	ServerID            string `json:"serverId"`
	TenantID            string `json:"tenantId"`
	CertificatePEM      string `json:"certificatePem"`
	CACertificatePEM    string `json:"caCertificatePem"`
	SerialNumber        string `json:"serialNumber"`
	ExpiresAt           string `json:"expiresAt"`
	IngestURL           string `json:"ingestUrl"`
	PushIntervalSeconds int    `json:"pushIntervalSeconds"`
}

type RenewRequest struct {
	CSRPEM       string `json:"csrPem"`
	AgentVersion string `json:"agentVersion"`
}

type RenewResponse struct {
	CertificatePEM   string `json:"certificatePem"`
	CACertificatePEM string `json:"caCertificatePem"`
	SerialNumber     string `json:"serialNumber"`
	ExpiresAt        string `json:"expiresAt"`
}

type IngestBatch struct {
	AgentVersion string                      `json:"agentVersion"`
	SentAt       time.Time                   `json:"sentAt"`
	Samples      []collector.TelemetrySample `json:"samples"`
}

func FetchCACert(ctx context.Context, apiURL string) ([]byte, error) {
	url := strings.TrimRight(apiURL, "/") + "/agent/ca.crt"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch CA certificate failed: status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

type EnrollOptions struct {
	ConfigPath   string
	APIURL       string
	IngestURL    string
	Token        string
	CAPEM        []byte
	OSInfo       collector.OSInfo
	AgentVersion string
	CertPath     string
	KeyPath      string
	CAPath       string
	BufferPath   string
}

func Enroll(ctx context.Context, opts EnrollOptions) (config.Config, error) {
	keyPEM, csrPEM, err := GenerateKeyAndCSR("serverhub-agent")
	if err != nil {
		return config.Config{}, err
	}

	httpClient := &http.Client{Timeout: 15 * time.Second}
	if len(opts.CAPEM) > 0 {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(opts.CAPEM) {
			httpClient.Transport = &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    pool,
					MinVersion: tls.VersionTLS12,
				},
			}
		}
	}

	enrollBase := strings.TrimRight(opts.IngestURL, "/")
	if enrollBase == "" {
		enrollBase = strings.TrimRight(opts.APIURL, "/")
	}
	payload, err := json.Marshal(EnrollRequest{
		Token:        opts.Token,
		CSRPEM:       string(csrPEM),
		AgentVersion: opts.AgentVersion,
		OS:           &opts.OSInfo,
	})
	if err != nil {
		return config.Config{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, enrollBase+"/agent/enroll", bytes.NewReader(payload))
	if err != nil {
		return config.Config{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return config.Config{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return config.Config{}, fmt.Errorf("enrollment failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var enrolled EnrollResponse
	if err := json.Unmarshal(body, &enrolled); err != nil {
		return config.Config{}, err
	}

	finalIngest := strings.TrimRight(opts.IngestURL, "/")
	if finalIngest == "" {
		finalIngest = strings.TrimRight(enrolled.IngestURL, "/")
	}

	cfg := config.Config{
		ServerID:            enrolled.ServerID,
		TenantID:            enrolled.TenantID,
		APIURL:              strings.TrimRight(opts.APIURL, "/"),
		IngestURL:           finalIngest,
		PushIntervalSeconds: enrolled.PushIntervalSeconds,
		CertPath:            opts.CertPath,
		KeyPath:             opts.KeyPath,
		CAPath:              opts.CAPath,
		BufferPath:          opts.BufferPath,
	}
	cfg.ApplyDefaults()

	if err := WriteFileAtomic(cfg.CAPath, []byte(enrolled.CACertificatePEM), 0o644); err != nil {
		return config.Config{}, err
	}
	if err := WriteFileAtomic(cfg.KeyPath, keyPEM, 0o600); err != nil {
		return config.Config{}, err
	}
	if err := WriteFileAtomic(cfg.CertPath, []byte(enrolled.CertificatePEM), 0o644); err != nil {
		return config.Config{}, err
	}
	if err := config.Save(opts.ConfigPath, cfg); err != nil {
		return config.Config{}, err
	}
	return cfg, nil
}

type AgentClient struct {
	cfg          config.Config
	agentVersion string
	collector    *collector.Collector
	buffer       *RetryBuffer

	mu         sync.RWMutex
	httpClient *http.Client
	certPEM    []byte
}

func NewAgentClient(cfg config.Config, agentVersion string, col *collector.Collector, buf *RetryBuffer) (*AgentClient, error) {
	ac := &AgentClient{
		cfg:          cfg,
		agentVersion: agentVersion,
		collector:    col,
		buffer:       buf,
	}
	if err := ac.reloadTLS(); err != nil {
		return nil, err
	}
	return ac, nil
}

func (a *AgentClient) reloadTLS() error {
	caPEM, err := os.ReadFile(a.cfg.CAPath)
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	certPEM, err := os.ReadFile(a.cfg.CertPath)
	if err != nil {
		return fmt.Errorf("read client cert: %w", err)
	}
	keyPEM, err := os.ReadFile(a.cfg.KeyPath)
	if err != nil {
		return fmt.Errorf("read client key: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("invalid CA PEM")
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("invalid client keypair: %w", err)
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pool,
				Certificates: []tls.Certificate{tlsCert},
				MinVersion:   tls.VersionTLS12,
			},
		},
	}

	a.mu.Lock()
	a.httpClient = client
	a.certPEM = certPEM
	a.mu.Unlock()
	return nil
}

func (a *AgentClient) PushBatch(ctx context.Context, samples []collector.TelemetrySample) error {
	if len(samples) == 0 {
		return nil
	}
	payload, err := json.Marshal(IngestBatch{
		AgentVersion: a.agentVersion,
		SentAt:       time.Now().UTC(),
		Samples:      samples,
	})
	if err != nil {
		return err
	}

	a.mu.RLock()
	hc := a.httpClient
	a.mu.RUnlock()

	url := strings.TrimRight(a.cfg.IngestURL, "/") + "/agent/ingest"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("ingest rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (a *AgentClient) FlushBuffer(ctx context.Context) error {
	for {
		batch := a.buffer.PeekBatch(50)
		if len(batch) == 0 {
			return nil
		}
		if err := a.PushBatch(ctx, batch); err != nil {
			return err
		}
		if err := a.buffer.Ack(len(batch)); err != nil {
			return err
		}
	}
}

func (a *AgentClient) MaybeRenewCertificate(ctx context.Context, now time.Time) (bool, error) {
	a.mu.RLock()
	certPEM := a.certPEM
	hc := a.httpClient
	a.mu.RUnlock()

	needs, err := NeedsRenewal(certPEM, now)
	if err != nil || !needs {
		return false, err
	}

	newKeyPEM, csrPEM, err := GenerateKeyAndCSR("serverhub-agent")
	if err != nil {
		return false, err
	}
	payload, err := json.Marshal(RenewRequest{
		CSRPEM:       string(csrPEM),
		AgentVersion: a.agentVersion,
	})
	if err != nil {
		return false, err
	}

	url := strings.TrimRight(a.cfg.IngestURL, "/") + "/agent/renew"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("renewal failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var renewed RenewResponse
	if err := json.Unmarshal(body, &renewed); err != nil {
		return false, err
	}

	if renewed.CACertificatePEM != "" {
		if err := WriteFileAtomic(a.cfg.CAPath, []byte(renewed.CACertificatePEM), 0o644); err != nil {
			return false, err
		}
	}
	if err := WriteFileAtomic(a.cfg.KeyPath, newKeyPEM, 0o600); err != nil {
		return false, err
	}
	if err := WriteFileAtomic(a.cfg.CertPath, []byte(renewed.CertificatePEM), 0o644); err != nil {
		return false, err
	}
	if err := a.reloadTLS(); err != nil {
		return false, err
	}
	return true, nil
}

func (a *AgentClient) Run(ctx context.Context) error {
	interval := time.Duration(a.cfg.PushIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}

	// Collect warm-up baseline and flush any persisted buffered samples.
	a.tick(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			a.tick(ctx)
		}
	}
}

func (a *AgentClient) tick(ctx context.Context) {
	sample, err := a.collector.Collect(time.Now().UTC())
	if err != nil {
		log.Printf("[agent] collection error: %v", err)
	} else if err := a.buffer.Enqueue(sample); err != nil {
		log.Printf("[agent] buffer enqueue error: %v", err)
	}

	if err := a.FlushBuffer(ctx); err != nil {
		log.Printf("[agent] push error (buffered=%d): %v", a.buffer.Len(), err)
	}

	if renewed, err := a.MaybeRenewCertificate(ctx, time.Now().UTC()); err != nil {
		log.Printf("[agent] certificate renewal check failed: %v", err)
	} else if renewed {
		log.Printf("[agent] client certificate automatically renewed")
	}
}
