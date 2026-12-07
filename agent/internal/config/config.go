package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const (
	DefaultConfigPath = "/etc/serverhub-agent/config.json"
	DefaultCertPath   = "/etc/serverhub-agent/agent.crt"
	DefaultKeyPath    = "/etc/serverhub-agent/agent.key"
	DefaultCAPath     = "/etc/serverhub-agent/ca.crt"
	DefaultBufferPath = "/var/lib/serverhub-agent/buffer.jsonl"
)

type Config struct {
	ServerID            string `json:"serverId"`
	TenantID            string `json:"tenantId"`
	APIURL              string `json:"apiUrl"`
	IngestURL           string `json:"ingestUrl"`
	PushIntervalSeconds int    `json:"pushIntervalSeconds"`
	CertPath            string `json:"certPath"`
	KeyPath             string `json:"keyPath"`
	CAPath              string `json:"caPath"`
	BufferPath          string `json:"bufferPath"`
}

func (c *Config) ApplyDefaults() {
	if c.PushIntervalSeconds <= 0 {
		c.PushIntervalSeconds = 5
	}
	if c.CertPath == "" {
		c.CertPath = DefaultCertPath
	}
	if c.KeyPath == "" {
		c.KeyPath = DefaultKeyPath
	}
	if c.CAPath == "" {
		c.CAPath = DefaultCAPath
	}
	if c.BufferPath == "" {
		c.BufferPath = DefaultBufferPath
	}
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	cfg.ApplyDefaults()
	return cfg, nil
}

func Save(path string, cfg Config) error {
	cfg.ApplyDefaults()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
