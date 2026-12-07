package client

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/serverhub/agent/internal/collector"
)

type RetryBuffer struct {
	mu       sync.Mutex
	path     string
	maxItems int
	items    []collector.TelemetrySample
}

func NewRetryBuffer(path string, maxItems int) (*RetryBuffer, error) {
	if maxItems <= 0 {
		maxItems = 720
	}
	rb := &RetryBuffer{
		path:     path,
		maxItems: maxItems,
		items:    make([]collector.TelemetrySample, 0),
	}
	if err := rb.load(); err != nil {
		return nil, err
	}
	return rb, nil
}

func (b *RetryBuffer) load() error {
	if b.path == "" {
		return nil
	}
	f, err := os.Open(b.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var sample collector.TelemetrySample
		if err := json.Unmarshal(line, &sample); err == nil {
			b.items = append(b.items, sample)
		}
	}
	if len(b.items) > b.maxItems {
		b.items = b.items[len(b.items)-b.maxItems:]
	}
	return scanner.Err()
}

func (b *RetryBuffer) persistLocked() error {
	if b.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o755); err != nil {
		return err
	}
	tmp := b.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, item := range b.items {
		line, err := json.Marshal(item)
		if err != nil {
			_ = f.Close()
			return err
		}
		if _, err := w.Write(line); err != nil {
			_ = f.Close()
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, b.path)
}

func (b *RetryBuffer) Enqueue(sample collector.TelemetrySample) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.items = append(b.items, sample)
	if len(b.items) > b.maxItems {
		b.items = b.items[len(b.items)-b.maxItems:]
	}
	return b.persistLocked()
}

func (b *RetryBuffer) PeekBatch(limit int) []collector.TelemetrySample {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit <= 0 || limit > len(b.items) {
		limit = len(b.items)
	}
	out := make([]collector.TelemetrySample, limit)
	copy(out, b.items[:limit])
	return out
}

func (b *RetryBuffer) Ack(count int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if count <= 0 {
		return nil
	}
	if count >= len(b.items) {
		b.items = b.items[:0]
	} else {
		b.items = append([]collector.TelemetrySample(nil), b.items[count:]...)
	}
	return b.persistLocked()
}

func (b *RetryBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.items)
}
