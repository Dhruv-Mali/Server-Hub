package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/serverhub/agent/internal/client"
	"github.com/serverhub/agent/internal/collector"
	"github.com/serverhub/agent/internal/config"
)

var Version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "enroll":
		runEnroll(os.Args[2:])
	case "run":
		runAgent(os.Args[2:])
	case "version":
		fmt.Printf("serverhub-agent %s\n", Version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "Usage: serverhub-agent <enroll|run|version> [flags]\n")
}

func runEnroll(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	apiURL := fs.String("api-url", "", "ServerHub API URL (e.g. http://localhost:3001)")
	ingestURL := fs.String("ingest-url", "", "ServerHub mTLS ingest URL (e.g. https://localhost:3443)")
	token := fs.String("token", "", "One-time enrollment token")
	configPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	caFile := fs.String("ca-file", "", "Optional path to CA certificate PEM")
	_ = fs.Parse(args)

	if *token == "" || (*apiURL == "" && *ingestURL == "") {
		log.Fatal("[agent] --token and --api-url (or --ingest-url) are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var caPEM []byte
	if *caFile != "" {
		var err error
		caPEM, err = os.ReadFile(*caFile)
		if err != nil {
			log.Fatalf("[agent] unable to read ca-file: %v", err)
		}
	} else if *apiURL != "" {
		var err error
		caPEM, err = client.FetchCACert(ctx, *apiURL)
		if err != nil {
			log.Printf("[agent] warning: unable to fetch CA cert from %s: %v", *apiURL, err)
		}
	}

	osInfo := collector.ReadOSInfo(collector.DefaultRootPaths())
	cfg, err := client.Enroll(ctx, client.EnrollOptions{
		ConfigPath:   *configPath,
		APIURL:       *apiURL,
		IngestURL:    *ingestURL,
		Token:        *token,
		CAPEM:        caPEM,
		OSInfo:       osInfo,
		AgentVersion: Version,
	})
	if err != nil {
		log.Fatalf("[agent] enrollment failed: %v", err)
	}
	log.Printf("[agent] enrolled server %s (ingest=%s)", cfg.ServerID, cfg.IngestURL)
}

func runAgent(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	_ = fs.Parse(args)

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("[agent] failed to load config %s: %v", *configPath, err)
	}

	buf, err := client.NewRetryBuffer(cfg.BufferPath, 720)
	if err != nil {
		log.Fatalf("[agent] failed to initialize retry buffer: %v", err)
	}
	col := collector.New(collector.DefaultRootPaths(), nil)
	ac, err := client.NewAgentClient(cfg, Version, col, buf)
	if err != nil {
		log.Fatalf("[agent] failed to initialize mTLS client: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	log.Printf("[agent] starting telemetry push loop (interval=%ds, ingest=%s)", cfg.PushIntervalSeconds, cfg.IngestURL)
	if err := ac.Run(ctx); err != nil {
		log.Fatalf("[agent] fatal error: %v", err)
	}
	log.Printf("[agent] stopped cleanly")
}
