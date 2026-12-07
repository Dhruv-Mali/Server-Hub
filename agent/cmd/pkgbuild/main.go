package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/goreleaser/nfpm/v2"
	_ "github.com/goreleaser/nfpm/v2/deb"
	_ "github.com/goreleaser/nfpm/v2/rpm"
)

func main() {
	configPath := flag.String("config", "packaging/nfpm.yaml", "Path to nfpm.yaml")
	outDir := flag.String("out", "dist", "Output directory")
	arch := flag.String("arch", "amd64", "Target package architecture")
	flag.Parse()

	cfg, err := nfpm.ParseFile(*configPath)
	if err != nil {
		log.Fatalf("parse nfpm config: %v", err)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatalf("mkdir out: %v", err)
	}

	for _, format := range []string{"deb", "rpm"} {
		info, err := cfg.Get(format)
		if err != nil {
			log.Fatalf("get %s info: %v", format, err)
		}
		info.Arch = *arch
		if err := nfpm.Validate(info); err != nil {
			log.Fatalf("validate %s info: %v", format, err)
		}
		packager, err := nfpm.Get(format)
		if err != nil {
			log.Fatalf("get %s packager: %v", format, err)
		}
		outFile := filepath.Join(*outDir, fmt.Sprintf("serverhub-agent.%s", format))
		f, err := os.Create(outFile)
		if err != nil {
			log.Fatalf("create %s: %v", outFile, err)
		}
		if err := packager.Package(info, f); err != nil {
			_ = f.Close()
			log.Fatalf("package %s: %v", format, err)
		}
		if err := f.Close(); err != nil {
			log.Fatalf("close %s: %v", outFile, err)
		}
		log.Printf("built %s", outFile)
	}
}
