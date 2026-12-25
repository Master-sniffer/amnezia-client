package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestDirectlyMuxHTTP3Integration(t *testing.T) {
	probe, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	direct := filepath.Join(probe, "..", "..", "..", "recipes", "windows-direct")
	staging := t.TempDir()
	modfile := filepath.Join(staging, "directly-http3.mod")
	for _, entry := range []struct{ source, dest string }{
		{"go.mod", modfile}, {"go.sum", filepath.Join(staging, "directly-http3.sum")},
	} {
		data, err := os.ReadFile(filepath.Join(direct, entry.source))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(entry.dest, data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	overlay, err := json.Marshal(struct{ Replace map[string]string }{
		Replace: map[string]string{
			filepath.Join(direct, "directly_mux_http3_test.go"): filepath.Join(probe, "testdata", "directly_mux_http3_test.go"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	overlayFile := filepath.Join(staging, "overlay.json")
	if err := os.WriteFile(overlayFile, overlay, 0600); err != nil {
		t.Fatal(err)
	}

	goBinary := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goBinary += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	run := func(args ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, goBinary, args...)
		command.Dir = direct
		command.Env = append(os.Environ(), "GOWORK=off")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		if len(output) != 0 {
			t.Logf("%s", output)
		}
	}
	const module = "amnezia.local/windows-probes"
	run("mod", "edit", "-modfile="+modfile, "-go=1.27.1", "-require="+module+"@v0.0.0", "-replace="+module+"="+probe)
	run("test", "-mod=mod", "-modfile="+modfile, "-overlay="+overlayFile,
		"-run", "^TestDirectlyMuxHTTP3$", "-timeout=30s", "-count=1", "-v", ".")
}
