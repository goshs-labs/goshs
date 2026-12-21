package completion

import (
	"bytes"
	"io"
	"os"
	"testing"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what
// was written to it.
func captureStdout(t *testing.T, fn func() error) ([]byte, error) {
	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	runErr := fn()

	w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read pipe: %v", err)
	}
	return out, runErr
}

func TestPrintEmitsEmbeddedScript(t *testing.T) {
	cases := map[string][]byte{
		"bash": bashScript,
		"fish": fishScript,
		"zsh":  zshScript,
	}
	for shell, want := range cases {
		t.Run(shell, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return Print(shell) })
			if err != nil {
				t.Fatalf("Print(%q) returned error: %v", shell, err)
			}
			if !bytes.Equal(out, want) {
				t.Errorf("Print(%q) stdout = %d bytes, want the embedded script (%d bytes)", shell, len(out), len(want))
			}
		})
	}
}

func TestPrintUnsupportedShell(t *testing.T) {
	out, err := captureStdout(t, func() error { return Print("tcsh") })
	if err == nil {
		t.Fatal("Print(\"tcsh\") = nil error, want an error for an unsupported shell")
	}
	if len(out) != 0 {
		t.Errorf("Print(\"tcsh\") wrote %d bytes to stdout, want nothing", len(out))
	}
}

func TestPrintAutoDetectFromShellEnv(t *testing.T) {
	t.Setenv("SHELL", "/usr/bin/zsh")
	out, err := captureStdout(t, func() error { return Print("") })
	if err != nil {
		t.Fatalf("Print(\"\") with SHELL=zsh returned error: %v", err)
	}
	if !bytes.Equal(out, zshScript) {
		t.Errorf("Print(\"\") with SHELL=zsh stdout = %d bytes, want the zsh script (%d bytes)", len(out), len(zshScript))
	}
}

func TestPrintAutoDetectNoShellEnv(t *testing.T) {
	t.Setenv("SHELL", "")
	_, err := captureStdout(t, func() error { return Print("") })
	if err == nil {
		t.Fatal("Print(\"\") with empty SHELL = nil error, want a detection error")
	}
}
