package tui

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"goshs.de/goshs/v2/options"
	"goshs.de/goshs/v2/smtpattach"
)

// useExportDir points TUI exports at a fresh temp dir for the test.
func useExportDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig := exportDirFn
	exportDirFn = func() (string, error) { return dir, nil }
	t.Cleanup(func() { exportDirFn = orig })
	return dir
}

// GHSA-87hr-p7g9-523r: exports and saved attachments hold captured hashes,
// cleartext passwords and mails. They used to be written to the working
// directory, which is the default webroot, and were served to every client.
// With the real export dir resolution nothing may land in the working dir.
func TestExportsStayOutOfWorkingDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	webroot := t.TempDir()
	cwd, _ := os.Getwd()
	if err := os.Chdir(webroot); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer os.Chdir(cwd)

	smtpattach.Save("att-ghsa-87hr", "loot.txt", "text/plain", []byte("LOOT"))
	m := newModel(&options.Options{Webroot: webroot}, nil, nil, nil, nil, nil, nil)
	m.addLDAP([]byte(`{"type":"ldap","bindDN":"cn=alice","password":"Alice-Summer2026!"}`))
	m.addSMTP([]byte(`{"type":"smtp","from":"a@b.c","subject":"hi","attachments":[{"id":"att-ghsa-87hr","filename":"loot.txt","contentType":"text/plain","size":4}]}`))

	m.exportAll()
	m.exportPane(paneLDAP)
	m.active = paneSMTP
	m.panes[paneSMTP].sel = 0
	m.saveSMTPAttachments()

	entries, _ := os.ReadDir(webroot)
	for _, e := range entries {
		t.Errorf("export leaked into the working dir (webroot): %s", e.Name())
	}

	exports := filepath.Join(home, ".config", "goshs", "exports")
	for _, rel := range []string{"goshs-all-logs.json", "goshs-ldap-log.json"} {
		fi, err := os.Stat(filepath.Join(exports, rel))
		if err != nil {
			t.Fatalf("expected %s in %s: %v", rel, exports, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", rel, fi.Mode().Perm())
		}
	}
	matches, _ := filepath.Glob(filepath.Join(exports, "goshs-attachments", "*loot.txt"))
	if len(matches) != 1 {
		t.Fatalf("expected the saved attachment under %s, found %v", exports, matches)
	}
	if !strings.Contains(m.flash, "saved 1 attachment") {
		t.Fatalf("unexpected flash: %q", m.flash)
	}
	if fi, _ := os.Stat(exports); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Errorf("export dir mode = %v, want 0700", fi.Mode().Perm())
	}
}
