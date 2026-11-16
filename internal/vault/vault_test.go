package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func setup(t *testing.T) *Store {
	t.Helper()
	keyring.MockInit()
	t.Setenv("COFRE_HOME", t.TempDir())
	s, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSetLookupScopes(t *testing.T) {
	s := setup(t)
	proj := ProjectScope(t.TempDir())
	must(t, s.Set(Global, "OPENAI_API_KEY", "global-value-123"))
	must(t, s.Set(proj, "OPENAI_API_KEY", "project-value-123"))
	must(t, s.Set(proj+"#prod", "DATABASE_URL", "prod-db-url-123"))

	d, err := s.Load()
	must(t, err)
	if e, sc, _ := d.Lookup("OPENAI_API_KEY", proj, Global); e.Value != "project-value-123" || sc != proj {
		t.Fatalf("project scope must win, got %q from %q", e.Value, sc)
	}
	if e, _, _ := d.Lookup("OPENAI_API_KEY", "project:other", Global); e.Value != "global-value-123" {
		t.Fatalf("global fallback failed: %q", e.Value)
	}
	if _, _, ok := d.Lookup("DATABASE_URL", proj, Global); ok {
		t.Fatal("target value leaked into project scope")
	}
	if got := len(d.All()); got != 3 {
		t.Fatalf("All() = %d secrets, want 3", got)
	}
	if n := d.Names(proj, Global); len(n) != 1 || n[0] != "OPENAI_API_KEY" {
		t.Fatalf("Names = %v", n)
	}
}

func TestFileIsEncrypted(t *testing.T) {
	s := setup(t)
	must(t, s.Set(Global, "TOKEN", "plaintext-must-not-appear"))
	b, err := os.ReadFile(s.file())
	must(t, err)
	if bytes.Contains(b, []byte("plaintext-must-not-appear")) || bytes.Contains(b, []byte("TOKEN")) {
		t.Fatal("vault file holds plaintext")
	}
}

func TestTamperDetected(t *testing.T) {
	s := setup(t)
	must(t, s.Set(Global, "TOKEN", "some-value-12345"))
	b, _ := os.ReadFile(s.file())
	b[len(b)-1] ^= 1
	must(t, os.WriteFile(s.file(), b, 0o600))
	if _, err := s.Load(); err != ErrCorrupt {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

func TestLostKeyRefusesToOverwrite(t *testing.T) {
	s := setup(t)
	must(t, s.Set(Global, "TOKEN", "some-value-12345"))
	must(t, keyring.Delete(keyringService, keyringUser))
	if _, err := Open(); err != ErrLostKey {
		t.Fatalf("want ErrLostKey, got %v", err)
	}
}

func TestOtherUserGetsNoKeyNotLostKey(t *testing.T) {
	s := setup(t)
	must(t, s.Set(Global, "TOKEN", "some-value-12345"))
	must(t, os.WriteFile(filepath.Join(s.dir, "owner"), []byte("someone-else"), 0o600))
	if _, err := Open(); err != ErrNoKey {
		t.Fatalf("a sandbox user must get ErrNoKey, got %v", err)
	}
}

func TestBackupRestore(t *testing.T) {
	s := setup(t)
	must(t, s.Set(Global, "TOKEN", "backup-value-12345"))
	path := filepath.Join(t.TempDir(), "b.cofre")
	must(t, s.Backup(path, "uma senha comprida"))
	if _, err := Restore(path, "senha errada aqui"); err != ErrBadPassphrase {
		t.Fatalf("want ErrBadPassphrase, got %v", err)
	}
	must(t, keyring.Delete(keyringService, keyringUser))
	n, err := Restore(path, "uma senha comprida")
	must(t, err)
	if n != 1 {
		t.Fatalf("restored %d", n)
	}
	s2, err := Open()
	must(t, err)
	d, _ := s2.Load()
	if e, _, _ := d.Lookup("TOKEN", Global); e.Value != "backup-value-12345" {
		t.Fatal("restore lost the value")
	}
}

func TestValidation(t *testing.T) {
	s := setup(t)
	for _, bad := range []string{"lower", "1ABC", "A-B", "", strings.Repeat("A", 200)} {
		if s.Set(Global, bad, "x") == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	if s.Set(Global, "OK", "") == nil {
		t.Error("empty value accepted")
	}
}

func TestProjectRootAndLabel(t *testing.T) {
	root := t.TempDir()
	must(t, os.Mkdir(filepath.Join(root, ".git"), 0o700))
	sub := filepath.Join(root, "a", "b")
	must(t, os.MkdirAll(sub, 0o700))
	if got := ProjectRoot(sub); got != root {
		t.Fatalf("ProjectRoot = %q, want %q", got, root)
	}
	if l := ScopeLabel(TargetScope(root, "prod")); l != filepath.Base(root)+" (prod)" {
		t.Fatalf("label %q", l)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
