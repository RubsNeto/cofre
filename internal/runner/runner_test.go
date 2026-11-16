package runner

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/RubsNeto/cofre/internal/vault"
)

const value = "real-secret-value-0123456789"

func setup(t *testing.T) (*vault.Data, string) {
	t.Helper()
	keyring.MockInit()
	t.Setenv("COFRE_HOME", t.TempDir())
	dir := t.TempDir()
	must(t, os.Mkdir(filepath.Join(dir, ".git"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY=cofre://API_KEY\nPLAIN=hello\n"), 0o600))
	st, err := vault.Open()
	must(t, err)
	must(t, st.Set(vault.ProjectScope(dir), "API_KEY", value))
	d, err := st.Load()
	must(t, err)
	return d, dir
}

// The test binary re-runs itself as the child, so no shell is needed.
func TestMain(m *testing.M) {
	if mode := os.Getenv("COFRE_TEST_CHILD"); mode != "" {
		os.Stdout.WriteString("stdout " + os.Getenv("API_KEY") + "\n")
		os.Stderr.WriteString("stderr " + os.Getenv("API_KEY") + "\n")
		if mode == "fail" {
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestInjectAndMaskBothStreams(t *testing.T) {
	for _, mode := range []string{"ok", "fail"} {
		d, dir := setup(t)
		t.Setenv("COFRE_TEST_CHILD", mode)
		p, err := Prepare(d, dir, "", nil)
		must(t, err)
		if len(p.Injected) != 1 || p.Injected[0] != "API_KEY" {
			t.Fatalf("Injected = %v", p.Injected)
		}
		var out, errb bytes.Buffer
		code, err := Exec(context.Background(), []string{os.Args[0]}, dir, p, nil, &out, &errb)
		must(t, err)
		want := map[string]int{"ok": 0, "fail": 3}[mode]
		if code != want {
			t.Fatalf("%s: exit %d, want %d", mode, code, want)
		}
		all := out.String() + errb.String()
		if strings.Contains(all, value) {
			t.Fatalf("%s: value leaked: %q", mode, all)
		}
		if !strings.Contains(out.String(), "stdout [cofre:API_KEY]") || !strings.Contains(errb.String(), "stderr [cofre:API_KEY]") {
			t.Fatalf("%s: child did not get the value or output was lost: %q / %q", mode, out.String(), errb.String())
		}
	}
}

func TestMissingReference(t *testing.T) {
	d, dir := setup(t)
	must(t, os.WriteFile(filepath.Join(dir, ".env.local"), []byte("OTHER=cofre://NOT_THERE\n"), 0o600))
	_, err := Prepare(d, dir, "", nil)
	var me *MissingError
	if !errors.As(err, &me) || me.Names[0] != "NOT_THERE" {
		t.Fatalf("want MissingError NOT_THERE, got %v", err)
	}
}

func TestExplicitEnvWins(t *testing.T) {
	d, dir := setup(t)
	t.Setenv("API_KEY", "set-by-user-explicitly")
	p, err := Prepare(d, dir, "", nil)
	must(t, err)
	if len(p.Injected) != 0 {
		t.Fatalf("explicit env must win, injected %v", p.Injected)
	}
}

func TestTail(t *testing.T) {
	tl := NewTail(5)
	tl.Write([]byte("abc"))
	tl.Write([]byte("defg"))
	if tl.String() != "cdefg" || !tl.Truncated {
		t.Fatalf("%q %v", tl.String(), tl.Truncated)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
