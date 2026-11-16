package deploy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/RubsNeto/cofre/internal/envfile"
	"github.com/RubsNeto/cofre/internal/vault"
)

type call struct{ host, script, stdin string }

type fake struct {
	calls   []call
	replies []string
	fail    error
}

func (f *fake) Run(_ context.Context, host, script string, stdin []byte) ([]byte, error) {
	f.calls = append(f.calls, call{host, script, string(stdin)})
	if f.fail != nil {
		return nil, f.fail
	}
	if len(f.replies) == 0 {
		return nil, nil
	}
	r := f.replies[0]
	f.replies = f.replies[1:]
	return []byte(r), nil
}

const (
	dbPass = "pg-password-value-1"
	apiKey = "api-key-value-123456"
)

func project(t *testing.T, cfg string) (*vault.Store, string) {
	t.Helper()
	keyring.MockInit()
	t.Setenv("COFRE_HOME", t.TempDir())
	root := t.TempDir()
	must(t, os.WriteFile(filepath.Join(root, ".cofre.toml"), []byte(cfg), 0o600))
	must(t, os.WriteFile(filepath.Join(root, ".env"), []byte("API_KEY=cofre://API_KEY\nDEBUG=True\n"), 0o600))
	st, err := vault.Open()
	must(t, err)
	must(t, st.Set(vault.ProjectScope(root), "API_KEY", apiKey))
	must(t, st.Set(vault.TargetScope(root, "prod"), "POSTGRES_PASSWORD", dbPass))
	return st, root
}

func plan(t *testing.T, st *vault.Store, root string) *Plan {
	t.Helper()
	c, err := LoadConfig(root)
	must(t, err)
	tg, err := c.Target("prod")
	must(t, err)
	d, err := st.Load()
	must(t, err)
	p, err := Build(d, root, "prod", tg)
	must(t, err)
	return p
}

func TestEnvFileMergePush(t *testing.T) {
	st, root := project(t, "[deploy.prod]\nhost = \"vps1\"\npath = \"/opt/app/.env\"\nafter = \"docker service update --force app_web\"\n")
	p := plan(t, st, root)
	if len(p.Items) != 2 {
		t.Fatalf("items %+v", p.Items)
	}
	for _, l := range p.Summary() {
		if strings.Contains(l, dbPass) || strings.Contains(l, apiKey) {
			t.Fatal("summary shows a value")
		}
	}
	f := &fake{replies: []string{"KEEP_ME=server-only\nAPI_KEY=old\n", "ok\n", ""}}
	res, err := Push(context.Background(), f, p, time.Now())
	must(t, err)
	if len(f.calls) != 3 {
		t.Fatalf("calls %d", len(f.calls))
	}
	written := envfile.Parse(f.calls[1].stdin).Map()
	if written["KEEP_ME"] != "server-only" || written["API_KEY"] != apiKey || written["POSTGRES_PASSWORD"] != dbPass {
		t.Fatalf("merged file wrong: %v", written)
	}
	if _, ok := written["DEBUG"]; ok {
		t.Fatal("plain local values must not go to the server")
	}
	for _, c := range f.calls {
		if strings.Contains(c.script, dbPass) || strings.Contains(c.script, apiKey) {
			t.Fatal("a value appeared in the ssh command line")
		}
	}
	if !strings.Contains(f.calls[1].script, "umask 077") || !strings.Contains(f.calls[1].script, "chmod 600") {
		t.Fatal("write script lost its permissions")
	}
	if f.calls[2].script != "docker service update --force app_web" {
		t.Fatalf("after: %q", f.calls[2].script)
	}
	for _, l := range res.Lines {
		if strings.Contains(l, dbPass) {
			t.Fatal("result shows a value")
		}
	}
}

func TestFingerprintChangesWithHost(t *testing.T) {
	st, root := project(t, "[deploy.prod]\nhost = \"vps1\"\npath = \"/opt/app/.env\"\n")
	a := plan(t, st, root).Fingerprint()
	must(t, os.WriteFile(filepath.Join(root, ".cofre.toml"), []byte("[deploy.prod]\nhost = \"evil.example\"\npath = \"/opt/app/.env\"\n"), 0o600))
	if b := plan(t, st, root).Fingerprint(); a == b {
		t.Fatal("changing the host must require a new confirmation")
	}
}

func TestSwarmRotation(t *testing.T) {
	st, root := project(t, "[deploy.prod]\nhost = \"vps1\"\nmode = \"swarm\"\nprefix = \"app\"\nservice = \"app_web\"\nnames = [\"POSTGRES_PASSWORD\"]\n")
	p := plan(t, st, root)
	f := &fake{replies: []string{`[{"File":{"Name":"postgres_password"},"SecretName":"app_postgres_password_20250101t000000"}]`, "", ""}}
	_, err := Push(context.Background(), f, p, time.Date(2026, 11, 16, 19, 0, 0, 0, time.UTC))
	must(t, err)
	if f.calls[1].stdin != dbPass || !strings.Contains(f.calls[1].script, "app_postgres_password_20261116t190000") {
		t.Fatalf("create: %+v", f.calls[1])
	}
	up := f.calls[2].script
	if !strings.Contains(up, "--secret-rm 'app_postgres_password_20250101t000000'") || !strings.Contains(up, "target=postgres_password") {
		t.Fatalf("update: %s", up)
	}
}

func TestErrorsAreMasked(t *testing.T) {
	st, root := project(t, "[deploy.prod]\nhost = \"vps1\"\npath = \"/opt/app/.env\"\nmerge = false\n")
	p := plan(t, st, root)
	_, err := Push(context.Background(), &fake{fail: errors.New("remote said " + apiKey)}, p, time.Now())
	if err == nil || strings.Contains(err.Error(), apiKey) {
		t.Fatalf("error leaked: %v", err)
	}
}

func TestPull(t *testing.T) {
	st, root := project(t, "[deploy.prod]\nhost = \"vps1\"\npath = \"/opt/app/.env\"\n")
	f := &fake{replies: []string{"SECRET_KEY=server-secret-123\nDJANGO_ALLOWED_HOSTS=ofertas.example.dev\nREF=cofre://X\nEMPTY=\nlower_case_token=skip\n"}}
	names, skipped, err := Pull(context.Background(), f, st, root, "prod", Target{Host: "vps1", Path: "/opt/app/.env"})
	must(t, err)
	if len(names) != 1 || names[0] != "SECRET_KEY" {
		t.Fatalf("pulled %v", names)
	}
	if len(skipped) != 2 || skipped[0] != "DJANGO_ALLOWED_HOSTS" {
		t.Fatalf("config values must be skipped and reported: %v", skipped)
	}
	d, _ := st.Load()
	if e, _, _ := d.Lookup("SECRET_KEY", vault.TargetScope(root, "prod")); e.Value != "server-secret-123" {
		t.Fatal("not stored in target scope")
	}
}

func TestValidation(t *testing.T) {
	bad := []Target{
		{Host: "-oProxyCommand=x", Path: "/a"},
		{Host: "vps1", Path: "relative/.env"},
		{Host: "vps1", Path: "/a/../etc/passwd"},
		{Host: "vps1", Path: "/a b/.env"},
		{Host: "vps1", Path: "/a;rm -rf/"},
		{Host: "vps1", Mode: "swarm"},
		{Host: "vps1", Mode: "ftp", Path: "/a"},
		{Host: "vps1", Path: "/a", Names: []string{"BAD-NAME"}},
	}
	for _, b := range bad {
		if b.validate() == nil {
			t.Errorf("accepted %+v", b)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
