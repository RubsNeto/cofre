// Package runner resolves cofre:// references and runs a command with the real
// values in its environment, masking everything it prints.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RubsNeto/cofre/internal/envfile"
	"github.com/RubsNeto/cofre/internal/mask"
	"github.com/RubsNeto/cofre/internal/vault"
)

// MissingError lists references the vault cannot resolve.
type MissingError struct{ Names []string }

func (e *MissingError) Error() string {
	return "faltam segredos no cofre: " + strings.Join(e.Names, ", ") +
		" (peça com a ferramenta request_secret ou rode `cofre set NOME`)"
}

type Plan struct {
	Env      []string
	Injected []string
	Masker   *mask.Masker
}

// Scopes returns the lookup order for a project folder and optional deploy target.
func Scopes(root, target string) []string {
	s := []string{vault.ProjectScope(root), vault.Global}
	if target != "" {
		s = append([]string{vault.TargetScope(root, target)}, s...)
	}
	return s
}

// Prepare builds the child environment: the current one, plus every variable a
// dotenv file in dir (or extra) sets to a reference, plus env vars that are references.
func Prepare(d *vault.Data, dir, target string, extra []string) (*Plan, error) {
	root := vault.ProjectRoot(dir)
	scopes := Scopes(root, target)
	env := map[string]string{}
	var order []string
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := env[k]; !dup {
			order = append(order, k)
		}
		env[k] = v
	}
	refs := map[string]string{} // var -> secret name
	for _, p := range append(envfile.Discover(dir), extra...) {
		f, err := envfile.Load(p)
		if err != nil {
			return nil, fmt.Errorf("lendo %s: %w", filepath.Base(p), err)
		}
		for k, name := range f.Refs() {
			if cur, set := env[k]; set && cur != "" && !strings.HasPrefix(cur, envfile.RefPrefix) {
				continue // an explicit environment value wins, as dotenv loaders do
			}
			refs[k] = name
		}
	}
	for k, v := range env {
		if name, ok := envfile.Ref(v); ok {
			refs[k] = name
		}
	}
	var missing, injected []string
	for k, name := range refs {
		e, _, ok := d.Lookup(name, scopes...)
		if !ok {
			missing = append(missing, name)
			continue
		}
		if _, had := env[k]; !had {
			order = append(order, k)
		}
		env[k] = e.Value
		injected = append(injected, k)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, &MissingError{Names: dedupe(missing)}
	}
	sort.Strings(injected)
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+env[k])
	}
	return &Plan{Env: out, Injected: injected, Masker: mask.New(d.All())}, nil
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// Exec runs argv with masked stdout/stderr and returns its exit code.
func Exec(ctx context.Context, argv []string, dir string, p *Plan, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(argv) == 0 {
		return 2, errors.New("comando vazio")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = p.Env
	cmd.Stdin = stdin
	ow, ew := p.Masker.Writer(stdout), p.Masker.Writer(stderr)
	cmd.Stdout, cmd.Stderr = ow, ew
	killTree(cmd)
	err := cmd.Run()
	ow.Close()
	ew.Close()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		if ctx.Err() != nil {
			return 124, ctx.Err()
		}
		return ee.ExitCode(), nil
	default:
		return 127, err
	}
}

// killTree makes a cancelled context end the whole process tree; npm and similar
// wrappers otherwise leave the real server running on Windows.
func killTree(cmd *exec.Cmd) {
	if runtime.GOOS != "windows" {
		return
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return nil
	}
	cmd.WaitDelay = 5 * time.Second
}

// Shell returns the argv that runs a command line in the platform's shell.
// On Windows it prefers Git Bash (the shell agents write for), never WSL's bash.
func Shell(command, prefer string) []string {
	if runtime.GOOS != "windows" {
		return []string{"/bin/sh", "-c", command}
	}
	if prefer != "powershell" {
		if b := gitBash(); b != "" {
			return []string{b, "-c", command}
		}
	}
	return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command}
}

func gitBash() string {
	cands := []string{os.Getenv("CLAUDE_CODE_GIT_BASH_PATH")}
	for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramW6432"), `C:\Program Files`, filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs")} {
		if base != "" {
			cands = append(cands, filepath.Join(base, "Git", "bin", "bash.exe"))
		}
	}
	if p, err := exec.LookPath("bash"); err == nil && strings.Contains(strings.ToLower(p), `\git\`) {
		cands = append(cands, p)
	}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// Tail keeps the last n bytes written to it, for returning output to an agent.
type Tail struct {
	n         int
	buf       []byte
	Truncated bool
}

func NewTail(n int) *Tail { return &Tail{n: n} }

func (t *Tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.n {
		t.buf = t.buf[len(t.buf)-t.n:]
		t.Truncated = true
	}
	return len(p), nil
}

func (t *Tail) String() string { return string(t.buf) }
