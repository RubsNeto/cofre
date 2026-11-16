package mcp

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/RubsNeto/cofre/internal/vault"
)

const value = "mcp-secret-value-0123456789"

type client struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Scanner
	id  int
}

func start(t *testing.T) (*client, string) {
	t.Helper()
	keyring.MockInit()
	t.Setenv("COFRE_HOME", t.TempDir())
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, ".git"), 0o700)
	os.WriteFile(filepath.Join(root, ".env"), []byte("API_KEY=cofre://API_KEY\n"), 0o600)
	st, err := vault.Open()
	if err != nil {
		t.Fatal(err)
	}
	st.Set(vault.ProjectScope(root), "API_KEY", value)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { Serve(inR, outW); outW.Close() }()
	t.Cleanup(func() { inW.Close() })
	return &client{t: t, in: inW, out: bufio.NewScanner(outR)}, root
}

func (c *client) req(method string, params any) map[string]any {
	c.id++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	c.in.Write(append(b, '\n'))
	done := make(chan map[string]any, 1)
	go func() {
		for c.out.Scan() {
			var m map[string]any
			json.Unmarshal(c.out.Bytes(), &m)
			done <- m
			return
		}
	}()
	select {
	case m := <-done:
		return m
	case <-time.After(20 * time.Second):
		c.t.Fatal("no reply")
		return nil
	}
}

func resultText(m map[string]any) (string, bool) {
	r, _ := m["result"].(map[string]any)
	content, _ := r["content"].([]any)
	if len(content) == 0 {
		return "", false
	}
	isErr, _ := r["isError"].(bool)
	return content[0].(map[string]any)["text"].(string), isErr
}

func TestHandshakeAndTools(t *testing.T) {
	c, _ := start(t)
	init := c.req("initialize", map[string]any{"protocolVersion": "2025-11-25"})
	if init["result"].(map[string]any)["protocolVersion"] != "2025-11-25" {
		t.Fatalf("%v", init)
	}
	list := c.req("tools/list", nil)
	got := list["result"].(map[string]any)["tools"].([]any)
	if len(got) != 5 {
		t.Fatalf("%d tools", len(got))
	}
}

func TestRunWithSecretsMasks(t *testing.T) {
	c, root := start(t)
	// the test binary is a safe child that prints its environment variable
	t.Setenv("COFRE_MCP_TEST_CHILD", "1")
	cmd := `"` + filepath.ToSlash(os.Args[0]) + `" -test.run=TestChild`
	m := c.req("tools/call", map[string]any{"name": "run_with_secrets", "arguments": map[string]any{"command": cmd, "project_dir": root}})
	txt, isErr := resultText(m)
	if isErr || strings.Contains(txt, value) || !strings.Contains(txt, "[cofre:API_KEY]") {
		t.Fatalf("isErr=%v text=%q", isErr, txt)
	}
}

func TestNormalizeDir(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows paths")
	}
	for in, want := range map[string]string{
		"/c/Users/dev/proj": `C:\Users\dev\proj`,
		"/d":                `D:\`,
		`C:\x\y`:            `C:\x\y`,
		"/cache/x":          `\cache\x`,
	} {
		if got := NormalizeDir(in); got != want {
			t.Errorf("NormalizeDir(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChild(t *testing.T) {
	if os.Getenv("COFRE_MCP_TEST_CHILD") == "" {
		t.Skip("helper")
	}
	os.Stdout.WriteString("child sees " + os.Getenv("API_KEY") + "\n")
}

func TestListNeverShowsValues(t *testing.T) {
	c, root := start(t)
	m := c.req("tools/call", map[string]any{"name": "list_secrets", "arguments": map[string]any{"project_dir": root}})
	txt, _ := resultText(m)
	if strings.Contains(txt, value) || !strings.Contains(txt, "API_KEY") {
		t.Fatalf("%q", txt)
	}
}

func TestBadInputs(t *testing.T) {
	c, root := start(t)
	for _, a := range []map[string]any{
		{"name": "lowercase", "reason": "x", "project_dir": root},
		{"name": "OK", "reason": "x", "project_dir": "relative/path"},
		{"name": "OK", "reason": "x", "project_dir": root, "target": "Prod;rm"},
	} {
		m := c.req("tools/call", map[string]any{"name": "request_secret", "arguments": a})
		if _, isErr := resultText(m); !isErr {
			t.Errorf("accepted %v", a)
		}
	}
	if _, isErr := resultText(c.req("tools/call", map[string]any{"name": "run_with_secrets", "arguments": map[string]any{"command": "echo hi"}})); !isErr {
		t.Error("run_with_secrets without project_dir accepted")
	}
	m := c.req("tools/call", map[string]any{"name": "push_secrets", "arguments": map[string]any{"target": "prod", "project_dir": root}})
	if txt, isErr := resultText(m); !isErr || !strings.Contains(txt, ".cofre.toml") {
		t.Fatalf("push without config: %q", txt)
	}
}
