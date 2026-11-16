package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/RubsNeto/cofre/internal/vault"
)

const value = "hook-secret-value-0123456789"

func setup(t *testing.T) {
	t.Helper()
	keyring.MockInit()
	t.Setenv("COFRE_HOME", t.TempDir())
	st, err := vault.Open()
	if err != nil {
		t.Fatal(err)
	}
	st.Set(vault.Global, "API_KEY", value)
}

func run(t *testing.T, event, agent string, in any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(in)
	var out bytes.Buffer
	Run(event, agent, bytes.NewReader(b), &out)
	if out.Len() == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatalf("bad hook output %q", out.String())
	}
	return m
}

func TestPostToolClaudeKeepsShape(t *testing.T) {
	setup(t)
	resp := map[string]any{"stdout": "key " + value, "stderr": "", "interrupted": false, "isImage": false}
	m := run(t, "post-tool", "claude", map[string]any{"tool_name": "Bash", "tool_response": resp})
	out := m["hookSpecificOutput"].(map[string]any)["updatedToolOutput"].(map[string]any)
	if out["stdout"] != "key [cofre:API_KEY]" || out["interrupted"] != false {
		t.Fatalf("%v", out)
	}
}

func TestPostToolCodexBlocks(t *testing.T) {
	setup(t)
	m := run(t, "post-tool", "codex", map[string]any{"tool_name": "Bash", "tool_response": "key " + value + "\n"})
	if m["decision"] != "block" || strings.Contains(m["reason"].(string), value) || !strings.Contains(m["reason"].(string), "[cofre:API_KEY]") {
		t.Fatalf("%v", m)
	}
}

func TestPostToolCleanOutputUntouched(t *testing.T) {
	setup(t)
	if m := run(t, "post-tool", "claude", map[string]any{"tool_name": "Bash", "tool_response": map[string]any{"stdout": "nothing here"}}); m != nil {
		t.Fatalf("rewrote clean output: %v", m)
	}
}

func TestPreToolDeniesDumps(t *testing.T) {
	setup(t)
	deny := []string{"cat .env", "printenv", "env | grep KEY", "ssh vps1 'cat /opt/app/.env'", "docker inspect app", "Get-Content .env.production", "gci env:"}
	allow := []string{"cofre mask -- cat .env", "cofre run -- npm test", "npm run dev", "cat README.md", "git diff", "envsubst < a > b", "python manage.py migrate",
		"C:/Users/x/AppData/Local/Programs/cofre/cofre.exe mask -- type .env.leak", `& 'C:/Users/Some One/cofre.exe' mask -- ssh vps1 cat /opt/app/.env`, "rtk cofre run -- printenv"}
	for _, c := range deny {
		if run(t, "pre-tool", "claude", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": c}}) == nil {
			t.Errorf("allowed %q", c)
		}
	}
	for _, c := range allow {
		if m := run(t, "pre-tool", "claude", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": c}}); m != nil {
			t.Errorf("denied %q", c)
		}
	}
}

func TestPreToolReadEnv(t *testing.T) {
	setup(t)
	dir := t.TempDir()
	plain := filepath.Join(dir, ".env")
	refs := filepath.Join(dir, ".env.local")
	example := filepath.Join(dir, ".env.example")
	os.WriteFile(plain, []byte("API_KEY=real-value-123\n"), 0o600)
	os.WriteFile(refs, []byte("API_KEY=cofre://API_KEY\nDEBUG=True\n"), 0o600)
	os.WriteFile(example, []byte("API_KEY=your-key-here\n"), 0o600)
	if run(t, "pre-tool", "claude", map[string]any{"tool_name": "Read", "tool_input": map[string]any{"file_path": plain}}) == nil {
		t.Error("plaintext .env readable")
	}
	for _, p := range []string{refs, example} {
		if run(t, "pre-tool", "claude", map[string]any{"tool_name": "Read", "tool_input": map[string]any{"file_path": p}}) != nil {
			t.Errorf("%s denied", p)
		}
	}
}

func TestPromptBlocksPastedKey(t *testing.T) {
	setup(t)
	if run(t, "prompt", "claude", map[string]any{"prompt": "minha key é sk-proj-abcdefghijklmnopqrstuvwxyz0123"}) == nil {
		t.Error("pasted key passed")
	}
	if run(t, "prompt", "claude", map[string]any{"prompt": "usa a " + value}) == nil {
		t.Error("known value passed")
	}
	if run(t, "prompt", "claude", map[string]any{"prompt": "configure a API do GPT"}) != nil {
		t.Error("normal prompt blocked")
	}
}

func TestSessionStartAndFailOpen(t *testing.T) {
	setup(t)
	var out bytes.Buffer
	Run("session-start", "codex", strings.NewReader(""), &out)
	if !strings.Contains(out.String(), "request_secret") || !strings.Contains(out.String(), "does not work inside your sandbox") {
		t.Fatal("codex instructions missing the sandbox rule")
	}
	out.Reset()
	Run("session-start", "claude", strings.NewReader(""), &out)
	if !strings.Contains(out.String(), "cofre run ") || strings.Contains(out.String(), "inside your sandbox") {
		t.Fatal("claude instructions wrong")
	}
	if m := run(t, "pre-tool", "codex", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "printenv"}}); !strings.Contains(m["hookSpecificOutput"].(map[string]any)["permissionDecisionReason"].(string), "run_with_secrets") {
		t.Fatal("codex denial must point to run_with_secrets")
	}
	out.Reset()
	out.Reset()
	Run("post-tool", "claude", strings.NewReader("not json"), &out)
	if out.Len() != 0 {
		t.Fatal("must fail open silently")
	}
}
