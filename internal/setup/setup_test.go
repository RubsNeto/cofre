package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

const claudeSettings = `{
  "model": "x",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "rtk hook claude && echo <ok>"}]}
    ]
  },
  "permissions": {"allow": ["Bash(ls *)"]},
  "zeta": true
}
`

const codexConfig = `model = "gpt"

[windows]
sandbox = "elevated"

[mcp_servers.other]
command = "x"

[mcp_servers.cofre]
command = "old"

[mcp_servers.cofre.env]
A = "1"

[projects.'c:\users\x']
trust_level = "trusted"
`

func opts(t *testing.T) Options {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(claudeSettings), 0o600)
	os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(codexConfig), 0o600)
	return Options{Home: home, Exe: `C:\Users\Some One\AppData\Local\Programs\cofre\cofre.exe`, SkipCLIs: true}
}

func TestClaudeInstallKeepsUserConfig(t *testing.T) {
	o := opts(t)
	if err := Claude(o, true); err != nil {
		t.Fatal(err)
	}
	if err := Claude(o, true); err != nil { // idempotent
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(o.Home, ".claude", "settings.json"))
	s := string(b)
	if !strings.Contains(s, "rtk hook claude && echo <ok>") {
		t.Fatalf("user hook lost or HTML-escaped:\n%s", s)
	}
	// the fixture writes matcher, then type, then command; that order must survive
	m, ty, c := strings.Index(s, `"matcher": "Bash"`), strings.Index(s, `"type": "command"`), strings.Index(s, "rtk hook claude")
	if !(m >= 0 && m < ty && ty < c) {
		t.Fatalf("someone else's hook group was reordered:\n%s", s)
	}
	if strings.Index(s, `"model"`) > strings.Index(s, `"zeta"`) {
		t.Fatal("key order changed")
	}
	if n := strings.Count(s, "hook pre-tool --agent claude"); n != 1 {
		t.Fatalf("pre-tool hook count %d:\n%s", n, s)
	}
	if !strings.Contains(s, `\"C:/Users/Some One/AppData/Local/Programs/cofre/cofre.exe\" hook session-start`) {
		t.Fatalf("exe not quoted with forward slashes:\n%s", s)
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	allow := v["permissions"].(map[string]any)["allow"].([]any)
	if len(allow) != 3 {
		t.Fatalf("allow %v", allow)
	}
	if err := Claude(o, false); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(o.Home, ".claude", "settings.json"))
	if strings.Contains(string(b), "cofre") || !strings.Contains(string(b), "rtk hook claude") || !strings.Contains(string(b), "Bash(ls *)") {
		t.Fatalf("uninstall wrong:\n%s", b)
	}
	if bks, _ := filepath.Glob(filepath.Join(o.Home, ".claude", "settings.json.cofre-backup-*")); len(bks) == 0 {
		t.Fatal("no backup")
	}
}

func TestCodexInstall(t *testing.T) {
	o := opts(t)
	for i := 0; i < 2; i++ {
		if err := Codex(o, true); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(o.Home, ".codex", "config.toml"))
	var cfg struct {
		MCP map[string]struct {
			Command string
			Args    []string
			EnvVars []string `toml:"env_vars"`
			Env     map[string]string
		} `toml:"mcp_servers"`
		Windows  map[string]string
		Projects map[string]any
	}
	if _, err := toml.Decode(string(b), &cfg); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	c := cfg.MCP["cofre"]
	if c.Command != "C:/Users/Some One/AppData/Local/Programs/cofre/cofre.exe" || c.Args[0] != "mcp" || len(c.Env) != 0 {
		t.Fatalf("cofre block: %+v\n%s", c, b)
	}
	if cfg.MCP["other"].Command != "x" || cfg.Windows["sandbox"] != "elevated" || len(cfg.Projects) != 1 {
		t.Fatalf("other config lost:\n%s", b)
	}
	if strings.Count(string(b), "[mcp_servers.cofre]") != 1 {
		t.Fatalf("duplicated block:\n%s", b)
	}
	h, _ := os.ReadFile(filepath.Join(o.Home, ".codex", "hooks.json"))
	if strings.Count(string(h), "hook post-tool --agent codex") != 1 {
		t.Fatalf("hooks.json:\n%s", h)
	}
	// Codex runs hooks in PowerShell on Windows: a bare quoted path would be a syntax error.
	if runtime.GOOS == "windows" && !strings.Contains(string(h), `"& 'C:/Users/Some One/AppData/Local/Programs/cofre/cofre.exe' hook post-tool --agent codex"`) {
		t.Fatalf("codex hook not PowerShell-callable:\n%s", h)
	}
	if err := Codex(o, false); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(o.Home, ".codex", "config.toml"))
	h, _ = os.ReadFile(filepath.Join(o.Home, ".codex", "hooks.json"))
	if strings.Contains(string(b), "cofre") || strings.Contains(string(h), "cofre") {
		t.Fatalf("uninstall left traces:\n%s\n%s", b, h)
	}
}

func TestRefusesBrokenFiles(t *testing.T) {
	o := opts(t)
	os.WriteFile(filepath.Join(o.Home, ".claude", "settings.json"), []byte("{broken"), 0o600)
	if Claude(o, true) == nil {
		t.Fatal("edited invalid JSON")
	}
	os.WriteFile(filepath.Join(o.Home, ".codex", "config.toml"), []byte("[broken"), 0o600)
	if Codex(o, true) == nil {
		t.Fatal("edited invalid TOML")
	}
}
