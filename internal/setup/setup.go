// Package setup installs cofre into Claude Code and Codex: MCP server, hooks
// and permissions. Every file it edits is backed up first and parsed back after.
package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type Options struct {
	Home     string // user home (tests point it elsewhere)
	Exe      string // installed binary path
	Claude   bool
	Codex    bool
	Out      io.Writer
	SkipCLIs bool // tests: do not call `claude mcp`
}

// hookEvents: event -> (cofre subcommand, matcher per agent).
var hookEvents = []struct {
	event, sub, claudeMatcher, codexMatcher string
}{
	{"SessionStart", "session-start", "startup|resume|clear|compact", "startup|resume|clear"},
	{"PreToolUse", "pre-tool", "Read|Bash|PowerShell", "Bash"},
	{"PostToolUse", "post-tool", "*", "Bash"},
	{"UserPromptSubmit", "prompt", "", ""},
}

var allowTools = []string{"mcp__cofre__request_secret", "mcp__cofre__list_secrets"}

// hookCommand quotes the binary for the shell each agent runs hooks in: Claude Code
// uses Git Bash on Windows; Codex uses PowerShell, where a quoted path followed by
// arguments is a syntax error unless called with `&`.
func hookCommand(exe, sub, agent string) string {
	exe = filepath.ToSlash(exe)
	args := " hook " + sub + " --agent " + agent
	switch {
	case agent == "codex" && runtime.GOOS == "windows":
		return "& '" + strings.ReplaceAll(exe, "'", "''") + "'" + args
	case agent == "codex":
		return "'" + strings.ReplaceAll(exe, "'", `'\''`) + "'" + args
	default:
		return `"` + exe + `"` + args
	}
}

// isOurs recognises a hook entry cofre wrote, whatever path or quoting it used.
var oursRe = regexp.MustCompile(`cofre(\.exe)?["']? hook [a-z-]+ --agent `)

func backup(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	bk := path + ".cofre-backup-" + time.Now().Format("20060102-150405")
	return bk, os.WriteFile(bk, b, 0o600)
}

// writeChecked writes b to path and runs check on what landed; on failure the
// previous content is put back.
func writeChecked(path string, b []byte, check func([]byte) error) error {
	old, oldErr := os.ReadFile(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := check(b); err != nil {
		return fmt.Errorf("conteúdo gerado inválido para %s: %w", path, err)
	}
	tmp := path + ".cofre-tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if got, err := os.ReadFile(path); err != nil || check(got) != nil {
		if oldErr == nil {
			_ = os.WriteFile(path, old, 0o600)
		}
		return fmt.Errorf("falha ao gravar %s; conteúdo anterior restaurado", path)
	}
	return nil
}

func jsonCheck(b []byte) error {
	var v map[string]any
	return json.Unmarshal(b, &v)
}

// mergeHooks removes cofre's old entries from a hooks object and adds the current ones.
func mergeHooks(hooks *obj, exe, agent string, install bool) error {
	for _, h := range hookEvents {
		var groups []json.RawMessage
		if raw, ok := hooks.vals[h.event]; ok {
			if err := json.Unmarshal(raw, &groups); err != nil {
				return fmt.Errorf("hooks.%s: %w", h.event, err)
			}
		}
		var kept []any
		for _, raw := range groups {
			var g map[string]any
			if err := json.Unmarshal(raw, &g); err != nil {
				return fmt.Errorf("hooks.%s: %w", h.event, err)
			}
			inner, _ := g["hooks"].([]any)
			var rest []any
			for _, x := range inner {
				m, _ := x.(map[string]any)
				cmd, _ := m["command"].(string)
				if !oursRe.MatchString(cmd) {
					rest = append(rest, x)
				}
			}
			switch {
			case len(rest) == len(inner):
				kept = append(kept, raw) // someone else's group: kept byte for byte
			case len(rest) > 0:
				g["hooks"] = rest
				kept = append(kept, g)
			}
		}
		if install {
			g := newObj()
			matcher := h.claudeMatcher
			if agent == "codex" {
				matcher = h.codexMatcher
			}
			if matcher != "" {
				_ = g.setValue("matcher", matcher)
			}
			_ = g.setValue("hooks", []any{map[string]any{"type": "command", "command": hookCommand(exe, h.sub, agent), "timeout": 15}})
			kept = append(kept, g)
		}
		if len(kept) == 0 {
			hooks.del(h.event)
			continue
		}
		if err := hooks.setValue(h.event, kept); err != nil {
			return err
		}
	}
	return nil
}

// Claude edits ~/.claude/settings.json (hooks, allow rules) and registers the MCP server.
func Claude(o Options, install bool) error {
	path := filepath.Join(o.Home, ".claude", "settings.json")
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	settings, err := parseObj(raw)
	if err != nil {
		return fmt.Errorf("%s não é JSON válido: %w", path, err)
	}
	hooks, err := settings.child("hooks")
	if err != nil {
		return err
	}
	if err := mergeHooks(hooks, o.Exe, "claude", install); err != nil {
		return err
	}
	if len(hooks.keys) == 0 {
		settings.del("hooks")
	} else {
		b, _ := hooks.MarshalJSON()
		settings.set("hooks", b)
	}
	perms, err := settings.child("permissions")
	if err != nil {
		return err
	}
	var allow []string
	if v, ok := perms.vals["allow"]; ok {
		if err := json.Unmarshal(v, &allow); err != nil {
			return fmt.Errorf("permissions.allow: %w", err)
		}
	}
	allow = withAll(without(allow, allowTools), allowTools, install)
	if len(allow) == 0 {
		perms.del("allow")
	} else if err := perms.setValue("allow", allow); err != nil {
		return err
	}
	if len(perms.keys) == 0 {
		settings.del("permissions")
	} else {
		b, _ := perms.MarshalJSON()
		settings.set("permissions", b)
	}
	out, err := render(settings)
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(out), bytes.TrimSpace(raw)) {
		bk, err := backup(path)
		if err != nil {
			return err
		}
		if err := writeChecked(path, out, jsonCheck); err != nil {
			return err
		}
		note(o, "Claude Code: %s atualizado (backup: %s)", path, orNone(bk))
	}
	if o.SkipCLIs {
		return nil
	}
	if _, err := exec.LookPath("claude"); err != nil {
		note(o, "Claude Code: comando `claude` não encontrado; registre o MCP depois com: claude mcp add --scope user cofre -- %s mcp", o.Exe)
		return nil
	}
	_ = exec.Command("claude", "mcp", "remove", "--scope", "user", "cofre").Run()
	if install {
		if b, err := exec.Command("claude", "mcp", "add", "--scope", "user", "cofre", "--", o.Exe, "mcp").CombinedOutput(); err != nil {
			return fmt.Errorf("claude mcp add: %v: %s", err, strings.TrimSpace(string(b)))
		}
		note(o, "Claude Code: servidor MCP `cofre` registrado (escopo usuário)")
	}
	return nil
}

func without(list, drop []string) []string {
	var out []string
	for _, x := range list {
		if !contains(drop, x) {
			out = append(out, x)
		}
	}
	return out
}

func withAll(list, add []string, install bool) []string {
	if install {
		list = append(list, add...)
	}
	return list
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func orNone(s string) string {
	if s == "" {
		return "não havia arquivo"
	}
	return s
}

func note(o Options, format string, a ...any) {
	if o.Out != nil {
		fmt.Fprintf(o.Out, "  ✓ "+format+"\n", a...)
	}
}

// codexBlockRe matches cofre's MCP tables in config.toml up to the next foreign table.
var tableRe = regexp.MustCompile(`^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$`)

func stripCodexBlock(text string) string {
	var out []string
	skipping := false
	for _, line := range strings.Split(text, "\n") {
		if m := tableRe.FindStringSubmatch(line); m != nil {
			name := strings.ReplaceAll(m[1], `"`, "")
			skipping = name == "mcp_servers.cofre" || strings.HasPrefix(name, "mcp_servers.cofre.")
		}
		if !skipping {
			out = append(out, line)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

func codexBlock(exe string) string {
	q := func(s string) string { return "'" + s + "'" } // TOML literal string: backslashes kept
	return strings.Join([]string{
		"",
		"# cofre: segredos fora do contexto da IA (gerado por `cofre setup`)",
		"[mcp_servers.cofre]",
		"command = " + q(filepath.ToSlash(exe)),
		"args = ['mcp']",
		"env_vars = ['WT_SESSION', 'TMUX', 'TMUX_PANE', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE', 'HOME', 'XDG_CONFIG_HOME', 'DISPLAY', 'WAYLAND_DISPLAY']",
		"startup_timeout_sec = 20",
		"tool_timeout_sec = 1800",
		"",
	}, "\n")
}

func tomlCheck(b []byte) error {
	var v map[string]any
	_, err := toml.Decode(string(b), &v)
	return err
}

// Codex edits ~/.codex/config.toml (MCP server) and ~/.codex/hooks.json.
func Codex(o Options, install bool) error {
	dir := filepath.Join(o.Home, ".codex")
	cfg := filepath.Join(dir, "config.toml")
	raw, err := os.ReadFile(cfg)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if err := tomlCheck(raw); err != nil {
			return fmt.Errorf("%s já é TOML inválido; não vou mexer: %w", cfg, err)
		}
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	text = stripCodexBlock(text)
	text = strings.TrimSuffix(text, "\n# cofre: segredos fora do contexto da IA (gerado por `cofre setup`)\n")
	if install {
		text += codexBlock(o.Exe)
	}
	if strings.TrimSpace(text) != strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n")) {
		bk, err := backup(cfg)
		if err != nil {
			return err
		}
		if err := writeChecked(cfg, []byte(text), tomlCheck); err != nil {
			return err
		}
		note(o, "Codex: %s atualizado (backup: %s)", cfg, orNone(bk))
	}

	hpath := filepath.Join(dir, "hooks.json")
	hraw, err := os.ReadFile(hpath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := parseObj(hraw)
	if err != nil {
		return fmt.Errorf("%s não é JSON válido: %w", hpath, err)
	}
	hooks, err := file.child("hooks")
	if err != nil {
		return err
	}
	if err := mergeHooks(hooks, o.Exe, "codex", install); err != nil {
		return err
	}
	if len(hooks.keys) == 0 {
		file.del("hooks")
	} else {
		b, _ := hooks.MarshalJSON()
		file.set("hooks", b)
	}
	out, err := render(file)
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(out), bytes.TrimSpace(hraw)) {
		bk, err := backup(hpath)
		if err != nil {
			return err
		}
		if len(file.keys) == 0 && len(hraw) == 0 {
			return nil
		}
		if err := writeChecked(hpath, out, jsonCheck); err != nil {
			return err
		}
		note(o, "Codex: %s atualizado (backup: %s)", hpath, orNone(bk))
	}
	if install {
		note(o, "Codex: abra o Codex e aprove os hooks do cofre uma vez em /hooks")
	}
	return nil
}

// InstallDir is where `cofre setup` copies the binary.
func InstallDir(home string) string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			base = filepath.Join(home, "AppData", "Local")
		}
		return filepath.Join(base, "Programs", "cofre")
	}
	return filepath.Join(home, ".local", "bin")
}

// InstallBinary copies the running executable into InstallDir, replacing a
// copy that may be running (Windows lets a running .exe be renamed, not overwritten).
func InstallBinary(home string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	self, _ = filepath.EvalSymlinks(self)
	dir := InstallDir(home)
	name := "cofre"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dst := filepath.Join(dir, name)
	if same(self, dst) {
		return dst, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	old := dst + ".old"
	os.Remove(old)
	if _, err := os.Stat(dst); err == nil {
		if err := os.Rename(dst, old); err != nil {
			return "", fmt.Errorf("não consegui substituir %s (feche o Claude Code e o Codex e tente de novo): %w", dst, err)
		}
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		return "", err
	}
	return dst, nil
}

func same(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}
