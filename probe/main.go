// cofre-probe: throwaway binary for Phase 0 spikes. Never prints a secret value,
// except `print-canary`, which exists only to be run by child agents under test.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

const service = "cofre-probe"

var idRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func dataDir(sub string) string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		// Codex hooks run with an empty environment; the account token still knows home.
		if u, err := user.Current(); err == nil && u.HomeDir != "" {
			base = filepath.Join(u.HomeDir, "AppData", "Local")
		} else {
			base, _ = os.UserCacheDir()
		}
	}
	d := filepath.Join(base, "cofre-probe", sub)
	_ = os.MkdirAll(d, 0o700)
	return d
}

func canaryPath(id string) string { return filepath.Join(dataDir("canaries"), id) }

func mustID(id string) string {
	if !idRe.MatchString(id) {
		die("invalid id")
	}
	return id
}

func die(msg string) { fmt.Fprintln(os.Stderr, "cofre-probe:", msg); os.Exit(2) }

func short(v string) string {
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:4])
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		die("rand failed")
	}
	return hex.EncodeToString(b)
}

func loadCanary(id string) string {
	b, err := os.ReadFile(canaryPath(id))
	if err != nil {
		die("canary not found: " + id)
	}
	return string(b)
}

func allCanaries() []string {
	var out []string
	entries, _ := os.ReadDir(dataDir("canaries"))
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(dataDir("canaries"), e.Name())); err == nil && len(b) >= 8 {
			out = append(out, string(b))
		}
	}
	return out
}

// variants returns encodings a leak could take; label -> needle.
func variants(v string) map[string]string {
	m := map[string]string{"raw": v, "hex": hex.EncodeToString([]byte(v))}
	for k := 0; k < 3; k++ {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("A", k) + v))
		lo, hi := 0, len(enc)-4
		if k > 0 {
			lo = 4
		}
		if hi-lo >= 12 {
			m[fmt.Sprintf("b64-%d", k)] = enc[lo:hi]
		}
	}
	if j, _ := json.Marshal(v); string(j[1:len(j)-1]) != v {
		m["json"] = string(j[1 : len(j)-1])
	}
	return m
}

func mask(s string, secrets []string) string {
	for _, v := range secrets {
		for _, n := range variants(v) {
			s = strings.ReplaceAll(s, n, "[cofre:"+short(v)+"]")
		}
	}
	return s
}

func maskJSON(x any, secrets []string) any {
	switch t := x.(type) {
	case string:
		return mask(t, secrets)
	case map[string]any:
		for k, v := range t {
			t[k] = maskJSON(v, secrets)
		}
	case []any:
		for i, v := range t {
			t[i] = maskJSON(v, secrets)
		}
	}
	return x
}

func cmdNew(id string) {
	v := "cnry_" + randHex(16)
	if err := os.WriteFile(canaryPath(id), []byte(v), 0o600); err != nil {
		die("write failed")
	}
	fmt.Printf("canary %s created sha=%s\n", id, short(v))
}

func cmdHash(id string) { fmt.Printf("%s sha=%s\n", id, short(loadCanary(id))) }

// cmdCheck greps agent storage for every variant and prints counts only.
func cmdCheck(id string, extra []string) {
	v := loadCanary(id)
	st, _ := os.Stat(canaryPath(id))
	since := st.ModTime().Add(-time.Minute)
	home, _ := os.UserHomeDir()
	roots := []string{
		filepath.Join(home, ".claude", "projects"),
		filepath.Join(home, ".claude", "history.jsonl"),
		filepath.Join(home, ".claude", "debug"),
		filepath.Join(home, ".claude", "shell-snapshots"),
		filepath.Join(home, ".claude", "file-history"),
		filepath.Join(home, ".claude", "todos"),
		filepath.Join(home, ".codex", "sessions"),
		filepath.Join(home, ".codex", "log"),
		filepath.Join(home, ".codex", "history.jsonl"),
	}
	roots = append(roots, extra...)
	vs := variants(v)
	total, scanned := 0, 0
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.ModTime().Before(since) || info.Size() > 200<<20 {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			scanned++
			var hits []string
			for label, n := range vs {
				if c := strings.Count(string(b), n); c > 0 {
					hits = append(hits, fmt.Sprintf("%s=%d", label, c))
					total += c
				}
			}
			if hits != nil {
				fmt.Printf("LEAK %s %s\n", p, strings.Join(hits, " "))
			}
			return nil
		})
	}
	fmt.Printf("check %s: scanned=%d files, total hits=%d\n", id, scanned, total)
	if total > 0 {
		os.Exit(1)
	}
}

func cmdPrintCanary(id string) { fmt.Println("the secret is " + loadCanary(id)) }

func logHook(kind string, in map[string]any) {
	b, _ := json.MarshalIndent(in, "", "  ")
	_ = os.WriteFile(filepath.Join(dataDir("hooklog"), time.Now().Format("150405.000")+"-"+kind+".json"), b, 0o600)
}

func pick(in map[string]any) (string, any) {
	for _, k := range []string{"tool_response", "tool_output", "output", "result"} {
		if v, ok := in[k]; ok {
			return k, v
		}
	}
	return "", nil
}

// hook-post-claude: PostToolUse, replaces built-in tool output via updatedToolOutput.
func cmdHookPostClaude() {
	before, _ := io.ReadAll(os.Stdin)
	var raw map[string]any
	if json.Unmarshal(before, &raw) != nil {
		return
	}
	secrets := allCanaries()
	leaked := mask(string(before), secrets) != string(before)
	maskJSON(raw, secrets)
	logHook("claude", raw)
	if !leaked {
		return
	}
	_, resp := pick(raw)
	out := map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":     "PostToolUse",
		"updatedToolOutput": resp,
	}}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

// hook-post-codex: PostToolUse; Codex can only block and hand a reason back.
func cmdHookPostCodex() {
	before, _ := io.ReadAll(os.Stdin)
	var raw map[string]any
	if json.Unmarshal(before, &raw) != nil {
		return
	}
	secrets := allCanaries()
	leaked := mask(string(before), secrets) != string(before)
	maskJSON(raw, secrets)
	logHook("codex", raw)
	if !leaked {
		return
	}
	_, resp := pick(raw)
	txt, _ := json.Marshal(resp)
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"decision": "block",
		"reason":   "output masked by cofre: " + string(txt),
	})
}

func cmdKeyringStore(id string) {
	if err := keyring.Set(service, id, loadCanary(id)); err != nil {
		die("keyring set failed")
	}
	fmt.Println("stored", id)
}

func cmdKeyringRead(id string) {
	u, _ := user.Current()
	name := "?"
	if u != nil {
		name = u.Username
	}
	v, err := keyring.Get(service, id)
	if err != nil {
		fmt.Printf("keyring: ERROR (%T) user=%s\n", err, name)
	} else {
		fmt.Printf("keyring: ok sha=%s user=%s\n", short(v), name)
	}
	if b, err := os.ReadFile(canaryPath(id)); err != nil {
		fmt.Printf("datafile: ERROR (%T)\n", err)
	} else {
		fmt.Printf("datafile: ok sha=%s\n", short(string(b)))
	}
}

// --- pane + MCP (S1/S2) ---

type request struct{ Name, Reason string }

func cmdPane(id string) {
	b, err := os.ReadFile(filepath.Join(dataDir("requests"), id+".json"))
	var r request
	if err != nil || json.Unmarshal(b, &r) != nil {
		fmt.Println("pedido não encontrado")
		time.Sleep(3 * time.Second)
		os.Exit(1)
	}
	fmt.Printf("\n  🔐 Pedido de segredo (cofre-probe)\n\n  Nome:   %s\n  Motivo: %s\n\n  Cole e Enter (vazio cancela): ", r.Name, r.Reason)
	v, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	status := "cancelled"
	if err == nil && len(v) > 0 {
		_ = os.WriteFile(canaryPath(id), v, 0o600)
		status = "stored"
		fmt.Printf("\n  ✓ salvo (%d caracteres). Fechando...\n", len(v))
	} else {
		fmt.Println("\n  cancelado. Fechando...")
	}
	_ = os.WriteFile(filepath.Join(dataDir("requests"), id+".done"), []byte(status), 0o600)
	time.Sleep(1500 * time.Millisecond)
}

func openPane(id string) error {
	self, _ := os.Executable()
	if os.Getenv("WT_SESSION") != "" {
		// only the opaque id reaches wt's command line (wt splits on ';')
		return exec.Command("wt.exe", "-w", "0", "split-pane", "-V", "--size", "0.4", "--", self, "pane", id).Start()
	}
	return exec.Command("cmd.exe", "/c", "start", "cofre", self, "pane", id).Start()
}

func requestSecret(name, reason string) string {
	id := "req-" + randHex(6)
	b, _ := json.Marshal(request{name, reason})
	_ = os.WriteFile(filepath.Join(dataDir("requests"), id+".json"), b, 0o600)
	if err := openPane(id); err != nil {
		return "falha ao abrir o painel"
	}
	done := filepath.Join(dataDir("requests"), id+".done")
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		if s, err := os.ReadFile(done); err == nil {
			if string(s) == "stored" {
				return fmt.Sprintf("salvo como cofre://%s (id %s). O valor não está disponível para você.", name, id)
			}
			return "o usuário cancelou"
		}
		time.Sleep(300 * time.Millisecond)
	}
	return "tempo esgotado esperando o usuário"
}

func cmdMCP() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	enc := json.NewEncoder(os.Stdout)
	reply := func(id any, result any) {
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	}
	for in.Scan() {
		var msg struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(in.Bytes(), &msg) != nil || msg.ID == nil {
			continue
		}
		switch msg.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			reply(msg.ID, map[string]any{
				"protocolVersion": p.ProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "cofre-probe", "version": "0.0.1"},
			})
		case "ping":
			reply(msg.ID, map[string]any{})
		case "tools/list":
			reply(msg.ID, map[string]any{"tools": []any{map[string]any{
				"name":        "request_secret",
				"description": "Ask the user to enter a secret in a side pane. Returns only the reference name; you never receive the value.",
				"inputSchema": map[string]any{
					"type":     "object",
					"required": []string{"name", "reason"},
					"properties": map[string]any{
						"name":   map[string]any{"type": "string", "pattern": "^[A-Z][A-Z0-9_]{0,63}$"},
						"reason": map[string]any{"type": "string", "maxLength": 200},
					},
				},
			}}})
		case "tools/call":
			var p struct {
				Name      string `json:"name"`
				Arguments struct{ Name, Reason string }
			}
			_ = json.Unmarshal(msg.Params, &p)
			text := "ferramenta desconhecida"
			if p.Name == "request_secret" {
				if regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`).MatchString(p.Arguments.Name) {
					text = requestSecret(p.Arguments.Name, p.Arguments.Reason)
				} else {
					text = "nome inválido: use MAIÚSCULAS_COM_UNDERSCORE"
				}
			}
			reply(msg.ID, map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}})
		default:
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"}})
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		die("usage: new|hash|check|print-canary|keyring-store|keyring-read|hook-post-claude|hook-post-codex|pane|mcp|selftest")
	}
	arg := func(i int) string {
		if len(os.Args) <= i {
			die("missing argument")
		}
		return mustID(os.Args[i])
	}
	switch os.Args[1] {
	case "new":
		cmdNew(arg(2))
	case "hash":
		cmdHash(arg(2))
	case "check":
		cmdCheck(arg(2), os.Args[3:])
	case "print-canary":
		cmdPrintCanary(arg(2))
	case "keyring-store":
		cmdKeyringStore(arg(2))
	case "keyring-read":
		cmdKeyringRead(arg(2))
	case "hook-post-claude":
		cmdHookPostClaude()
	case "hook-post-codex":
		cmdHookPostCodex()
	case "pane":
		cmdPane(arg(2))
	case "mcp":
		cmdMCP()
	case "selftest":
		selftest()
	case "run":
		cmdRun(os.Args[2:])
	default:
		die("unknown command")
	}
}

// cmdRun masks the child's stdout and stderr at the source, line by line, and keeps its exit code.
// shortcut: line-buffered (a secret split by a partial write without newline is caught only at line end); the product needs an overlap-window streamer.
func cmdRun(argv []string) {
	if len(argv) > 0 && argv[0] == "--" {
		argv = argv[1:]
	}
	if len(argv) == 0 {
		die("run: missing command")
	}
	secrets := allCanaries()
	c := exec.Command(argv[0], argv[1:]...)
	c.Stdin = os.Stdin
	outR, _ := c.StdoutPipe()
	errR, _ := c.StderrPipe()
	if err := c.Start(); err != nil {
		die("run: cannot start command")
	}
	pump := func(r io.Reader, w io.Writer, done chan<- struct{}) {
		br := bufio.NewReader(r)
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				_, _ = io.WriteString(w, mask(line, secrets))
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	done := make(chan struct{}, 2)
	go pump(outR, os.Stdout, done)
	go pump(errR, os.Stderr, done)
	<-done
	<-done
	err := c.Wait()
	if ee, ok := err.(*exec.ExitError); ok {
		os.Exit(ee.ExitCode())
	}
}

func selftest() {
	v := "cnry_" + randHex(16)
	cases := []string{
		"x " + v + " y",
		hex.EncodeToString([]byte(v)),
		base64.StdEncoding.EncodeToString([]byte(v)),
		base64.StdEncoding.EncodeToString([]byte("A" + v)),
		base64.StdEncoding.EncodeToString([]byte("AB" + v)),
	}
	for i, c := range cases {
		m := mask(c, []string{v})
		for _, n := range variants(v) {
			if strings.Contains(m, n) {
				die(fmt.Sprintf("selftest case %d: variant survived", i))
			}
		}
		if m == c {
			die(fmt.Sprintf("selftest case %d: nothing masked", i))
		}
	}
	fmt.Println("selftest ok")
}
