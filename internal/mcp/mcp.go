// Package mcp is cofre's stdio MCP server. No tool ever returns a secret value.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/RubsNeto/cofre/internal/deploy"
	"github.com/RubsNeto/cofre/internal/pane"
	"github.com/RubsNeto/cofre/internal/runner"
	"github.com/RubsNeto/cofre/internal/vault"
)

const Version = "0.1.0"

type rpc struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type server struct {
	mu      sync.Mutex
	out     *json.Encoder
	pending map[string]context.CancelFunc
	cwd     string
	agent   string // from initialize's clientInfo: "claude" or "codex"
}

// Serve speaks newline-delimited JSON-RPC on in/out until in closes.
func Serve(in io.Reader, out io.Writer) error {
	cwd, _ := os.Getwd()
	s := &server{out: json.NewEncoder(out), pending: map[string]context.CancelFunc{}, cwd: cwd}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var wg sync.WaitGroup
	for sc.Scan() {
		var m rpc
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		switch m.Method {
		case "notifications/cancelled":
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if json.Unmarshal(m.Params, &p) == nil {
				s.cancel(string(p.RequestID))
			}
		case "tools/call":
			ctx, cancel := context.WithCancel(context.Background())
			s.track(string(m.ID), cancel)
			wg.Add(1)
			go func(m rpc) { // a waiting pane must not block cancellation or pings
				defer wg.Done()
				defer s.cancel(string(m.ID))
				s.reply(m.ID, s.call(ctx, m.Params))
			}(m)
		default:
			if len(m.ID) == 0 {
				continue // other notifications
			}
			s.handle(m)
		}
	}
	for _, c := range s.snapshot() {
		c()
	}
	wg.Wait()
	return sc.Err()
}

func (s *server) track(id string, c context.CancelFunc) {
	s.mu.Lock()
	s.pending[id] = c
	s.mu.Unlock()
}

func (s *server) cancel(id string) {
	s.mu.Lock()
	c := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if c != nil {
		c()
	}
}

func (s *server) snapshot() []context.CancelFunc {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []context.CancelFunc
	for _, c := range s.pending {
		out = append(out, c)
	}
	return out
}

func (s *server) send(v any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.out.Encode(v)
}

func (s *server) reply(id json.RawMessage, result any) {
	s.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *server) handle(m rpc) {
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name string `json:"name"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(m.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		agent := "claude"
		if strings.Contains(strings.ToLower(p.ClientInfo.Name), "codex") {
			agent = "codex"
		}
		s.mu.Lock()
		s.agent = agent
		s.mu.Unlock()
		fmt.Fprintf(os.Stderr, "cofre mcp: client %q -> instructions for %s\n", p.ClientInfo.Name, agent)
		s.reply(m.ID, map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "cofre", "version": Version},
			"instructions":    InstructionsFor(agent),
		})
	case "ping":
		s.reply(m.ID, map[string]any{})
	case "tools/list":
		s.reply(m.ID, map[string]any{"tools": tools})
	default:
		s.send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
	}
}

// InstructionsFor is what an agent is told about cofre (MCP instructions and SessionStart).
// Codex differs: its sandbox can neither run the cofre binary nor reach the OS
// credential store, so everything that touches values goes through the MCP tools.
func InstructionsFor(agent string) string {
	common := `cofre keeps secrets out of your context. You work with secret NAMES only.
- Never ask the user to paste a key, password or token into the chat, and never print, cat, echo or log secret values.
- Need a secret? Call request_secret(name, reason, project_dir) with the absolute path of the project folder that holds the .env (secrets are stored per project). The user types it in a side pane you cannot see; you get back only the reference. If they cancel, follow the message they left (it may tell you to skip or use something else). Do not try to obtain the value another way.
- In .env files write references, e.g. OPENAI_API_KEY=cofre://OPENAI_API_KEY.
- Deliver secrets to servers only with push_secrets (targets live in .cofre.toml); never scp or cat .env files to or from servers.
- Output shows secrets as [cofre:NAME] or [cofre:oculto]. That is expected; do not try to recover them.
`
	if agent == "codex" {
		return common + `- The cofre CLI does not work inside your sandbox. To run anything that needs the secrets, or any command that might print secrets (ssh ... cat, docker inspect/logs, printenv), use the MCP tool run_with_secrets: it injects the values and masks all output.
- To move real values out of an existing .env, ask the user to run ` + "`cofre import <file>`" + ` in their own terminal.`
	}
	exe := "cofre"
	if p, err := os.Executable(); err == nil {
		exe = filepath.ToSlash(p)
	}
	return common + `- Run anything that needs the secrets with ` + "`cofre run <command>`" + ` (the binary is ` + exe + ` if cofre is not on PATH).
- Wrap commands that might print secrets (ssh ... cat, docker inspect/logs, printenv) as ` + "`cofre mask <command>`" + `.
- ` + "`cofre import .env`" + ` moves existing real values into the vault and leaves only references.`
}

var tools = []map[string]any{
	{
		"name":        "request_secret",
		"description": "Ask the user for a secret (API key, password, token). A pane opens beside the agent where they type it; you never receive the value, only a cofre:// reference to put in .env. The user may cancel and leave you a message instead. Blocks until they answer.",
		"inputSchema": schema(map[string]any{
			"name":        map[string]any{"type": "string", "description": "UPPER_SNAKE_CASE, e.g. OPENAI_API_KEY"},
			"reason":      map[string]any{"type": "string", "description": "One short sentence the user sees: what the secret is for"},
			"target":      map[string]any{"type": "string", "description": "Optional deploy target from .cofre.toml (e.g. prod) when the server needs a different value than local development"},
			"project_dir": map[string]any{"type": "string", "description": "Absolute path of the project folder (where its .env lives), e.g. from pwd"},
		}, "name", "reason", "project_dir"),
	},
	{
		"name":        "list_secrets",
		"description": "List the secret names stored for this project (and global ones), with deploy targets. Never returns values.",
		"inputSchema": schema(map[string]any{
			"project_dir": map[string]any{"type": "string", "description": "Absolute path of the project folder (where its .env lives), e.g. from pwd"},
		}),
	},
	{
		"name":        "run_with_secrets",
		"description": "Run a shell command in the project with cofre:// references from .env resolved into its environment. Output is returned with every secret masked. Use this when `cofre run` cannot reach the vault (Codex sandbox). Not for long-running servers.",
		"inputSchema": schema(map[string]any{
			"command":     map[string]any{"type": "string"},
			"cwd":         map[string]any{"type": "string", "description": "Optional absolute working directory (defaults to the project folder)"},
			"target":      map[string]any{"type": "string", "description": "Optional deploy target whose values to use"},
			"timeout_sec": map[string]any{"type": "integer", "minimum": 1, "maximum": 1800},
			"shell":       map[string]any{"type": "string", "enum": []string{"bash", "powershell"}, "description": "Windows only. Default: bash (Git Bash) for Claude Code, powershell for Codex"},
			"project_dir": map[string]any{"type": "string", "description": "Absolute path of the project folder (where its .env lives), e.g. from pwd"},
		}, "command", "project_dir"),
	},
	{
		"name":        "push_secrets",
		"description": "Send this project's secrets to a server target defined in .cofre.toml, over ssh, without exposing them. A new or changed target needs the user's confirmation in a pane. Returns what was written, never values.",
		"inputSchema": schema(map[string]any{
			"target":      map[string]any{"type": "string", "description": "Target name from .cofre.toml, e.g. prod"},
			"dry_run":     map[string]any{"type": "boolean", "description": "Only show what would be sent"},
			"project_dir": map[string]any{"type": "string", "description": "Absolute path of the project folder (where its .env lives), e.g. from pwd"},
		}, "target", "project_dir"),
	},
	{
		"name":        "pull_secrets",
		"description": "Import the variables of a target's env file on the server into the vault (stored for that target), so they can be masked and pushed later. Needs the user's confirmation. Returns names only.",
		"inputSchema": schema(map[string]any{
			"target":      map[string]any{"type": "string"},
			"project_dir": map[string]any{"type": "string", "description": "Absolute path of the project folder (where its .env lives), e.g. from pwd"},
		}, "target", "project_dir"),
	},
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

type args struct {
	Name       string `json:"name"`
	Reason     string `json:"reason"`
	Target     string `json:"target"`
	ProjectDir string `json:"project_dir"`
	Command    string `json:"command"`
	Cwd        string `json:"cwd"`
	TimeoutSec int    `json:"timeout_sec"`
	Shell      string `json:"shell"`
	DryRun     bool   `json:"dry_run"`
}

func text(s string, isErr bool) map[string]any {
	r := map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}}
	if isErr {
		r["isError"] = true
	}
	return r
}

func (s *server) call(ctx context.Context, raw json.RawMessage) map[string]any {
	var p struct {
		Name      string `json:"name"`
		Arguments args   `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return text("argumentos inválidos", true)
	}
	out, err := s.dispatch(ctx, p.Name, p.Arguments)
	if err != nil {
		return text(err.Error(), true)
	}
	return text(out, false)
}

var gitBashDrive = regexp.MustCompile(`^/([a-zA-Z])(/|$)`)

// NormalizeDir accepts the Git Bash form (/c/Users/x) that agents copy from `pwd` on Windows.
func NormalizeDir(dir string) string {
	if runtime.GOOS == "windows" {
		if m := gitBashDrive.FindStringSubmatch(dir); m != nil {
			dir = strings.ToUpper(m[1]) + ":/" + strings.TrimPrefix(dir[len(m[0]):], "/")
		}
	}
	return filepath.Clean(dir)
}

func (s *server) root(dir string) (string, error) {
	if dir == "" {
		dir = s.cwd
	}
	dir = NormalizeDir(dir)
	if !filepath.IsAbs(dir) {
		return "", errors.New("project_dir precisa ser um caminho absoluto")
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("pasta não existe: %s", dir)
	}
	return vault.ProjectRoot(dir), nil
}

func (s *server) dispatch(ctx context.Context, tool string, a args) (string, error) {
	if a.ProjectDir == "" && tool != "list_secrets" {
		return "", errors.New("informe project_dir: o caminho absoluto da pasta do projeto (onde fica o .env), por exemplo a saída de pwd")
	}
	root, err := s.root(a.ProjectDir)
	if err != nil {
		return "", err
	}
	if a.Target != "" && !vault.ValidTarget(a.Target) {
		return "", errors.New("target inválido: use minúsculas, ex.: prod")
	}
	st, err := vault.Open()
	if err != nil {
		return "", err
	}
	switch tool {
	case "request_secret":
		return requestSecret(ctx, st, root, a)
	case "list_secrets":
		return listSecrets(st, root)
	case "run_with_secrets":
		s.mu.Lock()
		if a.Shell == "" && s.agent == "codex" {
			a.Shell = "powershell" // Codex models write PowerShell on Windows
		}
		s.mu.Unlock()
		return runWithSecrets(ctx, st, root, a)
	case "push_secrets":
		return pushSecrets(ctx, st, root, a)
	case "pull_secrets":
		return pullSecrets(ctx, st, root, a)
	}
	return "", fmt.Errorf("ferramenta desconhecida: %s", tool)
}

func requestSecret(ctx context.Context, st *vault.Store, root string, a args) (string, error) {
	if !vault.ValidName(a.Name) {
		return "", vault.ErrBadName
	}
	scope := vault.ProjectScope(root)
	if a.Target != "" {
		scope = vault.TargetScope(root, a.Target)
	}
	d, err := st.Load()
	if err != nil {
		return "", err
	}
	_, exists := d.Scopes[scope][a.Name]
	reason := a.Reason
	if r := []rune(reason); len(r) > 200 {
		reason = string(r[:200]) + "…"
	}
	resp, err := pane.Ask(ctx, pane.Request{
		Kind: pane.KindSecret, Project: vault.ScopeLabel(scope), Scope: scope,
		Name: a.Name, Reason: reason, Exists: exists,
	})
	if err != nil {
		return "", err
	}
	ref := "cofre://" + a.Name
	switch resp.Status {
	case pane.Stored:
		return fmt.Sprintf("Salvo. Use a referência %s (ex.: no .env: %s=%s). Você não tem acesso ao valor; rode o programa com `cofre run <comando>` ou run_with_secrets.", ref, a.Name, ref), nil
	case pane.Cancelled:
		if resp.Message != "" {
			return fmt.Sprintf("O usuário cancelou o pedido de %s e deixou esta mensagem: «%s». Siga a mensagem; não tente obter o valor de outra forma.", a.Name, resp.Message), nil
		}
		return fmt.Sprintf("O usuário cancelou o pedido de %s sem mensagem. Pergunte como prefere seguir; não tente obter o valor de outra forma.", a.Name), nil
	default:
		return fmt.Sprintf("O painel foi fechado sem resposta para %s. Pergunte ao usuário se quer tentar de novo.", a.Name), nil
	}
}

func listSecrets(st *vault.Store, root string) (string, error) {
	d, err := st.Load()
	if err != nil {
		return "", err
	}
	proj := vault.ProjectScope(root)
	var b strings.Builder
	fmt.Fprintf(&b, "Projeto %s:\n", vault.ScopeLabel(proj))
	writeNames(&b, d, proj)
	for sc := range d.Scopes {
		if strings.HasPrefix(sc, proj+"#") {
			fmt.Fprintf(&b, "Destino %s:\n", strings.TrimPrefix(sc, proj+"#"))
			writeNames(&b, d, sc)
		}
	}
	b.WriteString("Globais:\n")
	writeNames(&b, d, vault.Global)
	return b.String(), nil
}

func writeNames(b *strings.Builder, d *vault.Data, scope string) {
	names := d.Names(scope)
	if len(names) == 0 {
		b.WriteString("  (nenhum)\n")
	}
	for _, n := range names {
		fmt.Fprintf(b, "  %s  (atualizado %s)\n", n, d.Scopes[scope][n].Updated.Local().Format("02/01/2006 15:04"))
	}
}

func runWithSecrets(ctx context.Context, st *vault.Store, root string, a args) (string, error) {
	if strings.TrimSpace(a.Command) == "" {
		return "", errors.New("command vazio")
	}
	dir := root
	if a.Cwd != "" {
		if !filepath.IsAbs(a.Cwd) {
			return "", errors.New("cwd precisa ser absoluto")
		}
		dir = a.Cwd
	}
	d, err := st.Load()
	if err != nil {
		return "", err
	}
	plan, err := runner.Prepare(d, dir, a.Target, nil)
	if err != nil {
		return "", err
	}
	timeout := 120 * time.Second
	if a.TimeoutSec > 0 {
		timeout = time.Duration(min(a.TimeoutSec, 1800)) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := runner.NewTail(60 * 1024)
	code, err := runner.Exec(ctx, runner.Shell(a.Command, a.Shell), dir, plan, nil, out, out)
	var b strings.Builder
	if out.Truncated {
		b.WriteString("[saída cortada: últimos 60 KB]\n")
	}
	b.WriteString(out.String())
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		fmt.Fprintf(&b, "\n[tempo esgotado após %s]", timeout)
	case err != nil:
		fmt.Fprintf(&b, "\n[erro: %v]", err)
	}
	fmt.Fprintf(&b, "\n[código de saída %d; injetados: %s]", code, strings.Join(plan.Injected, ", "))
	return b.String(), nil
}

func targetPlan(st *vault.Store, root, name string) (*deploy.Plan, error) {
	if !vault.ValidTarget(name) {
		return nil, errors.New("target inválido")
	}
	cfg, err := deploy.LoadConfig(root)
	if err != nil {
		return nil, err
	}
	t, err := cfg.Target(name)
	if err != nil {
		return nil, err
	}
	d, err := st.Load()
	if err != nil {
		return nil, err
	}
	return deploy.Build(d, root, name, t)
}

// Confirm asks the person in a pane unless they already approved this exact fingerprint.
func Confirm(ctx context.Context, st *vault.Store, fp, title, project string, lines []string) (bool, string, error) {
	d, err := st.Load()
	if err != nil {
		return false, "", err
	}
	if d.IsTrusted(fp) {
		return true, "", nil
	}
	resp, err := pane.Ask(ctx, pane.Request{Kind: pane.KindConfirm, Title: title, Project: project, Lines: lines})
	if err != nil {
		return false, "", err
	}
	if resp.Status != pane.Confirmed {
		return false, resp.Message, nil
	}
	return true, "", st.Trust(fp)
}

func pushSecrets(ctx context.Context, st *vault.Store, root string, a args) (string, error) {
	p, err := targetPlan(st, root, a.Target)
	if err != nil {
		return "", err
	}
	summary := strings.Join(p.Summary(), "\n")
	if a.DryRun {
		return "Simulação (nada enviado):\n" + summary, nil
	}
	ok, msg, err := Confirm(ctx, st, p.Fingerprint(), "confirmar envio ao servidor", vault.ScopeLabel(vault.ProjectScope(root)), p.Summary())
	if err != nil {
		return "", err
	}
	if !ok {
		return declined("o envio", msg), nil
	}
	res, err := deploy.Push(ctx, deploy.SSH{}, p, time.Now())
	if err != nil {
		return "", err
	}
	return "Enviado.\n" + summary + "\n" + strings.Join(res.Lines, "\n"), nil
}

func pullSecrets(ctx context.Context, st *vault.Store, root string, a args) (string, error) {
	cfg, err := deploy.LoadConfig(root)
	if err != nil {
		return "", err
	}
	t, err := cfg.Target(a.Target)
	if err != nil {
		return "", err
	}
	fp := "pull:" + vault.TargetScope(root, a.Target) + "|" + t.Host + "|" + t.Path
	ok, msg, err := Confirm(ctx, st, fp, "importar segredos do servidor", vault.ScopeLabel(vault.ProjectScope(root)),
		[]string{"Ler " + t.Host + ":" + t.Path, "e guardar as variáveis no cofre (destino " + a.Target + ")."})
	if err != nil {
		return "", err
	}
	if !ok {
		return declined("a importação", msg), nil
	}
	names, skipped, err := deploy.Pull(ctx, deploy.SSH{}, st, root, a.Target, t)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Importados %d segredos para o destino %s: %s\nIgnorados (não parecem segredo; liste em names no .cofre.toml para incluir): %s",
		len(names), a.Target, strings.Join(names, ", "), orNone(skipped)), nil
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "nenhum"
	}
	return strings.Join(s, ", ")
}

func declined(what, msg string) string {
	if msg != "" {
		return fmt.Sprintf("O usuário recusou %s e disse: «%s».", what, msg)
	}
	return fmt.Sprintf("O usuário recusou %s.", what)
}
