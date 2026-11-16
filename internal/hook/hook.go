// Package hook implements cofre's Claude Code and Codex hooks. Every hook fails
// open (no output, exit 0) on internal errors: a broken cofre must not break the agent.
package hook

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/RubsNeto/cofre/internal/envfile"
	"github.com/RubsNeto/cofre/internal/mask"
	"github.com/RubsNeto/cofre/internal/mcp"
	"github.com/RubsNeto/cofre/internal/vault"
)

type input struct {
	Event        string          `json:"hook_event_name"`
	ToolName     string          `json:"tool_name"`
	ToolInput    map[string]any  `json:"tool_input"`
	ToolResponse json.RawMessage `json:"tool_response"`
	Prompt       string          `json:"prompt"`
}

// Run handles one hook call. event: session-start, pre-tool, post-tool, prompt.
func Run(event, agent string, in io.Reader, out io.Writer) {
	defer func() { _ = recover() }()
	var h input
	if event != "session-start" {
		if err := json.NewDecoder(io.LimitReader(in, 64<<20)).Decode(&h); err != nil {
			return
		}
	}
	var res any
	switch event {
	case "session-start":
		res = context("SessionStart", mcp.InstructionsFor(agent))
	case "pre-tool":
		res = preTool(h, agent)
	case "post-tool":
		res = postTool(h, agent)
	case "prompt":
		res = prompt(h)
	}
	if res != nil {
		_ = json.NewEncoder(out).Encode(res)
	}
}

func context(event, text string) any {
	return map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": event, "additionalContext": text}}
}

func deny(reason string) any {
	return map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       "deny",
		"permissionDecisionReason": reason,
	}}
}

var dumpRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(^|[;&|(]\s*|^\s*)(printenv|env|set)\s*($|[|;&>)])`),
	regexp.MustCompile(`(?i)\b(cat|type|more|less|head|tail|bat|gc|get-content|nl|strings|xxd|od|base64)\b[^|;&\n]*\.env\b`),
	regexp.MustCompile(`(?i)\b(get-childitem|gci|ls|dir)\s+env:`),
	regexp.MustCompile(`(?i)\bdocker\s+(inspect|compose\s+config|service\s+inspect|exec\b[^|;&\n]*\b(env|printenv)\b)`),
	regexp.MustCompile(`(?i)\bssh\b[^|;&\n]*\b(cat|printenv|env|grep|less|more|tail|head|strings)\b`),
}

// cofreCmd: commands cofre already masks at the source, called by name or full path
// (`cofre`, `C:/…/cofre.exe`, `& 'C:/…/cofre.exe'`), optionally behind rtk.
var cofreCmd = regexp.MustCompile(`^\s*(rtk\s+)?(&\s*)?(["'][^"']*[\\/]|[^\s"']*[\\/])?cofre(\.exe)?["']?\s+(run|mask)\b`)

func preTool(h input, agent string) any {
	how := "Rode-o como `cofre mask <comando>`; os valores aparecem como [cofre:NOME]."
	if agent == "codex" {
		how = "Rode-o pela ferramenta MCP run_with_secrets do cofre, que mascara toda a saída."
	}
	switch h.ToolName {
	case "Read":
		p, _ := h.ToolInput["file_path"].(string)
		if p != "" && envfile.IsEnvName(p) && !envfile.IsExample(p) && hasPlainSecrets(p) {
			return deny("cofre: " + p + " tem valores reais de segredos. Rode `cofre import " + p + "` para movê-los para o cofre (o arquivo fica só com referências cofre://), ou leia com `cofre mask cat " + p + "`.")
		}
	case "Bash", "PowerShell", "shell", "exec_command":
		cmd, _ := h.ToolInput["command"].(string)
		if cmd == "" || cofreCmd.MatchString(cmd) {
			return nil
		}
		for _, re := range dumpRes {
			if re.MatchString(cmd) {
				return deny("cofre: este comando pode mostrar segredos. " + how)
			}
		}
	}
	return nil
}

func hasPlainSecrets(path string) bool {
	f, err := envfile.Load(path)
	if err != nil {
		return false
	}
	return len(f.Candidates(false)) > 0
}

func masker() *mask.Masker {
	if !vault.Exists() {
		return mask.New(nil)
	}
	st, err := vault.Open()
	if err != nil {
		return mask.New(nil)
	}
	d, err := st.Load()
	if err != nil {
		return mask.New(nil)
	}
	return mask.New(d.All())
}

func postTool(h input, agent string) any {
	if len(h.ToolResponse) == 0 {
		return nil
	}
	m := masker()
	if !m.Changed(string(h.ToolResponse)) {
		return nil
	}
	var resp any
	if err := json.Unmarshal(h.ToolResponse, &resp); err != nil {
		return nil
	}
	masked := maskJSON(resp, m)
	if agent == "codex" {
		// Codex cannot rewrite a result: block it and hand the masked copy back as the reason.
		txt, ok := masked.(string)
		if !ok {
			b, _ := json.Marshal(masked)
			txt = string(b)
		}
		return map[string]any{"decision": "block", "reason": "cofre mascarou segredos nesta saída:\n" + txt}
	}
	key := "updatedToolOutput"
	if strings.HasPrefix(h.ToolName, "mcp__") {
		key = "updatedMCPToolOutput"
	}
	return map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PostToolUse", key: masked}}
}

func maskJSON(v any, m *mask.Masker) any {
	switch t := v.(type) {
	case string:
		return m.Tokens(t)
	case map[string]any:
		for k, x := range t {
			t[k] = maskJSON(x, m)
		}
	case []any:
		for i, x := range t {
			t[i] = maskJSON(x, m)
		}
	}
	return v
}

func prompt(h input) any {
	if h.Prompt == "" || !masker().Changed(h.Prompt) {
		return nil
	}
	return map[string]any{
		"decision": "block",
		"reason": "cofre bloqueou esta mensagem: ela parece conter uma key ou senha, e não foi enviada ao modelo. " +
			"Ela pode ter ficado no histórico local, então considere trocar (rotacionar) essa key. " +
			"Para entregar um segredo à IA, peça: \"use o cofre para pedir NOME_DA_KEY\".",
	}
}
