// Package deploy sends secrets from the vault to a server over ssh. Values only
// ever travel on ssh's stdin: never in arguments, local files or agent output.
package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/RubsNeto/cofre/internal/envfile"
	"github.com/RubsNeto/cofre/internal/mask"
	"github.com/RubsNeto/cofre/internal/vault"
)

const ConfigName = ".cofre.toml"

type Target struct {
	Host    string   `toml:"host"`
	Mode    string   `toml:"mode"` // env-file | swarm
	Path    string   `toml:"path"`
	Names   []string `toml:"names"`
	Merge   *bool    `toml:"merge"`
	After   string   `toml:"after"`
	Service string   `toml:"service"`
	Prefix  string   `toml:"prefix"`
}

type Config struct {
	Project string            `toml:"project"`
	Deploy  map[string]Target `toml:"deploy"`
}

var (
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,253}$`)
	pathRe    = regexp.MustCompile(`^/[A-Za-z0-9_./-]{1,255}$`)
	serviceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	prefixRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)
	varRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

func LoadConfig(root string) (*Config, error) {
	var c Config
	p := filepath.Join(root, ConfigName)
	if _, err := toml.DecodeFile(p, &c); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("sem %s na raiz do projeto (%s); veja `cofre help deploy`", ConfigName, root)
		}
		return nil, fmt.Errorf("%s: %w", ConfigName, err)
	}
	return &c, nil
}

func (c *Config) Target(name string) (Target, error) {
	t, ok := c.Deploy[name]
	if !ok {
		var names []string
		for n := range c.Deploy {
			names = append(names, n)
		}
		sort.Strings(names)
		return t, fmt.Errorf("destino %q não existe em %s (existem: %s)", name, ConfigName, strings.Join(names, ", "))
	}
	if !vault.ValidTarget(name) {
		return t, fmt.Errorf("nome de destino inválido: %q", name)
	}
	return t, t.validate()
}

func (t Target) validate() error {
	if !hostRe.MatchString(t.Host) {
		return fmt.Errorf("host inválido: %q (use um alias do ~/.ssh/config ou usuario@host)", t.Host)
	}
	switch t.Mode {
	case "", "env-file":
		if !pathRe.MatchString(t.Path) || strings.Contains(t.Path, "..") {
			return fmt.Errorf("path inválido: %q (caminho absoluto, sem espaços nem ..)", t.Path)
		}
	case "swarm":
		if t.Service != "" && !serviceRe.MatchString(t.Service) {
			return fmt.Errorf("service inválido: %q", t.Service)
		}
		if !prefixRe.MatchString(t.Prefix) {
			return fmt.Errorf("prefix obrigatório no modo swarm (minúsculas, ex.: \"app\")")
		}
	default:
		return fmt.Errorf("mode desconhecido: %q (env-file ou swarm)", t.Mode)
	}
	for _, n := range t.Names {
		if !varRe.MatchString(n) {
			return fmt.Errorf("nome inválido em names: %q", n)
		}
	}
	return nil
}

func (t Target) mode() string {
	if t.Mode == "" {
		return "env-file"
	}
	return t.Mode
}

func (t Target) merge() bool { return t.Merge == nil || *t.Merge }

// Item is one variable to deliver: the env var name and where its value comes from.
type Item struct{ Var, Secret, From string }

type Plan struct {
	Root, Name string
	Target     Target
	Items      []Item
	values     map[string]string
	masker     *mask.Masker
}

// Build resolves which variables go to the target and checks every value exists.
func Build(d *vault.Data, root, name string, t Target) (*Plan, error) {
	scopes := []string{vault.TargetScope(root, name), vault.ProjectScope(root), vault.Global}
	vars := map[string]string{} // var -> secret name
	if len(t.Names) > 0 {
		refs := localRefs(root)
		for _, v := range t.Names {
			if s, ok := refs[v]; ok {
				vars[v] = s
			} else {
				vars[v] = v
			}
		}
	} else {
		for v, s := range localRefs(root) {
			vars[v] = s
		}
		for _, n := range d.Names(vault.TargetScope(root, name)) {
			vars[n] = n
		}
	}
	if len(vars) == 0 {
		return nil, errors.New("nada para enviar: nenhuma referência cofre:// no .env e nenhum segredo salvo para este destino")
	}
	p := &Plan{Root: root, Name: name, Target: t, values: map[string]string{}, masker: mask.New(d.All())}
	var missing []string
	for v, s := range vars {
		e, scope, ok := d.Lookup(s, scopes...)
		if !ok {
			missing = append(missing, s)
			continue
		}
		p.Items = append(p.Items, Item{Var: v, Secret: s, From: vault.ScopeLabel(scope)})
		p.values[v] = e.Value
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("faltam no cofre: %s (salve com request_secret ou `cofre set NOME --target %s`)", strings.Join(missing, ", "), name)
	}
	sort.Slice(p.Items, func(i, j int) bool { return p.Items[i].Var < p.Items[j].Var })
	return p, nil
}

func localRefs(root string) map[string]string {
	out := map[string]string{}
	for _, f := range envfile.Discover(root) {
		if ef, err := envfile.Load(f); err == nil {
			for k, v := range ef.Refs() {
				out[k] = v
			}
		}
	}
	return out
}

// Fingerprint changes whenever anything a person approved changes.
func (p *Plan) Fingerprint() string {
	t := p.Target
	var vars []string
	for _, it := range p.Items {
		vars = append(vars, it.Var)
	}
	raw := strings.Join([]string{vault.ProjectScope(p.Root), p.Name, t.Host, t.mode(), t.Path, t.Service, t.Prefix, t.After, fmt.Sprint(t.merge()), strings.Join(vars, ",")}, "\x00")
	h := sha256.Sum256([]byte(raw))
	return "deploy:" + hex.EncodeToString(h[:16])
}

// Summary describes the plan for a person: names and destination, never values.
func (p *Plan) Summary() []string {
	t := p.Target
	dest := t.Host + ":" + t.Path
	if t.mode() == "swarm" {
		dest = t.Host + " (docker secrets, prefixo " + t.Prefix + ")"
		if t.Service != "" {
			dest += ", serviço " + t.Service
		}
	}
	lines := []string{
		fmt.Sprintf("Destino  %s → %s", p.Name, dest),
		fmt.Sprintf("Modo     %s%s", t.mode(), map[bool]string{true: " (mescla com o arquivo do servidor)", false: " (substitui o arquivo inteiro)"}[t.merge() && t.mode() == "env-file"]),
		fmt.Sprintf("Segredos %d:", len(p.Items)),
	}
	for _, it := range p.Items {
		lines = append(lines, "  • "+it.Var+"  ← "+it.From)
	}
	if t.After != "" {
		lines = append(lines, "Depois   "+t.After)
	}
	return lines
}

// Runner executes a shell script on a host with data on stdin.
type Runner interface {
	Run(ctx context.Context, host, script string, stdin []byte) ([]byte, error)
}

// SSH uses the system ssh client: the person's keys, agent and ~/.ssh/config.
// BatchMode: never prompt (a password prompt would hang an agent); host keys stay verified.
type SSH struct{}

func (SSH) Run(ctx context.Context, host, script string, stdin []byte) ([]byte, error) {
	args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=15"}
	if cfg := os.Getenv("COFRE_SSH_CONFIG"); cfg != "" {
		args = append(args, "-F", cfg)
	}
	args = append(args, "--", host, script)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		return out.Bytes(), fmt.Errorf("ssh %s: %v: %s", host, err, msg)
	}
	return out.Bytes(), nil
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

type Result struct {
	Lines []string
}

// Push delivers the plan. Errors are masked before they leave this package.
func Push(ctx context.Context, r Runner, p *Plan, now time.Time) (*Result, error) {
	var res *Result
	var err error
	if p.Target.mode() == "swarm" {
		res, err = pushSwarm(ctx, r, p, now)
	} else {
		res, err = pushEnvFile(ctx, r, p)
	}
	if err != nil {
		return nil, errors.New(p.masker.All(err.Error()))
	}
	if p.Target.After != "" {
		if _, aerr := r.Run(ctx, p.Target.Host, p.Target.After, nil); aerr != nil {
			res.Lines = append(res.Lines, "Comando 'after' falhou (saída omitida por segurança).")
		} else {
			res.Lines = append(res.Lines, "Comando 'after' concluído.")
		}
	}
	return res, nil
}

func pushEnvFile(ctx context.Context, r Runner, p *Plan) (*Result, error) {
	t := p.Target
	f := envfile.Parse("# gerenciado pelo cofre: não edite valores à mão\n")
	if t.merge() {
		cur, err := r.Run(ctx, t.Host, "P="+shq(t.Path)+`; if [ -f "$P" ]; then cat -- "$P"; fi`, nil)
		if err != nil {
			return nil, err
		}
		if len(cur) > 0 {
			f = envfile.Parse(string(cur))
		}
	}
	for _, it := range p.Items {
		f.Set(it.Var, p.values[it.Var])
	}
	script := `set -eu
umask 077
P=` + shq(t.Path) + `
D=$(dirname -- "$P")
mkdir -p -- "$D"
T=$(mktemp "$D/.cofre.XXXXXX")
trap 'rm -f -- "$T"' EXIT
cat > "$T"
if [ -f "$P" ]; then cp -p -- "$P" "$P.cofre-prev"; chmod 600 -- "$P.cofre-prev"; fi
chmod 600 -- "$T"
mv -f -- "$T" "$P"
echo ok`
	out, err := r.Run(ctx, t.Host, script, []byte(f.String()))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(out)) != "ok" {
		return nil, errors.New("o servidor não confirmou a gravação")
	}
	return &Result{Lines: []string{
		fmt.Sprintf("%d segredos gravados em %s:%s (permissão 600).", len(p.Items), t.Host, t.Path),
		"Versão anterior guardada em " + t.Path + ".cofre-prev (se existia).",
	}}, nil
}

type attached struct {
	File       struct{ Name string }
	SecretName string
}

func pushSwarm(ctx context.Context, r Runner, p *Plan, now time.Time) (*Result, error) {
	t := p.Target
	stamp := now.UTC().Format("20060102t150405")
	var current []attached
	if t.Service != "" {
		out, err := r.Run(ctx, t.Host, "docker service inspect --format '{{json .Spec.TaskTemplate.ContainerSpec.Secrets}}' -- "+shq(t.Service), nil)
		if err != nil {
			return nil, err
		}
		if s := strings.TrimSpace(string(out)); s != "" && s != "null" {
			if err := json.Unmarshal([]byte(s), &current); err != nil {
				return nil, errors.New("não entendi a resposta de docker service inspect")
			}
		}
	}
	var lines, update []string
	for _, it := range p.Items {
		base := t.Prefix + "_" + strings.ToLower(it.Var)
		name := base + "_" + stamp
		if _, err := r.Run(ctx, t.Host, "docker secret create -- "+shq(name)+" - >/dev/null", []byte(p.values[it.Var])); err != nil {
			return nil, err
		}
		lines = append(lines, "criado "+name)
		if t.Service == "" {
			continue
		}
		target := strings.ToLower(it.Var)
		for _, a := range current {
			if strings.HasPrefix(a.SecretName, base) || a.File.Name == target || a.File.Name == it.Var {
				update = append(update, "--secret-rm", shq(a.SecretName))
				target = a.File.Name
				break
			}
		}
		update = append(update, "--secret-add", shq("source="+name+",target="+target))
	}
	if len(update) > 0 {
		cmd := "docker service update --quiet --detach=false " + strings.Join(update, " ") + " -- " + shq(t.Service) + " >/dev/null"
		if _, err := r.Run(ctx, t.Host, cmd, nil); err != nil {
			return nil, err
		}
		lines = append(lines, "serviço "+t.Service+" atualizado (segredos antigos mantidos para rollback; remova com docker secret rm).")
	}
	return &Result{Lines: lines}, nil
}

// Pull imports the secrets of a server's env file into the target's scope.
// Only secret-looking names come in (or the target's explicit names): a hostname
// stored as a "secret" would be masked in every file the agent reads afterwards.
func Pull(ctx context.Context, r Runner, st *vault.Store, root, name string, t Target) (stored, skipped []string, err error) {
	if t.mode() != "env-file" {
		return nil, nil, errors.New("pull só funciona no modo env-file (docker secrets não podem ser lidos de volta)")
	}
	out, err := r.Run(ctx, t.Host, "P="+shq(t.Path)+`; if [ -f "$P" ]; then cat -- "$P"; else echo "cofre: arquivo não existe" >&2; exit 3; fi`, nil)
	if err != nil {
		return nil, nil, err
	}
	f := envfile.Parse(string(out))
	want := map[string]bool{}
	for _, n := range t.Names {
		want[n] = true
	}
	scope := vault.TargetScope(root, name)
	for k, v := range f.Map() {
		if _, isRef := envfile.Ref(v); v == "" || isRef {
			continue
		}
		if len(want) > 0 && !want[k] || len(want) == 0 && !envfile.LooksSecret(k) || !vault.ValidName(k) {
			skipped = append(skipped, k)
			continue
		}
		if err := st.Set(scope, k, v); err != nil {
			return stored, skipped, err
		}
		stored = append(stored, k)
	}
	sort.Strings(stored)
	sort.Strings(skipped)
	return stored, skipped, nil
}
