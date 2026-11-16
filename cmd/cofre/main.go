// Command cofre keeps secrets out of AI coding agents' context.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/RubsNeto/cofre/internal/deploy"
	"github.com/RubsNeto/cofre/internal/envfile"
	"github.com/RubsNeto/cofre/internal/hook"
	"github.com/RubsNeto/cofre/internal/mask"
	"github.com/RubsNeto/cofre/internal/mcp"
	"github.com/RubsNeto/cofre/internal/pane"
	"github.com/RubsNeto/cofre/internal/runner"
	"github.com/RubsNeto/cofre/internal/setup"
	"github.com/RubsNeto/cofre/internal/vault"
)

const usage = `cofre ` + mcp.Version + ` — segredos fora do contexto da IA

Uso:
  cofre setup [--uninstall]        instala no Claude Code e no Codex
  cofre doctor                     confere a instalação

  cofre set NOME [--target T] [--global] [--file F | --stdin]
  cofre list                       nomes guardados (nunca valores)
  cofre rm NOME [--target T] [--global]
  cofre import [ARQUIVO] [--all] [--target T]
                                   move valores reais do .env para o cofre
  cofre run [--target T] [--env-file F] -- COMANDO...
                                   roda com os segredos injetados e a saída mascarada
  cofre mask -- COMANDO...         só mascara a saída (ssh, docker logs...)

  cofre push DESTINO [--dry-run]   envia os segredos ao servidor (.cofre.toml)
  cofre pull DESTINO               importa o .env do servidor para o cofre

  cofre backup ARQUIVO | restore ARQUIVO
  cofre answer ID                  responde um pedido em outro terminal

Deploy (.cofre.toml na raiz do projeto):
  [deploy.prod]
  host = "vps1"              # alias do ~/.ssh/config ou usuario@host
  path = "/opt/app/.env"     # modo env-file (padrão): grava com permissão 600
  after = "docker service update --force app_web"   # opcional

  [deploy.swarm]
  host = "vps1"
  mode = "swarm"             # cria docker secrets versionados
  prefix = "app"
  service = "app_web"        # opcional: troca os secrets no serviço
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	code := 0
	switch cmd {
	case "set":
		err = cmdSet(args)
	case "list", "ls":
		err = cmdList(args)
	case "rm":
		err = cmdRm(args)
	case "import":
		err = cmdImport(args)
	case "run":
		code, err = cmdRun(args, true)
	case "mask":
		code, err = cmdRun(args, false)
	case "push":
		err = cmdPush(args)
	case "pull":
		err = cmdPull(args)
	case "backup":
		err = cmdBackup(args)
	case "restore":
		err = cmdRestore(args)
	case "pane", "answer":
		if len(args) != 1 {
			err = errors.New("uso: cofre answer ID")
		} else {
			err = pane.Serve(args[0])
		}
	case "mcp":
		err = mcp.Serve(os.Stdin, os.Stdout)
	case "hook":
		cmdHook(args)
	case "setup":
		err = cmdSetup(args)
	case "doctor":
		code = cmdDoctor()
	case "version", "--version":
		fmt.Println("cofre", mcp.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("comando desconhecido: %s (veja `cofre help`)", cmd)
		code = 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cofre:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

type scopeFlags struct {
	target  *string
	global  *bool
	project *string
}

func addScope(fs *flag.FlagSet) scopeFlags {
	return scopeFlags{
		target:  fs.String("target", "", "destino de deploy (valores próprios do servidor)"),
		global:  fs.Bool("global", false, "vale para todos os projetos"),
		project: fs.String("project", "", "pasta do projeto (padrão: a atual)"),
	}
}

func (s scopeFlags) root() string {
	dir := *s.project
	if dir == "" {
		dir, _ = os.Getwd()
	}
	return vault.ProjectRoot(dir)
}

func (s scopeFlags) scope() (string, error) {
	if *s.global {
		return vault.Global, nil
	}
	if *s.target != "" {
		if !vault.ValidTarget(*s.target) {
			return "", errors.New("target inválido: use minúsculas, ex.: prod")
		}
		return vault.TargetScope(s.root(), *s.target), nil
	}
	return vault.ProjectScope(s.root()), nil
}

// parse allows flags after positional arguments (cofre set NAME --target prod).
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdSet(args []string) error {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	sc := addScope(fs)
	file := fs.String("file", "", "ler o valor de um arquivo (ex.: chave PEM)")
	stdin := fs.Bool("stdin", false, "ler o valor da entrada padrão")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return errors.New("uso: cofre set NOME [--target T] [--global] [--file F | --stdin]")
	}
	name := pos[0]
	if !vault.ValidName(name) {
		return vault.ErrBadName
	}
	scope, err := sc.scope()
	if err != nil {
		return err
	}
	var value string
	switch {
	case *file != "":
		b, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		value = strings.TrimRight(string(b), "\r\n")
	case *stdin:
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return err
		}
		value = strings.TrimRight(string(b), "\r\n")
	default:
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("sem terminal para digitar o valor: rode no seu terminal, ou peça pelo painel (ferramenta request_secret)")
		}
		fmt.Fprintf(os.Stderr, "Valor de %s (%s, não aparece na tela): ", name, vault.ScopeLabel(scope))
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		value = strings.TrimSpace(string(b))
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	if err := st.Set(scope, name, value); err != nil {
		return err
	}
	fmt.Printf("salvo: %s em %s (%d caracteres). Referência: cofre://%s\n", name, vault.ScopeLabel(scope), len([]rune(value)), name)
	return nil
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	sc := addScope(fs)
	all := fs.Bool("all", false, "todos os projetos")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	d, err := st.Load()
	if err != nil {
		return err
	}
	proj := vault.ProjectScope(sc.root())
	shown := 0
	for _, scope := range sortedScopes(d) {
		if !*all && scope != vault.Global && scope != proj && !strings.HasPrefix(scope, proj+"#") {
			continue
		}
		fmt.Printf("%s\n", vault.ScopeLabel(scope))
		for _, n := range d.Names(scope) {
			e := d.Scopes[scope][n]
			fmt.Printf("  %-32s %s\n", n, e.Updated.Local().Format("02/01/2006 15:04"))
			shown++
		}
	}
	switch {
	case shown == 0 && *all:
		fmt.Println("o cofre está vazio")
	case shown == 0:
		fmt.Println("nenhum segredo guardado para este projeto (use --all para ver os outros)")
	}
	return nil
}

func sortedScopes(d *vault.Data) []string {
	var out []string
	for s := range d.Scopes {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func cmdRm(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	sc := addScope(fs)
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return errors.New("uso: cofre rm NOME [--target T] [--global]")
	}
	scope, err := sc.scope()
	if err != nil {
		return err
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	ok, err := st.Remove(scope, pos[0])
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s não existe em %s", pos[0], vault.ScopeLabel(scope))
	}
	fmt.Printf("removido: %s de %s\n", pos[0], vault.ScopeLabel(scope))
	return nil
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	sc := addScope(fs)
	all := fs.Bool("all", false, "mover todas as variáveis, não só as que parecem segredo")
	pos, err := parse(fs, args)
	if err != nil || len(pos) > 1 {
		return errors.New("uso: cofre import [ARQUIVO] [--all] [--target T]")
	}
	path := ".env"
	if len(pos) == 1 {
		path = pos[0]
	}
	if *sc.project == "" {
		dir := filepath.Dir(path)
		*sc.project = dir
	}
	f, err := envfile.Load(path)
	if err != nil {
		return err
	}
	scope, err := sc.scope()
	if err != nil {
		return err
	}
	names := f.Candidates(*all)
	if len(names) == 0 {
		fmt.Println("nada a importar: nenhum valor real com nome de segredo (use --all para mover tudo)")
		return nil
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	values := f.Map()
	var moved []string
	for _, k := range names {
		if !vault.ValidName(k) {
			fmt.Fprintf(os.Stderr, "  pulado %s (nome fora do padrão MAIÚSCULAS_COM_UNDERSCORE)\n", k)
			continue
		}
		if err := st.Set(scope, k, values[k]); err != nil {
			return err
		}
		moved = append(moved, k)
	}
	// Only rewrite the file after every value is safely in the vault.
	for _, k := range moved {
		f.Set(k, envfile.RefPrefix+k)
	}
	if err := f.Save(); err != nil {
		return fmt.Errorf("os valores já estão no cofre, mas não consegui reescrever %s: %w", path, err)
	}
	fmt.Printf("%d segredos movidos para o cofre (%s); %s agora só tem referências:\n", len(moved), vault.ScopeLabel(scope), path)
	for _, k := range moved {
		fmt.Printf("  %s=cofre://%s\n", k, k)
	}
	fmt.Println("Atenção: cópias antigas podem continuar no histórico do git, OneDrive ou backups. Troque (rotacione) as keys mais sensíveis.")
	return nil
}

func cmdRun(args []string, inject bool) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	target := fs.String("target", "", "usar os valores de um destino de deploy")
	var extra multi
	fs.Var(&extra, "env-file", "arquivo .env adicional (repetível)")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return 2, errors.New("uso: cofre run [--target T] -- COMANDO...")
	}
	dir, _ := os.Getwd()
	d, err := loadVault()
	if err != nil && !inject {
		// mask still protects against well-known formats without the vault (Codex sandbox)
		fmt.Fprintln(os.Stderr, "cofre: cofre do sistema inacessível aqui; mascarando só formatos conhecidos de key. Para valores do cofre use run_with_secrets.")
		d, err = &vault.Data{}, nil
	}
	if err != nil {
		return 1, err
	}
	var plan *runner.Plan
	if inject {
		if *target != "" && !vault.ValidTarget(*target) {
			return 2, errors.New("target inválido")
		}
		plan, err = runner.Prepare(d, dir, *target, extra)
		if err != nil {
			return 1, err
		}
	} else {
		plan = &runner.Plan{Env: os.Environ(), Masker: mask.New(d.All())}
	}
	// Ctrl+C reaches the child directly; cofre stays to flush its masked output.
	// Notify, not Ignore: an ignored signal would be inherited by the child on Unix.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		for range sig {
		}
	}()
	return runner.Exec(context.Background(), argv, dir, plan, os.Stdin, os.Stdout, os.Stderr)
}

func loadVault() (*vault.Data, error) {
	st, err := vault.Open()
	if err != nil {
		return nil, err
	}
	return st.Load()
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func targetArgs(name string, args []string) (string, string, bool, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	project := fs.String("project", "", "pasta do projeto")
	dry := fs.Bool("dry-run", false, "só mostrar")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return "", "", false, fmt.Errorf("uso: cofre %s DESTINO", name)
	}
	dir := *project
	if dir == "" {
		dir, _ = os.Getwd()
	}
	return pos[0], vault.ProjectRoot(dir), *dry, nil
}

func cmdPush(args []string) error {
	target, root, dry, err := targetArgs("push", args)
	if err != nil {
		return err
	}
	if !vault.ValidTarget(target) {
		return errors.New("destino inválido")
	}
	cfg, err := deploy.LoadConfig(root)
	if err != nil {
		return err
	}
	t, err := cfg.Target(target)
	if err != nil {
		return err
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	d, err := st.Load()
	if err != nil {
		return err
	}
	p, err := deploy.Build(d, root, target, t)
	if err != nil {
		return err
	}
	fmt.Println(strings.Join(p.Summary(), "\n"))
	if dry {
		fmt.Println("(simulação: nada enviado)")
		return nil
	}
	ok, msg, err := mcp.Confirm(context.Background(), st, p.Fingerprint(), "confirmar envio ao servidor", vault.ScopeLabel(vault.ProjectScope(root)), p.Summary())
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("envio cancelado %s", msg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res, err := deploy.Push(ctx, deploy.SSH{}, p, time.Now())
	if err != nil {
		return err
	}
	fmt.Println(strings.Join(res.Lines, "\n"))
	return nil
}

func cmdPull(args []string) error {
	target, root, _, err := targetArgs("pull", args)
	if err != nil {
		return err
	}
	cfg, err := deploy.LoadConfig(root)
	if err != nil {
		return err
	}
	t, err := cfg.Target(target)
	if err != nil {
		return err
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	fp := "pull:" + vault.TargetScope(root, target) + "|" + t.Host + "|" + t.Path
	ok, msg, err := mcp.Confirm(context.Background(), st, fp, "importar segredos do servidor", vault.ScopeLabel(vault.ProjectScope(root)),
		[]string{"Ler " + t.Host + ":" + t.Path, "e guardar as variáveis no cofre (destino " + target + ")."})
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("importação cancelada %s", msg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	names, skipped, err := deploy.Pull(ctx, deploy.SSH{}, st, root, target, t)
	if err != nil {
		return err
	}
	fmt.Printf("%d segredos importados para o destino %s: %s\n", len(names), target, strings.Join(names, ", "))
	if len(skipped) > 0 {
		fmt.Printf("ignorados (não parecem segredo; liste em names no .cofre.toml para incluir): %s\n", strings.Join(skipped, ", "))
	}
	return nil
}

func readPassphrase(confirm bool) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("backup e restore precisam de um terminal para a senha")
	}
	fmt.Fprint(os.Stderr, "Senha do backup: ")
	a, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil || !confirm {
		return string(a), err
	}
	fmt.Fprint(os.Stderr, "Repita a senha: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(a) != string(b) {
		return "", errors.New("as senhas não conferem")
	}
	return string(a), nil
}

func cmdBackup(args []string) error {
	if len(args) != 1 {
		return errors.New("uso: cofre backup ARQUIVO")
	}
	pass, err := readPassphrase(true)
	if err != nil {
		return err
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	if err := st.Backup(args[0], pass); err != nil {
		return err
	}
	fmt.Println("backup cifrado gravado em", args[0], "— guarde a senha em outro lugar; sem ela o arquivo não abre.")
	return nil
}

func cmdRestore(args []string) error {
	if len(args) != 1 {
		return errors.New("uso: cofre restore ARQUIVO")
	}
	if vault.Exists() {
		if st, err := vault.Open(); err == nil {
			if d, err := st.Load(); err == nil && len(d.All()) > 0 {
				return errors.New("já existe um cofre com segredos nesta máquina; restore só funciona num cofre vazio ou cuja chave sumiu")
			}
		}
	}
	pass, err := readPassphrase(false)
	if err != nil {
		return err
	}
	n, err := vault.Restore(args[0], pass)
	if err != nil {
		return err
	}
	fmt.Printf("%d segredos restaurados\n", n)
	return nil
}

func cmdHook(args []string) {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	agent := fs.String("agent", "claude", "claude ou codex")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return // hooks fail open
	}
	hook.Run(pos[0], *agent, os.Stdin, os.Stdout)
}

func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	uninstall := fs.Bool("uninstall", false, "remover do Claude Code e do Codex (o cofre e os segredos ficam)")
	onlyClaude := fs.Bool("claude", false, "só Claude Code")
	onlyCodex := fs.Bool("codex", false, "só Codex")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	doClaude, doCodex := !*onlyCodex || *onlyClaude, !*onlyClaude || *onlyCodex
	o := setup.Options{Home: home, Out: os.Stdout}
	if *uninstall {
		o.Exe = "cofre"
		fmt.Println("Removendo o cofre dos agentes (os segredos continuam no cofre):")
		if doClaude {
			if err := setup.Claude(o, false); err != nil {
				return fmt.Errorf("Claude Code: %w", err)
			}
		}
		if doCodex {
			if err := setup.Codex(o, false); err != nil {
				return fmt.Errorf("Codex: %w", err)
			}
		}
		fmt.Println("Pronto. Reinicie o Claude Code e o Codex.")
		return nil
	}
	fmt.Println("Instalando o cofre:")
	exe, err := setup.InstallBinary(home)
	if err != nil {
		return err
	}
	o.Exe = exe
	fmt.Printf("  ✓ binário em %s\n", exe)
	if added, err := setup.AddToPath(filepath.Dir(exe)); err != nil {
		fmt.Printf("  ! PATH: %v\n", err)
	} else if added {
		fmt.Printf("  ✓ %s adicionado ao PATH (vale para terminais novos)\n", filepath.Dir(exe))
	}
	st, err := vault.Open()
	if err != nil {
		return err
	}
	if _, err := st.Load(); err != nil {
		return err
	}
	fmt.Printf("  ✓ cofre cifrado em %s (chave no cofre do sistema)\n", vault.Dir())
	if doClaude {
		if err := setup.Claude(o, true); err != nil {
			return fmt.Errorf("Claude Code: %w", err)
		}
	}
	if doCodex {
		if err := setup.Codex(o, true); err != nil {
			return fmt.Errorf("Codex: %w", err)
		}
	}
	fmt.Println("\nPronto. Reinicie o Claude Code e o Codex. Teste pedindo: \"use o cofre para pedir OPENAI_API_KEY\".")
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" {
		fmt.Println("Dica: no Windows Terminal o painel abre ao lado do agente; em outros terminais ele abre numa janela nova.")
	}
	return nil
}

func cmdDoctor() int {
	bad := 0
	check := func(ok bool, okMsg, badMsg string) {
		if ok {
			fmt.Println("  ✓", okMsg)
		} else {
			fmt.Println("  ✗", badMsg)
			bad++
		}
	}
	fmt.Println("cofre", mcp.Version)
	st, err := vault.Open()
	check(err == nil, "cofre do sistema acessível; arquivo em "+vault.Dir(), fmt.Sprint("cofre: ", err))
	if err == nil {
		if d, lerr := st.Load(); lerr != nil {
			check(false, "", fmt.Sprint("leitura: ", lerr))
		} else {
			check(true, fmt.Sprintf("%d segredos guardados", len(d.All())), "")
		}
	}
	home, _ := os.UserHomeDir()
	settings, _ := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	check(strings.Contains(string(settings), "hook pre-tool --agent claude"), "Claude Code: hooks instalados", "Claude Code: hooks ausentes (rode cofre setup)")
	claudeJSON, _ := os.ReadFile(filepath.Join(home, ".claude.json"))
	check(strings.Contains(string(claudeJSON), `"cofre"`), "Claude Code: servidor MCP registrado", "Claude Code: MCP ausente (rode cofre setup)")
	codexCfg, _ := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	check(strings.Contains(string(codexCfg), "[mcp_servers.cofre]"), "Codex: servidor MCP configurado", "Codex: MCP ausente (rode cofre setup)")
	codexHooks, _ := os.ReadFile(filepath.Join(home, ".codex", "hooks.json"))
	check(strings.Contains(string(codexHooks), "--agent codex"), "Codex: hooks instalados (aprove em /hooks se ainda não aprovou)", "Codex: hooks ausentes (rode cofre setup)")
	if runtime.GOOS == "windows" {
		check(os.Getenv("WT_SESSION") != "", "Windows Terminal detectado: painel abre ao lado", "fora do Windows Terminal: painel abre em janela nova")
	}
	return bad
}
