package pane

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/RubsNeto/cofre/internal/mask"
	"github.com/RubsNeto/cofre/internal/vault"
)

var errAgentGone = errors.New("agent cancelled")

type ui struct {
	id      string
	out     *os.File
	fd      int
	restore func()
	chunks  chan []byte
	readErr chan error
}

const (
	bold  = "\x1b[1m"
	dim   = "\x1b[2m"
	green = "\x1b[32m"
	red   = "\x1b[31m"
	reset = "\x1b[0m"
)

func newUI(id string) *ui {
	u := &ui{id: id, out: os.Stdout, fd: int(os.Stdin.Fd()), chunks: make(chan []byte, 16), readErr: make(chan error, 1)}
	fmt.Fprint(u.out, "\x1b]0;cofre\x07")
	if st, err := term.MakeRaw(u.fd); err == nil {
		u.restore = func() { _ = term.Restore(u.fd, st) }
	} else {
		u.restore = func() {}
	}
	// one reader for the pane's life, so two prompts never race for input
	go func() {
		for {
			b := make([]byte, 512)
			n, err := os.Stdin.Read(b)
			if n > 0 {
				u.chunks <- b[:n]
			}
			if err != nil {
				u.readErr <- err
				return
			}
		}
	}()
	return u
}

// println writes a line in raw mode, where "\n" alone does not return the carriage.
func (u *ui) println(s string) { fmt.Fprint(u.out, s+"\r\n") }

func (u *ui) header(title string) {
	fmt.Fprint(u.out, "\x1b[2J\x1b[H")
	u.println("")
	u.println("  " + bold + "🔐 cofre" + reset + dim + " · " + title + reset)
	u.println("  " + dim + strings.Repeat("─", 34) + reset)
}

func (u *ui) field(label, value string) {
	u.println(fmt.Sprintf("  %s%-8s%s %s", dim, label, reset, value))
}

// readLine edits one line. hidden shows only a dot per character and the count.
func (u *ui) readLine(hidden bool, max int) (string, event, error) {
	e := &editor{max: max}
	render := func() {
		shown := e.text()
		if hidden {
			n := len([]rune(shown))
			shown = strings.Repeat("•", min(n, 32))
			if n > 32 {
				shown += "…"
			}
			if n > 0 {
				shown += dim + fmt.Sprintf("  (%d caracteres)", n) + reset
			}
		} else if r := []rune(shown); len(r) > 60 {
			shown = "…" + string(r[len(r)-59:])
		}
		fmt.Fprint(u.out, "\r\x1b[2K  "+bold+"›"+reset+" "+shown)
	}
	render()
	check := time.NewTicker(300 * time.Millisecond)
	defer check.Stop()
	var escTimer <-chan time.Time
	for {
		select {
		case b := <-u.chunks:
			escTimer = nil
			ev := e.feed(b)
			for i := range b {
				b[i] = 0
			}
			switch ev {
			case evPendingEsc:
				escTimer = time.After(60 * time.Millisecond)
			case evSubmit, evCancel:
				u.println("")
				v := e.text()
				e.wipe()
				return v, ev, nil
			}
			render()
		case <-escTimer: // a lone Esc, not the start of an arrow key
			u.println("")
			e.wipe()
			return "", evCancel, nil
		case err := <-u.readErr:
			e.wipe()
			return "", evCancel, err
		case <-check.C:
			if agentCancelled(u.id) {
				e.wipe()
				return "", evNone, errAgentGone
			}
		}
	}
}

func (u *ui) secret(req Request) (Response, error) {
	u.header("pedido de segredo")
	u.field("Projeto", req.Project)
	u.field("Nome", bold+req.Name+reset)
	if req.Reason != "" {
		u.field("Motivo", req.Reason)
	}
	if req.Exists {
		u.println("  " + dim + "Já existe um valor salvo; o novo substitui." + reset)
	}
	u.println("")
	u.println("  Cole o valor e aperte " + bold + "Enter" + reset + ".  " + bold + "Esc" + reset + " cancela.")
	u.println("  " + dim + "A IA não vê o que você digita aqui." + reset)
	for {
		v, ev, err := u.readLine(true, 64*1024)
		if errors.Is(err, errAgentGone) {
			u.println("  O agente cancelou este pedido.")
			time.Sleep(1500 * time.Millisecond)
			return Response{}, nil
		}
		if err != nil {
			return Response{}, err
		}
		if ev == evCancel {
			return u.cancelled()
		}
		v = strings.TrimSpace(v)
		if v == "" {
			u.println("  " + dim + "Vazio. Cole o valor, ou Esc para cancelar." + reset)
			continue
		}
		st, err := vault.Open()
		if err != nil {
			return Response{}, err
		}
		if err := st.Set(req.Scope, req.Name, v); err != nil {
			return Response{}, err
		}
		return Response{Status: Stored}, nil
	}
}

func (u *ui) confirm(req Request) (Response, error) {
	u.header(req.Title)
	u.field("Projeto", req.Project)
	for _, l := range req.Lines {
		u.println("  " + l)
	}
	u.println("")
	u.println("  " + bold + "Enter" + reset + " confirma.  " + bold + "Esc" + reset + " cancela.")
	v, ev, err := u.readLine(false, 8)
	if errors.Is(err, errAgentGone) {
		u.println("  O agente cancelou este pedido.")
		time.Sleep(1500 * time.Millisecond)
		return Response{}, nil
	}
	if err != nil {
		return Response{}, err
	}
	if ev == evCancel || strings.EqualFold(strings.TrimSpace(v), "n") {
		return u.cancelled()
	}
	return Response{Status: Confirmed}, nil
}

// cancelled lets the person leave a note for the agent, refusing anything that looks like a key.
func (u *ui) cancelled() (Response, error) {
	u.println("")
	u.println("  Cancelado. Quer dizer algo à IA? " + dim + "(opcional)" + reset)
	u.println("  " + dim + "Ex.: \"use a key de teste\", \"pule esta etapa\". Enter envia · Esc pula." + reset)
	for {
		msg, ev, err := u.readLine(false, 500)
		if err != nil || ev == evCancel {
			return Response{Status: Cancelled}, nil
		}
		msg = strings.TrimSpace(msg)
		if looksLikeSecret(msg) {
			u.println("  " + red + "Isso parece uma key; não vou enviar para a IA." + reset + " Escreva de outro jeito ou Esc.")
			continue
		}
		return Response{Status: Cancelled, Message: msg}, nil
	}
}

func looksLikeSecret(msg string) bool {
	if msg == "" {
		return false
	}
	var known []vault.Secret
	if st, err := vault.Open(); err == nil {
		if d, err := st.Load(); err == nil {
			known = d.All()
		}
	}
	if mask.New(known).All(msg) != msg {
		return true
	}
	for _, w := range strings.Fields(msg) {
		if len(w) < 24 || strings.Contains(w, "://") {
			continue
		}
		var letters, digits bool
		for _, r := range w {
			letters = letters || unicode.IsLetter(r)
			digits = digits || unicode.IsDigit(r)
		}
		if letters && digits {
			return true
		}
	}
	return false
}

func (u *ui) done(r Response) {
	switch r.Status {
	case Stored:
		u.println("  " + green + "✓ Salvo." + reset + " Pode voltar ao agente.")
	case Confirmed:
		u.println("  " + green + "✓ Confirmado." + reset)
	default:
		u.println("  Avisei a IA. Fechando...")
	}
	u.restore()
	time.Sleep(1200 * time.Millisecond)
}

func (u *ui) fail(err error) {
	u.println("")
	u.println("  " + red + "Erro: " + err.Error() + reset)
	u.println("  " + dim + "Enter fecha." + reset)
	select {
	case <-u.chunks:
	case <-time.After(30 * time.Second):
	}
	u.restore()
}
