// Package pane opens a terminal pane beside the agent where the person types a
// secret or confirms a deploy. The value goes straight from the pane process into
// the vault; the agent's process only ever learns the outcome.
package pane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RubsNeto/cofre/internal/vault"
)

const (
	KindSecret  = "secret"
	KindConfirm = "confirm"

	Stored    = "stored"
	Confirmed = "confirmed"
	Cancelled = "cancelled"
	Closed    = "closed"
)

type Request struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Project string   `json:"project"`
	Scope   string   `json:"scope,omitempty"`
	Name    string   `json:"name,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Exists  bool     `json:"exists,omitempty"`
	Title   string   `json:"title,omitempty"`
	Lines   []string `json:"lines,omitempty"`
}

type Response struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

var (
	startGrace = 25 * time.Second // a new pane can take a while to appear
	staleAfter = 6 * time.Second  // heartbeat older than this: pane was closed
	maxWait    = 15 * time.Minute
)

func dir() string {
	d := filepath.Join(vault.Dir(), "requests")
	_ = os.MkdirAll(d, 0o700)
	return d
}

func path(id, ext string) string { return filepath.Join(dir(), id+"."+ext) }

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "req-" + hex.EncodeToString(b)
}

func validID(id string) bool {
	if !strings.HasPrefix(id, "req-") || len(id) != 28 {
		return false
	}
	_, err := hex.DecodeString(id[4:])
	return err == nil
}

func writeJSON(p string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Ask opens a pane for req and waits for the person. ctx cancellation (the agent
// gave up, the person pressed Esc in the agent) closes the pane.
func Ask(ctx context.Context, req Request) (Response, error) {
	req.ID = newID()
	defer cleanup(req.ID)
	if err := writeJSON(path(req.ID, "req"), req); err != nil {
		return Response{}, err
	}
	if err := open(req.ID); err != nil {
		return Response{}, fmt.Errorf("não consegui abrir o painel (%v); peça ao usuário para rodar em outro terminal: cofre answer %s", err, req.ID)
	}
	return wait(ctx, req.ID)
}

func wait(ctx context.Context, id string) (Response, error) {
	started := time.Now()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if b, err := os.ReadFile(path(id, "resp")); err == nil {
			var r Response
			if err := json.Unmarshal(b, &r); err != nil {
				return Response{}, err
			}
			return r, nil
		}
		st, err := os.Stat(path(id, "alive"))
		switch {
		case err != nil && time.Since(started) > startGrace:
			return Response{}, errors.New("o painel não abriu a tempo; peça ao usuário para rodar em outro terminal: cofre answer " + id)
		case err == nil && time.Since(st.ModTime()) > staleAfter:
			return Response{Status: Closed}, nil
		case time.Since(started) > maxWait:
			_ = os.WriteFile(path(id, "cancel"), nil, 0o600)
			return Response{Status: Closed, Message: "tempo esgotado"}, nil
		}
		select {
		case <-ctx.Done():
			_ = os.WriteFile(path(id, "cancel"), nil, 0o600)
			return Response{Status: Cancelled, Message: "pedido interrompido no agente"}, nil
		case <-tick.C:
		}
	}
}

func cleanup(id string) {
	for _, ext := range []string{"req", "resp", "alive"} {
		os.Remove(path(id, ext))
	}
	// the cancel marker stays a moment so a pane that is still starting sees it
	time.AfterFunc(10*time.Second, func() { os.Remove(path(id, "cancel")) })
}

// Serve runs inside the pane: it shows the request and writes the response.
func Serve(id string) error {
	if !validID(id) {
		return errors.New("pedido inválido")
	}
	b, err := os.ReadFile(path(id, "req"))
	if err != nil {
		return errors.New("este pedido já terminou ou não existe")
	}
	var req Request
	if err := json.Unmarshal(b, &req); err != nil {
		return err
	}
	stop := heartbeat(id)
	defer stop()

	ui := newUI(id)
	var resp Response
	switch req.Kind {
	case KindSecret:
		resp, err = ui.secret(req)
	case KindConfirm:
		resp, err = ui.confirm(req)
	default:
		err = errors.New("tipo de pedido desconhecido")
	}
	if err != nil {
		ui.fail(err)
		return err
	}
	if resp.Status == "" { // the agent cancelled while the pane was open
		return nil
	}
	if err := writeJSON(path(id, "resp"), resp); err != nil {
		return err
	}
	ui.done(resp)
	return nil
}

// heartbeat tells the waiting agent the pane is still open.
func heartbeat(id string) func() {
	p := path(id, "alive")
	_ = os.WriteFile(p, nil, 0o600)
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-t.C:
				_ = os.Chtimes(p, now, now)
			}
		}
	}()
	return func() { close(done); os.Remove(p) }
}

func agentCancelled(id string) bool {
	_, err := os.Stat(path(id, "cancel"))
	return err == nil
}
