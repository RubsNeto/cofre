package pane

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func fast(t *testing.T) {
	t.Setenv("COFRE_HOME", t.TempDir())
	sg, sa := startGrace, staleAfter
	startGrace, staleAfter = 400*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { startGrace, staleAfter = sg, sa })
}

func TestWaitAnswered(t *testing.T) {
	fast(t)
	id := newID()
	os.WriteFile(path(id, "alive"), nil, 0o600)
	go func() {
		time.Sleep(100 * time.Millisecond)
		writeJSON(path(id, "resp"), Response{Status: Cancelled, Message: "use a key de teste"})
	}()
	r, err := wait(context.Background(), id)
	if err != nil || r.Status != Cancelled || r.Message != "use a key de teste" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestWaitPaneClosed(t *testing.T) {
	fast(t)
	id := newID()
	os.WriteFile(path(id, "alive"), nil, 0o600)
	old := time.Now().Add(-time.Minute)
	os.Chtimes(path(id, "alive"), old, old) // heartbeat stopped: window closed with X
	r, err := wait(context.Background(), id)
	if err != nil || r.Status != Closed {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestWaitNeverOpened(t *testing.T) {
	fast(t)
	if _, err := wait(context.Background(), newID()); err == nil {
		t.Fatal("want error when the pane never starts")
	}
}

func TestAgentCancelSignalsPane(t *testing.T) {
	fast(t)
	id := newID()
	os.WriteFile(path(id, "alive"), nil, 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, _ := wait(ctx, id)
	if r.Status != Cancelled || !agentCancelled(id) {
		t.Fatalf("pane was not told: %+v", r)
	}
}

func TestIDValidation(t *testing.T) {
	if !validID(newID()) {
		t.Fatal("fresh id invalid")
	}
	for _, bad := range []string{"", "req-", "req-../../x", "req-zzzzzzzzzzzzzzzzzzzzzzzz", "x ; new-tab cmd"} {
		if validID(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLooksLikeSecret(t *testing.T) {
	keyring.MockInit() // never touch the real credential store from tests
	t.Setenv("COFRE_HOME", t.TempDir())
	for msg, want := range map[string]bool{
		"use a key de teste":                           false,
		"não tenho essa key agora, pule":               false,
		"veja https://platform.openai.com/api-keys":    false,
		"aqui: sk-proj-abcdefghijklmnopqrstuvwxyz0123": true,
		"a1b2c3d4e5f6g7h8i9j0k1l2m3":                   true,
	} {
		if got := looksLikeSecret(msg); got != want {
			t.Errorf("looksLikeSecret(%q) = %v", msg, got)
		}
	}
}
