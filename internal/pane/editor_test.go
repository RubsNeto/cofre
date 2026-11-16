package pane

import "testing"

func TestEditor(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		text  string
		event event
	}{
		{"typed+enter", "abc\r", "abc", evSubmit},
		{"paste trailing newline", "sk-123\r\n", "sk-123", evSubmit},
		{"backspace utf8", "aé\x7f\x7fb\r", "b", evSubmit},
		{"ctrl-u clears", "wrong\x15right\r", "right", evSubmit},
		{"arrows ignored", "a\x1b[Db\x1b[C\r", "ab", evSubmit},
		{"bracketed paste markers", "\x1b[200~pasted\x1b[201~\r", "pasted", evSubmit},
		{"ss3 ignored", "x\x1bOAy\r", "xy", evSubmit},
		{"ctrl-c", "abc\x03", "abc", evCancel},
		{"ctrl-d empty", "\x04", "", evCancel},
		{"tab dropped", "a\tb\r", "ab", evSubmit},
		{"lone esc pending", "abc\x1b", "abc", evPendingEsc},
	}
	for _, c := range cases {
		e := &editor{}
		if ev := e.feed([]byte(c.in)); ev != c.event || e.text() != c.text {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", c.name, e.text(), ev, c.text, c.event)
		}
	}
}

func TestEditorSplitSequenceAndMax(t *testing.T) {
	e := &editor{}
	if ev := e.feed([]byte("a\x1b")); ev != evPendingEsc {
		t.Fatal("want pending esc")
	}
	if ev := e.feed([]byte("[Bb\r")); ev != evSubmit || e.text() != "ab" {
		t.Fatalf("split CSI: %q", e.text())
	}
	m := &editor{max: 3}
	m.feed([]byte("abcdef"))
	if m.text() != "abc" {
		t.Fatalf("max: %q", m.text())
	}
	m.wipe()
	if m.text() != "" {
		t.Fatal("wipe")
	}
}
