// Package mask replaces secret values, and the encodings they commonly leak
// in, with [cofre:NAME] before text reaches an agent.
package mask

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RubsNeto/cofre/internal/vault"
)

// MinLen: shorter values (ports, "true") are not masked; they match too much text.
const MinLen = 8

const Hidden = "[cofre:oculto]"

type needle struct{ text, label string }

type Masker struct {
	replacer *strings.Replacer
	maxLen   int
}

// New builds a masker for the given secrets. Values below MinLen are skipped.
func New(secrets []vault.Secret) *Masker {
	var ns []needle
	seen := map[string]bool{}
	for _, s := range secrets {
		if len(s.Value) < MinLen {
			continue
		}
		label := "[cofre:" + s.Name + "]"
		for _, v := range variants(s.Value) {
			if !seen[v] {
				seen[v] = true
				ns = append(ns, needle{v, label})
			}
		}
	}
	// Longest first, so a value's encoding wins over a shorter value it contains.
	sort.Slice(ns, func(i, j int) bool { return len(ns[i].text) > len(ns[j].text) })
	m := &Masker{}
	pairs := make([]string, 0, 2*len(ns))
	for _, n := range ns {
		pairs = append(pairs, n.text, n.label)
		if len(n.text) > m.maxLen {
			m.maxLen = len(n.text)
		}
	}
	if len(pairs) > 0 {
		m.replacer = strings.NewReplacer(pairs...)
	}
	return m
}

func variants(v string) []string {
	out := []string{v, hex.EncodeToString([]byte(v)), strings.ToUpper(hex.EncodeToString([]byte(v)))}
	add := func(s string) {
		if s != v && len(s) >= MinLen {
			out = append(out, s)
		}
	}
	add(url.QueryEscape(v))
	add(url.PathEscape(v))
	if j, err := json.Marshal(v); err == nil {
		add(string(j[1 : len(j)-1]))
	}
	// base64 at the three byte alignments a value can sit at inside a larger blob:
	// only the 4-char groups made purely of the value's bytes are stable.
	for k := 0; k < 3; k++ {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			full := enc.EncodeToString([]byte(strings.Repeat("\x00", k) + v))
			lo, hi := 0, len(full)-4
			if k > 0 {
				lo = 4
			}
			if hi-lo >= 12 {
				out = append(out, full[lo:hi])
			}
			if k == 0 {
				add(strings.TrimRight(full, "="))
			}
		}
	}
	return out
}

// Values masks only known secret values; safe for source code and structured output.
func (m *Masker) Values(s string) string {
	if m == nil || m.replacer == nil {
		return s
	}
	return m.replacer.Replace(s)
}

var (
	// Well-known credential formats, masked even when the vault does not know them.
	tokenRe = regexp.MustCompile(strings.Join([]string{
		`sk-(?:proj-|ant-[a-z0-9]+-|svcacct-)?[A-Za-z0-9_-]{20,}`,
		`gh[pousr]_[A-Za-z0-9]{30,}`,
		`github_pat_[A-Za-z0-9_]{40,}`,
		`glpat-[A-Za-z0-9_-]{20,}`,
		`\bA(?:KIA|SIA)[0-9A-Z]{16}\b`,
		`xox[abprs]-[A-Za-z0-9-]{10,}`,
		`AIza[0-9A-Za-z_-]{35}`,
		`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}`,
		`\bAPP_USR-[0-9A-Za-z-]{20,}`,
		`\$aact_[A-Za-z0-9_]{20,}`,
		`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`,
		`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`,
	}, "|"))
	// Password inside a URL: scheme://user:PASSWORD@host
	urlCredRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s/]{3,})(@)`)
	// NAME=value lines whose name says secret. The value must run to the end of
	// the line and hold no code characters, so `KEY = os.environ["KEY"]` stays intact.
	assignRe     = regexp.MustCompile(`(?im)^(\s*(?:export\s+|set\s+|\$env:)?[A-Za-z0-9_.-]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|DSN|PRIVATE|CREDENTIALS?|AUTH)[A-Za-z0-9_]*\s*[=:]\s*["']?)([^\s"'(),\[\]{}<>$%]{8,})(["']?[ \t]*\r?)$`)
	jsonAssignRe = regexp.MustCompile(`(?i)("[A-Za-z0-9_.-]*(?:key|secret|token|password|passwd|pwd|dsn|private|credentials?)[A-Za-z0-9_]*"\s*:\s*")([^"\\]{8,})(")`)
)

// Tokens masks known values plus well-known credential formats. Used on tool
// output the agent reads, where rewriting code-looking text would break edits.
func (m *Masker) Tokens(s string) string {
	s = m.Values(s)
	s = tokenRe.ReplaceAllStringFunc(s, func(t string) string {
		if strings.HasPrefix(t, "[cofre:") {
			return t
		}
		return Hidden
	})
	return urlCredRe.ReplaceAllString(s, "${1}"+Hidden+"${3}")
}

// All masks values, credential formats and secret-looking assignments. Used on
// command output streams (`cofre run`, `cofre mask`).
func (m *Masker) All(s string) string {
	s = m.Tokens(s)
	s = assignRe.ReplaceAllStringFunc(s, func(line string) string {
		parts := assignRe.FindStringSubmatch(line)
		if strings.HasPrefix(parts[2], "cofre://") || strings.HasPrefix(parts[2], "[cofre:") {
			return line
		}
		return parts[1] + Hidden + parts[3]
	})
	return jsonAssignRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := jsonAssignRe.FindStringSubmatch(m)
		if strings.HasPrefix(parts[2], "cofre://") || strings.HasPrefix(parts[2], "[cofre:") {
			return m
		}
		return parts[1] + Hidden + parts[3]
	})
}

// Changed reports whether Tokens would alter s.
func (m *Masker) Changed(s string) bool { return m.Tokens(s) != s }

// Writer masks a stream line by line. A partial line is flushed after a short
// idle pause so prompts like "Continue? [y/N]" still show.
// shortcut: a secret split across two writes more than IdleFlush apart can leak a
// fragment; programs print a value in one write, upgrade to a held-back tail if not.
type Writer struct {
	mu    sync.Mutex
	w     io.Writer
	m     *Masker
	buf   []byte
	timer *time.Timer
	err   error
}

const IdleFlush = 150 * time.Millisecond

func (m *Masker) Writer(w io.Writer) *Writer { return &Writer{w: w, m: m} }

func (sw *Writer) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.err != nil {
		return 0, sw.err
	}
	sw.buf = append(sw.buf, p...)
	if i := lastNewline(sw.buf); i >= 0 {
		sw.emit(sw.buf[:i+1])
		sw.buf = append([]byte(nil), sw.buf[i+1:]...)
	}
	if len(sw.buf) > 0 {
		if sw.timer == nil {
			sw.timer = time.AfterFunc(IdleFlush, sw.idle)
		} else {
			sw.timer.Reset(IdleFlush)
		}
	}
	return len(p), sw.err
}

func lastNewline(b []byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == '\n' {
			return i
		}
	}
	return -1
}

func (sw *Writer) emit(b []byte) {
	if len(b) == 0 || sw.err != nil {
		return
	}
	_, sw.err = io.WriteString(sw.w, sw.m.All(string(b)))
}

func (sw *Writer) idle() {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.emit(sw.buf)
	sw.buf = nil
}

// Close flushes whatever is buffered.
func (sw *Writer) Close() error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.timer != nil {
		sw.timer.Stop()
	}
	sw.emit(sw.buf)
	sw.buf = nil
	return sw.err
}
