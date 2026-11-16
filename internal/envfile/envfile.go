// Package envfile reads and rewrites dotenv files, keeping comments and order.
package envfile

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const RefPrefix = "cofre://"

var (
	keyRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)
	secretRe = regexp.MustCompile(`(?i)(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|DSN|PRIVATE|CREDENTIAL|AUTH|DATABASE_URL|REDIS_URL|_URI$|WEBHOOK)`)
	plainRe  = regexp.MustCompile(`^[A-Za-z0-9_./:@%+,=~-]*$`)
)

// Entry is one variable; Start/End are the raw lines it spans.
type Entry struct {
	Key, Value string
	Export     bool
	Start, End int
}

type File struct {
	Path    string
	Lines   []string
	Entries []Entry
	CRLF    bool
}

// Ref returns the secret name when value is a cofre reference.
func Ref(value string) (string, bool) {
	if !strings.HasPrefix(value, RefPrefix) {
		return "", false
	}
	return strings.TrimPrefix(value, RefPrefix), true
}

// LooksSecret reports whether a variable name suggests a credential.
func LooksSecret(key string) bool { return secretRe.MatchString(key) }

// IsExample reports whether path is a template meant to be committed.
func IsExample(path string) bool {
	b := strings.ToLower(filepath.Base(path))
	for _, s := range []string{"example", "sample", "template", "dist", "defaults"} {
		if strings.Contains(b, s) {
			return true
		}
	}
	return false
}

// IsEnvName reports whether a file name is a dotenv file (.env, .env.local, prod.env).
func IsEnvName(path string) bool {
	b := strings.ToLower(filepath.Base(path))
	return b == ".env" || strings.HasPrefix(b, ".env.") || strings.HasSuffix(b, ".env")
}

func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := Parse(string(b))
	f.Path = path
	return f, nil
}

func Parse(text string) *File {
	f := &File{CRLF: strings.Contains(text, "\r\n")}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	f.Lines = strings.Split(text, "\n")
	if len(f.Lines) > 0 && f.Lines[len(f.Lines)-1] == "" {
		f.Lines = f.Lines[:len(f.Lines)-1]
	}
	for i := 0; i < len(f.Lines); i++ {
		line := strings.TrimSpace(f.Lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		export := false
		if rest, ok := strings.CutPrefix(line, "export "); ok {
			export, line = true, strings.TrimSpace(rest)
		}
		key, raw, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !keyRe.MatchString(key) {
			continue
		}
		raw = strings.TrimLeft(raw, " \t")
		e := Entry{Key: key, Export: export, Start: i, End: i}
		switch {
		case strings.HasPrefix(raw, `"`) || strings.HasPrefix(raw, `'`):
			q := raw[:1]
			body := raw[1:]
			// a quoted value may span lines (PEM keys)
			for !closes(body, q) && e.End+1 < len(f.Lines) {
				e.End++
				body += "\n" + f.Lines[e.End]
			}
			if j := closeIndex(body, q); j >= 0 {
				body = body[:j]
			}
			if q == `"` {
				body = unescapeDouble(body)
			}
			e.Value = body
		default:
			if j := strings.Index(raw, " #"); j >= 0 {
				raw = raw[:j]
			}
			e.Value = strings.TrimSpace(raw)
		}
		f.Entries = append(f.Entries, e)
		i = e.End
	}
	return f
}

func closeIndex(body, q string) int {
	for i := 0; i < len(body); i++ {
		if q == `"` && body[i] == '\\' {
			i++
			continue
		}
		if body[i:i+1] == q {
			return i
		}
	}
	return -1
}

func closes(body, q string) bool { return closeIndex(body, q) >= 0 }

func unescapeDouble(s string) string {
	r := strings.NewReplacer(`\n`, "\n", `\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`")
	return r.Replace(s)
}

// Get returns the last value of key (dotenv semantics: later wins).
func (f *File) Get(key string) (string, bool) {
	for i := len(f.Entries) - 1; i >= 0; i-- {
		if f.Entries[i].Key == key {
			return f.Entries[i].Value, true
		}
	}
	return "", false
}

// Map returns key -> value, later entries winning.
func (f *File) Map() map[string]string {
	m := map[string]string{}
	for _, e := range f.Entries {
		m[e.Key] = e.Value
	}
	return m
}

// Refs returns env var -> secret name for every cofre reference.
func (f *File) Refs() map[string]string {
	out := map[string]string{}
	for k, v := range f.Map() {
		if name, ok := Ref(v); ok {
			out[k] = name
		}
	}
	return out
}

// Set replaces key's value in place (all occurrences collapse to the last) or appends it.
func (f *File) Set(key, value string) {
	idx := -1
	for i := len(f.Entries) - 1; i >= 0; i-- {
		if f.Entries[i].Key == key {
			idx = i
			break
		}
	}
	line := key + "=" + Quote(value)
	if idx < 0 {
		f.Lines = append(f.Lines, line)
		f.Entries = append(f.Entries, Entry{Key: key, Value: value, Start: len(f.Lines) - 1, End: len(f.Lines) - 1})
		return
	}
	e := f.Entries[idx]
	if e.Export {
		line = "export " + line
	}
	newLines := append([]string{}, f.Lines[:e.Start]...)
	newLines = append(newLines, line)
	newLines = append(newLines, f.Lines[e.End+1:]...)
	path, crlf := f.Path, f.CRLF
	*f = *Parse(strings.Join(newLines, "\n") + "\n")
	f.Path, f.CRLF = path, crlf
}

// Quote renders a value so dotenv loaders, docker compose and `source` all read it back
// literally: bare when safe, single quotes otherwise, double quotes only when it holds '.
func Quote(v string) string {
	if v != "" && plainRe.MatchString(v) {
		return v
	}
	if !strings.Contains(v, "'") && !strings.Contains(v, "\n") {
		return "'" + v + "'"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`", "\n", `\n`)
	return `"` + r.Replace(v) + `"`
}

// String renders the file with its original line endings.
func (f *File) String() string {
	nl := "\n"
	if f.CRLF {
		nl = "\r\n"
	}
	if len(f.Lines) == 0 {
		return ""
	}
	return strings.Join(f.Lines, nl) + nl
}

// Save writes the file atomically, keeping its permissions.
func (f *File) Save() error {
	if f.Path == "" {
		return errors.New("envfile: no path")
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(f.Path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".cofre-env-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(f.String()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}

// Candidates lists the entries `cofre import` should move into the vault:
// real (non-reference, non-empty) values whose name looks secret, or all when all is set.
func (f *File) Candidates(all bool) []string {
	var out []string
	for k, v := range f.Map() {
		if v == "" {
			continue
		}
		if _, isRef := Ref(v); isRef {
			continue
		}
		if all || LooksSecret(k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Discover returns the dotenv files a run in dir loads: .env then .env.local.
func Discover(dir string) []string {
	var out []string
	for _, n := range []string{".env", ".env.local"} {
		p := filepath.Join(dir, n)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			out = append(out, p)
		}
	}
	return out
}
