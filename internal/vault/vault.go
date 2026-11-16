// Package vault keeps secrets in a file encrypted with AES-256-GCM. The 32-byte
// master key lives in the OS credential store (Windows Credential Manager,
// macOS Keychain, Secret Service); the file alone is useless.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
)

const (
	keyringService = "cofre"
	keyringUser    = "master-key"
	Global         = "global"
	magic          = "COFRE1"
)

var (
	ErrNoKey    = errors.New("o cofre do sistema não está acessível (no sandbox do Codex use a ferramenta run_with_secrets)")
	ErrLostKey  = errors.New("a chave-mestra sumiu do cofre do sistema; restaure o backup com `cofre restore`")
	ErrCorrupt  = errors.New("arquivo do cofre corrompido ou de outra chave")
	ErrBadName  = errors.New("nome inválido: use MAIÚSCULAS_COM_UNDERSCORE (ex.: OPENAI_API_KEY)")
	nameRe      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
	targetRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	lockTimeout = 10 * time.Second
)

// ValidName reports whether s can be a secret name.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// ValidTarget reports whether s can be a deploy target name.
func ValidTarget(s string) bool { return targetRe.MatchString(s) }

type Entry struct {
	Value   string    `json:"v"`
	Updated time.Time `json:"u"`
}

type Data struct {
	Version int                         `json:"version"`
	Scopes  map[string]map[string]Entry `json:"scopes"`
	Trusted map[string]time.Time        `json:"trusted"`
}

// Secret is a name/value pair, used to build maskers.
type Secret struct{ Name, Value string }

type Store struct {
	dir string
	key []byte
}

// Dir is where cofre keeps its files. COFRE_HOME overrides it (tests).
func Dir() string {
	if d := os.Getenv("COFRE_HOME"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" { // Codex hooks run with an empty environment
			if u, err := user.Current(); err == nil {
				base = filepath.Join(u.HomeDir, "AppData", "Local")
			}
		}
		return filepath.Join(base, "cofre")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		if u, uerr := user.Current(); uerr == nil {
			base = filepath.Join(u.HomeDir, ".config")
		}
	}
	return filepath.Join(base, "cofre")
}

func (s *Store) file() string { return filepath.Join(s.dir, "vault.bin") }

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// Open loads the master key, creating key and vault on first use.
func Open() (*Store, error) {
	dir := Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	ownerFile := filepath.Join(dir, "owner")
	// A sandbox (Codex runs commands as another Windows user) sees the files but
	// not the owner's credential store: say so instead of "key lost".
	if b, err := os.ReadFile(ownerFile); err == nil {
		if owner, me := strings.TrimSpace(string(b)), currentUser(); owner != "" && me != "" && !strings.EqualFold(owner, me) {
			return nil, ErrNoKey
		}
	}
	enc, err := keyring.Get(keyringService, keyringUser)
	switch {
	case err == nil:
		s.key, err = base64.StdEncoding.DecodeString(enc)
		if err != nil || len(s.key) != 32 {
			return nil, ErrCorrupt
		}
		return s, nil
	case errors.Is(err, keyring.ErrNotFound):
		if _, statErr := os.Stat(s.file()); statErr == nil {
			return nil, ErrLostKey
		}
		s.key = make([]byte, 32)
		if _, err := rand.Read(s.key); err != nil {
			return nil, err
		}
		if err := keyring.Set(keyringService, keyringUser, base64.StdEncoding.EncodeToString(s.key)); err != nil {
			return nil, ErrNoKey
		}
		_ = os.WriteFile(ownerFile, []byte(currentUser()), 0o600)
		return s, s.save(&Data{Version: 1})
	default:
		return nil, ErrNoKey
	}
}

// Exists reports whether a vault was ever created on this machine (no keyring access).
func Exists() bool {
	_, err := os.Stat(filepath.Join(Dir(), "vault.bin"))
	return err == nil
}

func (s *Store) Load() (*Data, error) {
	b, err := os.ReadFile(s.file())
	if errors.Is(err, os.ErrNotExist) {
		return &Data{Version: 1}, nil
	}
	if err != nil {
		return nil, err
	}
	d, err := decrypt(s.key, b)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func decrypt(key, b []byte) (*Data, error) {
	if len(b) < len(magic)+12 || string(b[:len(magic)]) != magic {
		return nil, ErrCorrupt
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := b[len(magic) : len(magic)+12]
	plain, err := gcm.Open(nil, nonce, b[len(magic)+12:], []byte(magic))
	if err != nil {
		return nil, ErrCorrupt
	}
	var d Data
	if err := json.Unmarshal(plain, &d); err != nil {
		return nil, ErrCorrupt
	}
	return &d, nil
}

func encrypt(key []byte, d *Data) ([]byte, error) {
	plain, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(magic), nonce...)
	return gcm.Seal(out, nonce, plain, []byte(magic)), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Store) save(d *Data) error {
	b, err := encrypt(s.key, d)
	if err != nil {
		return err
	}
	return writeAtomic(s.file(), b)
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vault-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Update runs fn on the vault under an exclusive lock and saves the result.
func (s *Store) Update(fn func(*Data) error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	d, err := s.Load()
	if err != nil {
		return err
	}
	if err := fn(d); err != nil {
		return err
	}
	return s.save(d)
}

func (s *Store) lock() (func(), error) {
	path := filepath.Join(s.dir, "vault.lock")
	deadline := time.Now().Add(lockTimeout)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		if st, serr := os.Stat(path); serr == nil && time.Since(st.ModTime()) > 30*time.Second {
			os.Remove(path) // left behind by a crashed process
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("cofre ocupado por outro processo (%s)", path)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Set stores a value in a scope.
func (s *Store) Set(scope, name, value string) error {
	if !ValidName(name) {
		return ErrBadName
	}
	if value == "" {
		return errors.New("valor vazio")
	}
	return s.Update(func(d *Data) error {
		if d.Scopes == nil {
			d.Scopes = map[string]map[string]Entry{}
		}
		if d.Scopes[scope] == nil {
			d.Scopes[scope] = map[string]Entry{}
		}
		d.Scopes[scope][name] = Entry{Value: value, Updated: time.Now().UTC()}
		return nil
	})
}

// Remove deletes a name from a scope; it reports whether it existed.
func (s *Store) Remove(scope, name string) (bool, error) {
	found := false
	err := s.Update(func(d *Data) error {
		if _, ok := d.Scopes[scope][name]; ok {
			delete(d.Scopes[scope], name)
			if len(d.Scopes[scope]) == 0 {
				delete(d.Scopes, scope)
			}
			found = true
		}
		return nil
	})
	return found, err
}

// Lookup resolves name through the scopes in order (e.g. target, project, global).
func (d *Data) Lookup(name string, scopes ...string) (Entry, string, bool) {
	for _, sc := range scopes {
		if e, ok := d.Scopes[sc][name]; ok {
			return e, sc, true
		}
	}
	return Entry{}, "", false
}

// All returns every stored secret, for masking: a value known anywhere is masked everywhere.
func (d *Data) All() []Secret {
	var out []Secret
	for _, names := range d.Scopes {
		for n, e := range names {
			out = append(out, Secret{Name: n, Value: e.Value})
		}
	}
	return out
}

// Names lists the names visible from the given scopes, sorted, without values.
func (d *Data) Names(scopes ...string) []string {
	seen := map[string]bool{}
	for _, sc := range scopes {
		for n := range d.Scopes[sc] {
			seen[n] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ProjectRoot walks up from dir to the nearest folder holding .cofre.toml or .git.
func ProjectRoot(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	for cur := abs; ; {
		for _, marker := range []string{".cofre.toml", ".git"} {
			if _, err := os.Stat(filepath.Join(cur, marker)); err == nil {
				return cur
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		cur = parent
	}
}

// ProjectScope is the scope key of a project folder.
func ProjectScope(root string) string {
	p := filepath.Clean(root)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return "project:" + filepath.ToSlash(p)
}

// TargetScope holds the values one deploy target uses instead of the project's.
func TargetScope(root, target string) string { return ProjectScope(root) + "#" + target }

// ScopeLabel turns a scope key into something short a person reads.
func ScopeLabel(scope string) string {
	if scope == Global {
		return "global"
	}
	p := strings.TrimPrefix(scope, "project:")
	base, target, _ := strings.Cut(p, "#")
	label := filepath.Base(filepath.FromSlash(base))
	if target != "" {
		label += " (" + target + ")"
	}
	return label
}

// IsTrusted / Trust record deploy target fingerprints a person confirmed.
func (d *Data) IsTrusted(fp string) bool { _, ok := d.Trusted[fp]; return ok }

func (s *Store) Trust(fp string) error {
	return s.Update(func(d *Data) error {
		if d.Trusted == nil {
			d.Trusted = map[string]time.Time{}
		}
		d.Trusted[fp] = time.Now().UTC()
		return nil
	})
}

// Backup writes the vault re-encrypted with a key derived from a passphrase.
func (s *Store) Backup(path, passphrase string) error {
	d, err := s.Load()
	if err != nil {
		return err
	}
	return writeBackup(path, passphrase, d)
}

// Restore replaces the vault with a backup, creating a new master key when the old one is gone.
func Restore(path, passphrase string) (int, error) {
	d, err := readBackup(path, passphrase)
	if err != nil {
		return 0, err
	}
	dir := Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return 0, err
	}
	if err := keyring.Set(keyringService, keyringUser, base64.StdEncoding.EncodeToString(key)); err != nil {
		return 0, ErrNoKey
	}
	s := &Store{dir: dir, key: key}
	_ = os.WriteFile(filepath.Join(dir, "owner"), []byte(currentUser()), 0o600)
	return len(d.All()), s.save(d)
}
