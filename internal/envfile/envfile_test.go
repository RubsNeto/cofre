package envfile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const sample = `# comment stays
DJANGO_DEBUG=True
export API_KEY="abc def"
DB_PASSWORD='p@ss # not comment'
URL=http://x.test/a # trailing comment
REF=cofre://OPENAI_API_KEY
EMPTY=
PEM="-----BEGIN KEY-----
line2
-----END KEY-----"
API_KEY=second-wins
`

func TestParse(t *testing.T) {
	f := Parse(sample)
	want := map[string]string{
		"DJANGO_DEBUG": "True",
		"API_KEY":      "second-wins",
		"DB_PASSWORD":  "p@ss # not comment",
		"URL":          "http://x.test/a",
		"REF":          "cofre://OPENAI_API_KEY",
		"EMPTY":        "",
		"PEM":          "-----BEGIN KEY-----\nline2\n-----END KEY-----",
	}
	if got := f.Map(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Map:\n got %#v\nwant %#v", got, want)
	}
	if r := f.Refs(); r["REF"] != "OPENAI_API_KEY" || len(r) != 1 {
		t.Fatalf("Refs = %v", r)
	}
	if c := f.Candidates(false); !reflect.DeepEqual(c, []string{"API_KEY", "DB_PASSWORD"}) {
		t.Fatalf("Candidates = %v", c)
	}
}

func TestSetKeepsRestAndRoundTrips(t *testing.T) {
	f := Parse(sample)
	f.Set("DB_PASSWORD", "cofre://DB_PASSWORD")
	f.Set("PEM", "cofre://PEM")
	f.Set("NEW_TOKEN", "cofre://NEW_TOKEN")
	out := f.String()
	if !strings.HasPrefix(out, "# comment stays\nDJANGO_DEBUG=True\n") {
		t.Fatalf("lost head:\n%s", out)
	}
	if strings.Contains(out, "p@ss") || strings.Contains(out, "line2") {
		t.Fatalf("old values survived:\n%s", out)
	}
	g := Parse(out)
	if g.Map()["DB_PASSWORD"] != "cofre://DB_PASSWORD" || g.Map()["NEW_TOKEN"] != "cofre://NEW_TOKEN" || g.Map()["URL"] != "http://x.test/a" {
		t.Fatalf("round trip:\n%s", out)
	}
}

func TestQuoteRoundTrip(t *testing.T) {
	for _, v := range []string{"plain-Value_1", "has space", "it's", `dq"and$var`, "multi\nline", "a#b", "`tick`"} {
		f := Parse("K=" + Quote(v) + "\n")
		if got := f.Map()["K"]; got != v {
			t.Errorf("Quote(%q) -> %q read back %q", v, Quote(v), got)
		}
	}
}

func TestCRLFAndSave(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	if err := os.WriteFile(p, []byte("A_TOKEN=x1234567\r\nB=2\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Set("A_TOKEN", "cofre://A_TOKEN")
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "A_TOKEN=cofre://A_TOKEN\r\nB=2\r\n" {
		t.Fatalf("got %q", b)
	}
	if d := Discover(dir); len(d) != 1 {
		t.Fatalf("Discover = %v", d)
	}
}

func TestNames(t *testing.T) {
	for p, want := range map[string]bool{".env": true, ".env.local": true, "prod.env": true, "env.go": false, "x.environment": false} {
		if IsEnvName(p) != want {
			t.Errorf("IsEnvName(%q) != %v", p, want)
		}
	}
	if !IsExample(".env.example") || IsExample(".env.local") {
		t.Error("IsExample")
	}
}
