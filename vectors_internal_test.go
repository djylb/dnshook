package dnshook

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"
)

// Reference cases for DNS suffixes, routing, environment parsing and output.
type vectors struct {
	Domains []struct {
		In   string `json:"in"`
		Norm string `json:"norm"`
		OK   bool   `json:"ok"`
	} `json:"domains"`
	Routes []struct {
		Name    string        `json:"name"`
		Hook    string        `json:"hook"`
		Timeout time.Duration `json:"timeout"`
		Default bool          `json:"default"`
	} `json:"routes"`
	Tails []struct {
		Want   string   `json:"want"`
		Lines  []string `json:"lines"`
		Writes []string `json:"writes"`
		Max    int      `json:"max"`
	} `json:"tails"`
	Envs []struct {
		Input string   `json:"input"`
		Err   string   `json:"err"`
		Lines []string `json:"lines"`
	} `json:"envs"`
}

func TestReferenceVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/route_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err = json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	for _, d := range v.Domains {
		if got, ok := NormDomain(d.In); got != d.Norm || ok != d.OK {
			t.Errorf("NormDomain(%q) = %q, %t, want %q, %t", d.In, got, ok, d.Norm, d.OK)
		}
	}
	v.checkRoutes(t)
	v.checkOutput(t)
}

func (v vectors) checkOutput(t *testing.T) {
	t.Helper()
	for _, tc := range v.Envs {
		got, readErr := readEnv(func(string) ([]byte, error) { return []byte(tc.Input), nil }, "vars")
		var msg string
		if readErr != nil {
			msg = readErr.Error()
		}
		if msg != tc.Err || !slices.Equal(got, tc.Lines) {
			t.Errorf("readEnv(%q) = %q, %q", tc.Input, got, msg)
		}
	}
	for _, tc := range v.Tails {
		out := newTail(tc.Max, envValues(tc.Lines))
		for _, p := range tc.Writes {
			if _, err := out.Write([]byte(p)); err != nil {
				t.Fatal(err)
			}
		}
		if got := out.String(); got != tc.Want {
			t.Errorf("tail(%q) = %q, want %q", tc.Writes, got, tc.Want)
		}
	}
}

func (v vectors) checkRoutes(t *testing.T) {
	t.Helper()
	routes := Routes{
		{Name: "cf", Domains: []string{"example.com", "org.test"}, Enabled: true},
		{Name: "sub", Domains: []string{" *.A.Example.COM. "}, Enabled: true, Timeout: time.Second},
		{Name: "later", Domains: []string{"a.example.com"}, Enabled: true, Timeout: 3 * time.Second},
		{Name: "off", Domains: []string{"x.org"}},
		{Name: "lan", Enabled: true, Timeout: 9 * time.Second},
	}
	if err := routes.Validate(); err != nil {
		t.Fatal(err)
	}
	d := Definition{maxTimeout: 2 * time.Second}
	for _, tc := range v.Routes {
		routes[len(routes)-1].Enabled = tc.Default
		name, timeout, ok := routes.Match(tc.Name)
		if ok {
			timeout = d.timeout(timeout)
		}
		if name != tc.Hook || ok != (tc.Hook != "") || timeout != tc.Timeout {
			t.Errorf("Match(%q) = %q %s %t, want %q %s", tc.Name, name, timeout, ok, tc.Hook, tc.Timeout)
		}
	}
}

func TestRoutes(t *testing.T) {
	t.Parallel()
	def := Route{Name: "catch-all", Enabled: true}
	for _, bad := range []Routes{{def, def}, {{Enabled: true}}, {{Name: "bad", Enabled: true, Domains: []string{"bücher.de"}}}} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := (Routes{def, {}, {Domains: []string{"bad name"}}}).Validate(); err != nil {
		t.Fatal(err)
	}
	if !Under("*.WWW.Example.COM.", " *.example.com ") || Under("badexample.com", "example.com") || Under("a", "") {
		t.Error("unexpected label boundary")
	}
	if _, ok := NormDomain("*.example.com"); ok {
		t.Error("literal wildcard accepted")
	}
	if name, _, ok := (Routes{def, {Name: "unknown", Enabled: true, Domains: []string{"example.com"}}}).Match("example.com"); !ok || name != "unknown" {
		t.Fatal("match fell back before authorization")
	}
}

func TestDelegatedZone(t *testing.T) {
	t.Parallel()
	const child = "child"
	const zone = "_acme-challenge.example.org"
	routes := Routes{
		{Name: "parent", Domains: []string{"example.org"}, Enabled: true},
		{Name: child, Domains: []string{"*._acme-challenge.example.org."}, Enabled: true},
	}
	if ValidHost(zone) {
		t.Error("accepted DNS owner as a host")
	}
	if err := routes.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{zone: child, "TXT._ACME-challenge.example.org.": child, "other" + zone: "parent"} {
		if got, _, ok := routes.Match(name); !ok || got != want {
			t.Errorf("Match(%q) = %q, want %q", name, got, want)
		}
	}
}
