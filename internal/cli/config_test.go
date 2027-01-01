package cli

import (
	"flag"
	"strings"
	"testing"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func TestApplyConfig(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	addr := fs.String("addr", "default", "")
	dev := fs.Bool("dev", false, "")
	var admins multi
	fs.Var(&admins, "admin", "")
	if err := fs.Parse([]string{"-addr", "cmdline"}); err != nil {
		t.Fatal(err)
	}
	cfg := "# comment\n\naddr = from-file\ndev = true\nadmin = alice\nadmin = \"bob\"\n"
	if err := ApplyConfig(fs, []byte(cfg), "t"); err != nil {
		t.Fatal(err)
	}
	if *addr != "cmdline" || !*dev || admins.String() != "alice,bob" {
		t.Fatalf("addr=%s dev=%v admins=%v", *addr, *dev, admins)
	}
	for _, bad := range []string{"nosuch = 1\n", "garbage line\n", "config = other.conf\n", "dev = maybe\n"} {
		fs := flag.NewFlagSet("y", flag.ContinueOnError)
		fs.Bool("dev", false, "")
		fs.String("config", "", "")
		if err := ApplyConfig(fs, []byte(bad), "t"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func FuzzApplyConfig(f *testing.F) {
	f.Add([]byte("addr = x\n# c\nadmin = 'y'\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs := flag.NewFlagSet("f", flag.ContinueOnError)
		fs.String("addr", "", "")
		var admins multi
		fs.Var(&admins, "admin", "")
		_ = ApplyConfig(fs, b, "fuzz")
	})
}
