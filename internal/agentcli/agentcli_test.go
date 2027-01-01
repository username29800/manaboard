package agentcli

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"manaboard/internal/crypto/keyfile"
)

func message(server, origin, user, kid string, exp time.Time) []byte {
	var b []byte
	put := func(s []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	put([]byte("manaboard-login-v1"))
	put([]byte(server))
	put([]byte(origin))
	put([]byte(user))
	put([]byte(kid))
	put(make([]byte, 32))
	return binary.BigEndian.AppendUint64(b, uint64(exp.Unix()))
}

func TestCheckChallenge(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	meta := keyfile.Meta{ServerID: "srv", UserID: "agent", KeyID: "k1"}
	const origin = "https://wiki.example"
	ok := message("srv", origin, "agent", "k1", now.Add(time.Minute))
	if err := CheckChallenge(ok, meta, origin, now); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string][]byte{
		"other server": message("evil", origin, "agent", "k1", now.Add(time.Minute)),
		"other origin": message("srv", "https://evil.example", "agent", "k1", now.Add(time.Minute)),
		"other user":   message("srv", origin, "root", "k1", now.Add(time.Minute)),
		"other key":    message("srv", origin, "agent", "k2", now.Add(time.Minute)),
		"expired":      message("srv", origin, "agent", "k1", now.Add(-time.Second)),
		"too long":     message("srv", origin, "agent", "k1", now.Add(time.Hour)),
		"garbage":      []byte("not a challenge"),
	} {
		if err := CheckChallenge(m, meta, origin, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://wiki.example":       "https://wiki.example",
		"https://wiki.example:8443/": "https://wiki.example:8443",
		"http://127.0.0.1:8081":      "http://127.0.0.1:8081",
		"http://localhost:8080":      "http://localhost:8080",
		"http://[::1]:9000":          "http://[::1]:9000",
	} {
		if got, err := Origin(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"http://wiki.example", "ftp://x", "https://wiki.example/sub", "https://u:p@wiki.example", "wiki.example", "https://x?q=1"} {
		if _, err := Origin(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	env := Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	if Run([]string{"help"}, env) != 0 || !strings.Contains(out.String(), "manacli login") {
		t.Fatal(out.String())
	}
	if Run([]string{"nope"}, env) != 2 || Run([]string{"read"}, env) != 2 {
		t.Fatal("usage errors should exit 2")
	}
	if Run([]string{"edit", "x", "-file", "-"}, env) != 2 { // -base 없음
		t.Fatal(errb.String())
	}
}
