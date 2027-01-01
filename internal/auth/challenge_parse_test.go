package auth

import (
	"testing"
	"time"
)

func TestParseChallengeMessage(t *testing.T) {
	c := &Challenge{UserID: "alice", KeyID: "k1", Origin: "https://wiki.example", Server: "srv", Expires: time.Unix(1700000000, 0)}
	c.nonce[0] = 7
	f, err := ParseChallengeMessage(c.Message())
	if err != nil {
		t.Fatal(err)
	}
	if f.Server != "srv" || f.Origin != "https://wiki.example" || f.UserID != "alice" || f.KeyID != "k1" || !f.Expires.Equal(c.Expires) {
		t.Fatalf("%+v", f)
	}
	m := c.Message()
	for _, bad := range [][]byte{nil, m[:len(m)-1], append(m, 0), []byte("manaboard-login-v1")} {
		if _, err := ParseChallengeMessage(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func FuzzParseChallengeMessage(f *testing.F) {
	c := &Challenge{UserID: "u", KeyID: "k", Origin: "o", Server: "s", Expires: time.Unix(1, 0)}
	f.Add(c.Message())
	f.Add([]byte{0, 0, 0, 255})
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseChallengeMessage(b)
	})
}
