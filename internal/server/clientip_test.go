package server

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	cases := []struct {
		remote, xff string
		trusted     []netip.Prefix
		want        string
	}{
		{"203.0.113.5:1234", "198.51.100.1", trusted, "203.0.113.5"},                 // 신뢰하지 않는 직접 연결: XFF 무시
		{"10.1.2.3:443", "198.51.100.1", trusted, "198.51.100.1"},                    // 신뢰 프록시
		{"10.1.2.3:443", "1.2.3.4, 198.51.100.1, 10.9.9.9", trusted, "198.51.100.1"}, // 왼쪽 위조 값은 무시, 프록시 홉 건너뜀
		{"10.1.2.3:443", "", trusted, "10.1.2.3"},                                    // 헤더 없음
		{"10.1.2.3:443", "garbage", trusted, "10.1.2.3"},                             // 깨진 값
		{"10.1.2.3:443", "198.51.100.1", nil, "10.1.2.3"},                            // 설정 없음 = 기본 무시
		{"[::1]:443", "2001:db8::7", trusted, "2001:db8::7"},
		{"10.1.2.3:443", "::ffff:198.51.100.1", trusted, "198.51.100.1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := clientIP(r, c.trusted); got != c.want {
			t.Errorf("remote=%s xff=%q: got %s want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestAgentFamily(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36":               "Chrome · Windows",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0":     "Edge · Windows",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/604.1": "Safari · iOS",
		"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0":                                                    "Firefox · Linux",
		"": "",
	}
	for ua, want := range cases {
		if got := agentFamily(ua); got != want {
			t.Errorf("%q → %q, want %q", ua, got, want)
		}
	}
}
