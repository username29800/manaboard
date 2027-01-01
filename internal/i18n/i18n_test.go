package i18n

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCatalogsComplete(t *testing.T) {
	for _, l := range Languages {
		if m := MissingKeys(l); len(m) > 0 {
			t.Errorf("%s is missing %d keys: %v", l, len(m), m)
		}
	}
	for k := range en {
		if _, ok := ko[k]; !ok {
			t.Errorf("en has extra key %s", k)
		}
	}
}

func TestLookupAndNegotiation(t *testing.T) {
	if T("en", "nav.unread", 3) != "3 unread notifications" {
		t.Fatal(T("en", "nav.unread", 3))
	}
	if T("fr", "nav.login") != ko["nav.login"] || T("en", "no.such.key") != "no.such.key" {
		t.Fatal("fallback")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Language", "fr-CA, en-US;q=0.8, ko;q=0.5")
	if FromRequest(r) != "en" {
		t.Fatal("accept-language")
	}
	r.AddCookie(&http.Cookie{Name: CookieName, Value: "ko"})
	if FromRequest(r) != "ko" {
		t.Fatal("cookie wins")
	}
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.AddCookie(&http.Cookie{Name: CookieName, Value: "xx"})
	if FromRequest(r2) != Default {
		t.Fatal("bad cookie")
	}
	if len(Prefix("en", "js.")) == 0 {
		t.Fatal("prefix")
	}
}
