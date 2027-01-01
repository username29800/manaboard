package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"time"

	"manaboard/internal/app"
)

// TLSConfig 는 TLS 1.3 전용 + 하이브리드 PQ 키 교환만 허용하는 설정을 반환한다.
// requirePQ 가 true 면 고전 키 교환(X25519 단독 등)으로는 연결 자체를 거부한다
// ("지금 수집, 나중에 해독(HNDL)" 공격 대비). 최신 Chrome/Firefox/Edge/Safari 는 X25519MLKEM768 을 지원한다.
func TLSConfig(requirePQ bool) *tls.Config {
	curves := []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768}
	if !requirePQ {
		curves = append(curves, tls.X25519, tls.CurveP384)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
		// TLS 1.3 암호군은 Go 가 고정(AES-GCM, ChaCha20-Poly1305)하며 모두 AEAD 이다.
		SessionTicketsDisabled: true, // 0-RTT/티켓 재사용 경로 제거, 매 연결 완전 핸드셰이크
		NextProtos:             []string{"h2", "http/1.1"},
	}
}

// WriteDevCert 는 개발용 자체 서명 인증서(ECDSA P-384, localhost)를 만든다. 운영 사용 금지.
func WriteDevCert(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "manaboard dev (localhost)"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeExcl(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	return writeExcl(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

func writeExcl(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// NewHTTPServer 는 타임아웃이 설정된 http.Server 를 만든다(Slowloris 등 방어).
func NewHTTPServer(addr string, h http.Handler, requirePQ bool) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         TLSConfig(requirePQ),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute, // 큰 파일 업로드 허용
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}

// NewMetricsServer 는 모니터링 수치만 내보내는 HTTP 서버(루프백 전용, TLS 없음)를 만든다.
func NewMetricsServer(addr string, a *app.App) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(a.Metrics()))
	})
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
}
