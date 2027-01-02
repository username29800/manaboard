// devtool 은 운영체제와 무관한 개발 작업 실행기다(표준 라이브러리만 사용).
// scripts/dev.ps1, scripts/dev.sh 는 공급망 차단 환경변수를 설정한 뒤 이 프로그램을 실행하는 얇은 래퍼다.
//
//	go run ./cmd/devtool <task> [flags]
//
// task: check | check-deps | fmt | vet | test | test-short | test-race | fuzz | wasm | build | dist |
//
//	setup | run | smoke | clean
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

const module = "manaboard"

var (
	devData  = "dev-data"
	devPass  = filepath.Join("dev-data", "dev.passphrase")
	fuzzTime = flag.String("fuzztime", "10s", "fuzz: 대상별 실행 시간")
	addr     = flag.String("addr", "", "run: 수신 주소 (기본 127.0.0.1:8443, -http 이면 127.0.0.1:8080)")
	devHTTP  = flag.Bool("http", false, "run: 루프백 http 로 제공 (자체 서명 인증서를 신뢰하지 않는 브라우저에서 화면 확인용)")
)

func listenAddr() string {
	switch {
	case *addr != "":
		return *addr
	case *devHTTP:
		return "127.0.0.1:8080"
	}
	return "127.0.0.1:8443"
}

// hardenedEnv 는 모든 go 하위 명령에 적용되는 공급망 차단 설정이다.
var hardenedEnv = []string{
	"GOPROXY=off",       // 모듈 다운로드 금지
	"GOSUMDB=off",       // 받을 모듈이 없으므로 불필요
	"GOTOOLCHAIN=local", // 다른 툴체인 자동 다운로드 금지
	"GOFLAGS=-mod=readonly -trimpath",
	"CGO_ENABLED=0", // C 의존성 금지 (test-race 에서만 예외)
	"GOEXPERIMENT=",
}

func main() {
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: devtool <check|check-deps|fmt|vet|test|test-short|test-race|fuzz|wasm|build|dist|setup|run|smoke|clean> [flags]")
	}
	if len(os.Args) < 2 {
		flag.Usage()
		os.Exit(2)
	}
	task := os.Args[1]
	flag.CommandLine.Parse(os.Args[2:])
	if err := chdirRoot(); err != nil {
		fail(err)
	}
	tasks := map[string]func() error{
		"check":      check,
		"check-deps": checkDeps,
		"fmt":        func() error { return goCmd(nil, "fmt", "./...") },
		"vet":        vet,
		"test":       func() error { return goCmd(nil, "test", "-count=1", "./...") },
		"test-short": func() error { return goCmd(nil, "test", "-short", "./...") },
		"test-race":  testRace,
		"fuzz":       fuzz,
		"wasm":       wasm,
		"build":      build,
		"dist":       dist,
		"setup":      setup,
		"run":        run,
		"smoke":      smoke,
		"clean":      clean,
	}
	f, ok := tasks[task]
	if !ok {
		flag.Usage()
		os.Exit(2)
	}
	if err := f(); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "devtool:", err)
	os.Exit(1)
}

func step(name string) { fmt.Printf("== %s\n", name) }

func chdirRoot() error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil && bytes.HasPrefix(b, []byte("module "+module)) {
			return os.Chdir(dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return errors.New("module root not found")
		}
		dir = parent
	}
}

// goCmd 는 강화된 환경으로 go 하위 명령을 실행한다. extra 는 덮어쓸 환경변수.
func goCmd(extra []string, args ...string) error {
	cmd := exec.Command("go", args...)
	cmd.Env = append(append(os.Environ(), hardenedEnv...), extra...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func goOutput(extra []string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(append(os.Environ(), hardenedEnv...), extra...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

func check() error {
	for _, f := range []func() error{checkDeps, checkFmt, vet} {
		if err := f(); err != nil {
			return err
		}
	}
	step("test")
	return goCmd(nil, "test", "-count=1", "./...")
}

func checkDeps() error {
	step("check-deps")
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		return err
	}
	if regexp.MustCompile(`(?m)^\s*require\b`).Match(mod) {
		return errors.New("go.mod 에 require 가 있습니다. 외부 의존성은 금지입니다")
	}
	if _, err := os.Stat("go.sum"); err == nil {
		return errors.New("go.sum 이 존재합니다. 외부 의존성은 금지입니다")
	}
	var bad []string
	for _, target := range [][2]string{{"windows", "amd64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "arm64"}, {"js", "wasm"}} {
		out, err := goOutput([]string{"GOOS=" + target[0], "GOARCH=" + target[1]},
			"list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...")
		if err != nil {
			return err
		}
		for _, p := range strings.Fields(out) {
			if p != module && !strings.HasPrefix(p, module+"/") {
				bad = append(bad, p)
			}
		}
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		return fmt.Errorf("비표준 의존성 발견: %v", slices.Compact(bad))
	}
	fmt.Println("ok: 표준 라이브러리 외 의존성 없음")
	return nil
}

func checkFmt() error {
	step("gofmt")
	out, err := exec.Command("gofmt", "-l", ".").Output()
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		return fmt.Errorf("gofmt 필요:\n%s", s)
	}
	return nil
}

func vet() error {
	step("vet")
	if err := goCmd(nil, "vet", "./..."); err != nil {
		return err
	}
	return goCmd([]string{"GOOS=js", "GOARCH=wasm"}, "vet", "./cmd/manakey")
}

// testRace 는 경쟁 상태 검출기를 쓴다. -race 는 cgo(C 컴파일러)가 필요하므로 테스트에서만 예외로 허용한다.
// 생성되는 바이너리는 배포되지 않으므로 "CGO 금지" 정책(배포 바이너리 대상)과 충돌하지 않는다.
func testRace() error {
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "gcc"
	}
	if _, err := exec.LookPath(cc); err != nil {
		return fmt.Errorf("-race 에는 C 컴파일러(%s)가 필요합니다. Windows 는 MinGW-w64, Linux 는 gcc 를 설치하세요", cc)
	}
	step("test -race")
	return goCmd([]string{"CGO_ENABLED=1"}, "test", "-race", "-short", "-count=1", "./...")
}

// fuzz 는 저장소의 모든 Fuzz 대상을 차례로 -fuzztime 동안 실행한다.
func fuzz() error {
	out, err := goOutput(nil, "test", "-list", "^Fuzz", "./...")
	if err != nil {
		return err
	}
	var targets []string
	sc := bufio.NewScanner(strings.NewReader(out))
	var pending []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "Fuzz"):
			pending = append(pending, line)
		case strings.HasPrefix(line, "ok "):
			pkg := strings.Fields(line)[1]
			for _, f := range pending {
				targets = append(targets, pkg+" "+f)
			}
			pending = nil
		}
	}
	if len(targets) == 0 {
		return errors.New("no fuzz targets found")
	}
	for _, t := range targets {
		pkg, name, _ := strings.Cut(t, " ")
		step("fuzz " + pkg + " " + name)
		if err := goCmd(nil, "test", "-run=^$", "-fuzz=^"+name+"$", "-fuzztime="+*fuzzTime, pkg); err != nil {
			return err
		}
	}
	return nil
}

func wasm() error {
	step("wasm")
	goroot, err := goOutput(nil, "env", "GOROOT")
	if err != nil {
		return err
	}
	src, err := os.ReadFile(filepath.Join(strings.TrimSpace(goroot), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join("web", "static", "wasm_exec.js"), src, 0o644); err != nil {
		return err
	}
	return goCmd([]string{"GOOS=js", "GOARCH=wasm"}, "build", "-ldflags=-s -w -buildid=", "-o", filepath.Join("web", "static", "manakey.wasm"), "./cmd/manakey")
}

func exe(name, goos string) string {
	if goos == "windows" {
		return name + ".exe"
	}
	return name
}

// buildFor 는 재현 가능 빌드를 수행한다: -trimpath, 빈 buildid, 고정 툴체인 → 같은 소스는 같은 해시.
func buildFor(goos, goarch, outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	env := []string{"GOOS=" + goos, "GOARCH=" + goarch}
	for _, c := range []string{"manaboard", "manactl", "manacli", "manasetup"} {
		if err := goCmd(env, "build", "-ldflags=-s -w -buildid=", "-o", filepath.Join(outDir, exe(c, goos)), "./cmd/"+c); err != nil {
			return err
		}
	}
	return nil
}

func writeSums(dir string) error {
	var sb strings.Builder
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "SHA256SUMS" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		rel, _ := filepath.Rel(dir, p)
		fmt.Fprintf(&sb, "%s  %s\n", hex.EncodeToString(sum[:]), filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Print(sb.String())
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sb.String()), 0o644)
}

func build() error {
	if err := wasm(); err != nil {
		return err
	}
	step("build")
	if err := buildFor(runtime.GOOS, runtime.GOARCH, "bin"); err != nil {
		return err
	}
	return writeSums("bin")
}

// dist 는 배포 대상 전체를 빌드한다. 두 번 실행해 SHA256SUMS 가 같으면 재현 가능 빌드가 확인된다.
func dist() error {
	if err := wasm(); err != nil {
		return err
	}
	os.RemoveAll("dist")
	for _, t := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}, {"darwin", "arm64"}} {
		step("dist " + t[0] + "/" + t[1])
		if err := buildFor(t[0], t[1], filepath.Join("dist", t[0]+"-"+t[1])); err != nil {
			return err
		}
	}
	return writeSums("dist")
}

func bin(name string) string { return filepath.Join("bin", exe(name, runtime.GOOS)) }

func runBin(name string, args ...string) error {
	cmd := exec.Command(bin(name), args...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	return cmd.Run()
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func setup() error {
	if err := build(); err != nil {
		return err
	}
	if err := os.MkdirAll(devData, 0o700); err != nil {
		return err
	}
	if !exists(devPass) {
		b := make([]byte, 32)
		rand.Read(b)
		if err := os.WriteFile(devPass, []byte(base64.StdEncoding.EncodeToString(b)), 0o600); err != nil {
			return err
		}
	}
	if !exists(filepath.Join(devData, "keyring.mbk")) {
		if err := runBin("manactl", "init", "-data", devData, "-passphrase-file", devPass); err != nil {
			return err
		}
	}
	if !exists(filepath.Join(devData, "dev-cert.pem")) {
		if err := runBin("manactl", "devcert", "-data", devData); err != nil {
			return err
		}
	}
	adminKey := filepath.Join(devData, "admin.mbkey")
	if !exists(adminKey) {
		if err := runBin("manactl", "keygen", "-data", devData, "-user", "admin", "-out", adminKey, "-passphrase-file", devPass); err != nil {
			return err
		}
	}
	fmt.Printf("개발 환경 준비 완료: %s\n관리자 키 파일: %s (키 파일 패스프레이즈 = %s 내용)\n", devData, adminKey, devPass)
	return nil
}

func run() error {
	if !exists(filepath.Join(devData, "keyring.mbk")) || !exists(bin("manaboard")) {
		if err := setup(); err != nil {
			return err
		}
	}
	args := []string{"-data", devData, "-passphrase-file", devPass, "-admin", "admin", "-dev",
		"-addr", listenAddr(), "-dev-bootstrap", "admin=" + filepath.Join(devData, "admin.mbkey.pub")}
	if *devHTTP {
		args = append(args, "-dev-http")
	}
	cmd := exec.Command(bin("manaboard"), args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() { <-sig; cmd.Process.Signal(os.Interrupt) }()
	return cmd.Wait()
}

func smoke() error {
	abs, err := filepath.Abs(devData)
	if err != nil {
		return err
	}
	env := []string{"MANABOARD_SMOKE_DATA=" + abs}
	if os.Getenv("MANABOARD_SMOKE_URL") == "" {
		a, scheme := listenAddr(), "https"
		if *devHTTP {
			scheme = "http"
		}
		env = append(env, "MANABOARD_SMOKE_URL="+scheme+"://localhost:"+a[strings.LastIndex(a, ":")+1:])
	}
	return goCmd(env, "test", "-count=1", "-run", "TestSmokeLiveServer", "-v", "./internal/server")
}

func clean() error {
	for _, p := range []string{"bin", "dist", filepath.Join("web", "static", "wasm_exec.js"), filepath.Join("web", "static", "manakey.wasm")} {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}
