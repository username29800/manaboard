package app

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"manaboard/internal/doc"
)

// TestLoadProfile 은 문서 N 개 규모에서 기동 시간·메모리·검색 시간을 잰다.
// 느리므로 MANABOARD_LOAD=<문서 수> 일 때만 돈다. 예: MANABOARD_LOAD=2000 go test -run LoadProfile -v ./internal/app
func TestLoadProfile(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("MANABOARD_LOAD"))
	if n <= 0 {
		t.Skip("MANABOARD_LOAD 가 없으면 건너뜀")
	}
	dir := t.TempDir()
	a := newTestApp(t, testConfig(dir))
	body := strings.Repeat("위키 본문 문장입니다. The quick brown fox jumps over the lazy dog. ", 60) // 약 4KB
	start := time.Now()
	for i := range n {
		id := "부하:" + strconv.Itoa(i)
		content := fmt.Sprintf("# 문서 %d\n\n%s\n\n[[부하:%d]] 참고. 고유어휘%d\n", i, body, (i+1)%n, i)
		if err := a.CreateDoc(cl, "admin", id, doc.TypeReference, content, doc.Meta{Title: "부하 " + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("create %d docs: %v (%.1f ms/doc, fsync per event)", n, time.Since(start), float64(time.Since(start).Milliseconds())/float64(n))
	if err := a.TakeSnapshot(); err != nil {
		t.Fatal(err)
	}
	a.Close()
	t.Logf("store file %.1f MiB, keys file %.1f KiB", float64(fileSize(testConfig(dir).storePath()))/(1<<20), float64(fileSize(testConfig(dir).keysPath()))/(1<<10))

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	start = time.Now()
	b, err := Open(testConfig(dir), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	openDur := time.Since(start)
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	t.Logf("open (verify whole chain + restore snapshot): %v, live heap +%.1f MiB", openDur, float64(after.HeapAlloc-before.HeapAlloc)/(1<<20))

	start = time.Now()
	res, err := b.Search(cl, "admin", "고유어휘"+strconv.Itoa(n-1), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("full-text search over %d docs: %v, %d hits, truncated=%v", n, time.Since(start), res.Total, res.Truncated)
	start = time.Now()
	pg := b.RecentVisible("admin", 1, 50)
	t.Logf("recent list page: %v (%d total)", time.Since(start), pg.Total)
}
