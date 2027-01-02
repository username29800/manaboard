package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"manaboard/internal/agentcli"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/setup"
)

// TestManacliAdmin 은 관리 API 를 manacli 로 써 본다. 보조 관리자(-admin 이 아닌 사용자)에게 설치 마법사의
// 역할 권한을 주고, 그 권한만큼만 가입 승인·초대·권한 부여가 되는지 확인한다.
func TestManacliAdmin(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	must(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.e.srv.Certificate().Raw}), 0o600))

	// 보조 관리자 계정을 만들고 역할 권한을 준다(관리자가 화면에서 주는 것과 같다).
	account := func(id string, role setup.Role) (key, unlock string) {
		t.Helper()
		kt, ut, pub, err := keyfile.CreatePair(h.e.a.KR.ServerID, id)
		must(t, err)
		must(t, h.e.a.Accounts.Register(id, "operator backup passphrase value", ""))
		must(t, h.e.a.Accounts.Approve(id, "system:test"))
		_, err = h.e.a.Accounts.AddKey(id, pub, "cli")
		must(t, err)
		key, unlock = filepath.Join(dir, id+".mbkey"), filepath.Join(dir, id+".mbunlock")
		must(t, os.WriteFile(key, []byte(kt), 0o600))
		must(t, os.WriteFile(unlock, []byte(ut), 0o600))
		for _, g := range role.Grants {
			h.grant("user:"+id, g.Obj, strings.ReplaceAll(g.Perm, "-", ""))
		}
		return key, unlock
	}
	run := func(sess string, want int, args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		env := agentcli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
		if code := agentcli.Run(append(args, "-session", sess), env); code != want {
			t.Fatalf("manacli %v: exit %d (want %d)\nstdout: %s\nstderr: %s", args, code, want, out.String(), errb.String())
		}
		if want != 0 {
			return errb.String()
		}
		return out.String()
	}
	login := func(id, key, unlock string) string {
		sess := filepath.Join(dir, id+".session")
		run(sess, 0, "login", "-server", h.e.srv.URL, "-key", key, "-unlock", unlock, "-ca", caFile)
		return sess
	}
	pendingIDs := func(sess string) []string {
		var v struct {
			Items []struct{ ID string } `json:"items"`
		}
		must(t, json.Unmarshal([]byte(run(sess, 0, "pending")), &v))
		var ids []string
		for _, it := range v.Items {
			ids = append(ids, it.ID)
		}
		return ids
	}

	// 전체 위임: 승인·초대·권한 부여가 된다.
	k, u := account("boss", setup.Roles[2])
	boss := login("boss", k, u)
	must(t, h.e.a.Accounts.Register("carol", "operator backup passphrase value", ""))
	if ids := pendingIDs(boss); len(ids) != 1 || ids[0] != "carol" {
		t.Fatalf("pending = %v", ids)
	}
	run(boss, 0, "approve", "carol")
	if ids := pendingIDs(boss); len(ids) != 0 {
		t.Fatalf("pending after approve = %v", ids)
	}
	var inv struct{ Code string }
	must(t, json.Unmarshal([]byte(run(boss, 0, "invite")), &inv))
	if len(inv.Code) < 10 {
		t.Fatalf("invite code %q", inv.Code)
	}
	run(boss, 0, "grant", "user:carol", "system:acl#new-accounts", "rx")
	if g := run(boss, 0, "grants", "-who", "user:carol"); !strings.Contains(g, `"section": "new-accounts"`) || !strings.Contains(g, `"allow": "r-x"`) {
		t.Fatal(g)
	}
	run(boss, 0, "grant", "user:carol", "system:acl#new-accounts", "-") // 지우기
	if g := run(boss, 0, "grants", "-who", "user:carol"); strings.Contains(g, "new-accounts") {
		t.Fatal("grant not removed:", g)
	}
	run(boss, 1, "grant", "user:carol", "문서", "rwz") // 잘못된 권한 문자열
	// 차단 비트
	run(boss, 0, "grant", "user:carol", "system:acl#audit", "-", "-deny", "r")
	if g := run(boss, 0, "grants", "-who", "user:carol"); !strings.Contains(g, `"deny": "r--"`) {
		t.Fatal(g)
	}
	run(boss, 0, "suspend", "carol")
	run(boss, 0, "reinstate", "carol")

	// 가입 승인 담당: 승인·초대만 되고 권한 부여·정지는 거부된다.
	k, u = account("dave", setup.Roles[0])
	dave := login("dave", k, u)
	must(t, h.e.a.Accounts.Register("erin", "operator backup passphrase value", ""))
	run(dave, 0, "approve", "erin")
	run(dave, 0, "invite")
	if e := run(dave, 1, "grant", "user:erin", "system:create", "rwx"); !strings.Contains(e, "403") {
		t.Fatal(e)
	}
	if e := run(dave, 1, "grants"); !strings.Contains(e, "403") {
		t.Fatal(e)
	}
	if e := run(dave, 1, "suspend", "erin"); !strings.Contains(e, "403") {
		t.Fatal(e)
	}

	// 권한이 없는 일반 사용자는 관리 API 를 못 쓴다.
	k, u = account("frank", setup.Role{})
	frank := login("frank", k, u)
	if e := run(frank, 1, "pending"); !strings.Contains(e, "403") {
		t.Fatal(e)
	}
	if e := run(frank, 1, "invite"); !strings.Contains(e, "403") {
		t.Fatal(e)
	}
}
