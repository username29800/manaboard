// Package keyring 은 서버 루트 키를 관리한다.
//
// 루트 키(32바이트)는 운영자 패스프레이즈로 봉인된 파일(keyring.mbk)에만 존재하며,
// 서버 기동 시 메모리로 풀린다. 모든 하위 키는 용도별로 HKDF 유도한다.
//
//	root ─┬─ "store/enc"   저장소 레코드 암호화
//	      ├─ "store/mac"   저장소 HMAC 체인
//	      ├─ "passhash"    백업 비밀번호 페퍼
//	      └─ "session"     세션 토큰 해시 키
//
// 운영 환경에서는 HSM/TPM 으로 봉인하는 백엔드를 추가할 것 (docs/SECURITY.md).
package keyring

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"manaboard/internal/crypto/seal"
)

// Keyring 은 풀린 서버 키 묶음.
type Keyring struct {
	ServerID string
	root     *seal.Key
}

type fileFormat struct {
	ServerID string `json:"server_id"`
	Sealed   []byte `json:"sealed"`
}

// Create 는 새 키링을 만들어 path 에 쓴다. 이미 있으면 실패한다(덮어쓰기 방지).
func Create(path string, passphrase []byte) (*Keyring, error) {
	if len(passphrase) < 20 {
		return nil, errors.New("keyring: passphrase must be at least 20 bytes")
	}
	id := make([]byte, 16)
	rand.Read(id)
	kr := &Keyring{ServerID: hex.EncodeToString(id), root: seal.NewKey()}
	root := kr.root.Bytes()
	defer clear(root)
	sealed, err := seal.SealWithPassphrase(passphrase, "keyring", []byte(kr.ServerID), root)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(fileFormat{ServerID: kr.ServerID, Sealed: sealed})
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return nil, err
	}
	return kr, f.Sync()
}

// Open 은 키링 파일을 패스프레이즈로 연다.
func Open(path string, passphrase []byte) (*Keyring, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ff fileFormat
	if err := json.Unmarshal(b, &ff); err != nil {
		return nil, errors.New("keyring: malformed file")
	}
	root, err := seal.OpenWithPassphrase(passphrase, "keyring", []byte(ff.ServerID), ff.Sealed)
	if err != nil {
		return nil, errors.New("keyring: wrong passphrase or corrupted file")
	}
	defer clear(root)
	k, err := seal.KeyFromBytes(root)
	if err != nil {
		return nil, err
	}
	return &Keyring{ServerID: ff.ServerID, root: k}, nil
}

// ForTesting 은 테스트 전용 임시 키링.
func ForTesting() *Keyring { return &Keyring{ServerID: "test", root: seal.NewKey()} }

// Key 는 용도별 하위 키를 유도한다.
func (k *Keyring) Key(purpose string) *seal.Key { return k.root.Derive(purpose) }

// Close 는 루트 키를 메모리에서 지운다.
func (k *Keyring) Close() { k.root.Wipe() }
