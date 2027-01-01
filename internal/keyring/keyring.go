// Package keyring 은 서버 루트 키를 관리한다.
//
// 키링 파일(keyring.mbk, 형식 v2)은 운영자 패스프레이즈로 각각 봉인된 키들을 담는다.
//
//	base    순환하지 않는 키. 백업 비밀번호 페퍼, 세션 토큰 키, 서버 서명 신원(체크포인트)
//	epochs  데이터 암호화용 키. 순환(Rotate) 후 저장소를 Rewrite 하면 이전 epoch 를 폐기(Drop)할 수 있다.
//	        → 이전 epoch 로 암호화된 오래된 백업은 키 폐기와 함께 복호화 불가능해진다.
//
// 하위 키 유도:
//
//	base  ─┬─ "passhash"         백업 비밀번호 페퍼
//	       ├─ "session"          세션 토큰 해시 키
//	       └─ "server-sign"      서버 하이브리드 서명키 시드(체크포인트 서명)
//	epoch ─┬─ "<domain>/enc"     저장소(store, audit) 레코드 암호화
//	       ├─ "<domain>/mac"     저장소 MAC 체인
//	       └─ "keystore"         데이터 키 저장소(암호학적 파기용) 봉인
//
// 운영 환경에서는 HSM/TPM 으로 봉인하는 백엔드를 추가할 것 (docs/SECURITY.md).
package keyring

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"

	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/seal"
)

const formatVersion = 2

// Keyring 은 풀린 서버 키 묶음.
type Keyring struct {
	ServerID string
	mu       sync.RWMutex
	base     *seal.Key
	epochs   map[uint32]*seal.Key
	current  uint32
}

type sealedKey struct {
	Epoch  uint32 `json:"epoch"`
	Sealed []byte `json:"sealed"`
}

type fileFormat struct {
	Version  int         `json:"v"`
	ServerID string      `json:"server_id"`
	Base     []byte      `json:"base"`
	Current  uint32      `json:"current"`
	Epochs   []sealedKey `json:"epochs"`
}

func aad(serverID, what string) []byte { return []byte(serverID + "\x00" + what) }

// Create 는 새 키링(base + epoch 1)을 만들어 path 에 쓴다. 이미 있으면 실패한다.
func Create(path string, passphrase []byte) (*Keyring, error) {
	if len(passphrase) < 20 {
		return nil, errors.New("keyring: passphrase must be at least 20 bytes")
	}
	id := make([]byte, 16)
	rand.Read(id)
	kr := &Keyring{ServerID: hex.EncodeToString(id), base: seal.NewKey(), epochs: map[uint32]*seal.Key{1: seal.NewKey()}, current: 1}
	ff, err := kr.marshal(passphrase)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(ff); err != nil {
		return nil, err
	}
	return kr, f.Sync()
}

func (k *Keyring) marshal(passphrase []byte) ([]byte, error) {
	ff := fileFormat{Version: formatVersion, ServerID: k.ServerID, Current: k.current}
	b := k.base.Bytes()
	defer clear(b)
	var err error
	if ff.Base, err = seal.SealWithPassphrase(passphrase, "keyring/base", aad(k.ServerID, "base"), b); err != nil {
		return nil, err
	}
	ids := make([]uint32, 0, len(k.epochs))
	for e := range k.epochs {
		ids = append(ids, e)
	}
	slices.Sort(ids)
	for _, e := range ids {
		eb := k.epochs[e].Bytes()
		s, err := seal.SealWithPassphrase(passphrase, "keyring/epoch", aad(k.ServerID, "epoch:"+strconv.FormatUint(uint64(e), 10)), eb)
		clear(eb)
		if err != nil {
			return nil, err
		}
		ff.Epochs = append(ff.Epochs, sealedKey{Epoch: e, Sealed: s})
	}
	return json.MarshalIndent(ff, "", " ")
}

// Open 은 키링 파일을 패스프레이즈로 연다.
func Open(path string, passphrase []byte) (*Keyring, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ff fileFormat
	if err := json.Unmarshal(b, &ff); err != nil || ff.Version != formatVersion {
		return nil, errors.New("keyring: malformed or unsupported keyring file (v2 required)")
	}
	bad := errors.New("keyring: wrong passphrase or corrupted file")
	raw, err := seal.OpenWithPassphrase(passphrase, "keyring/base", aad(ff.ServerID, "base"), ff.Base)
	if err != nil {
		return nil, bad
	}
	base, err := seal.KeyFromBytes(raw)
	clear(raw)
	if err != nil {
		return nil, bad
	}
	kr := &Keyring{ServerID: ff.ServerID, base: base, epochs: map[uint32]*seal.Key{}, current: ff.Current}
	for _, e := range ff.Epochs {
		raw, err := seal.OpenWithPassphrase(passphrase, "keyring/epoch", aad(ff.ServerID, "epoch:"+strconv.FormatUint(uint64(e.Epoch), 10)), e.Sealed)
		if err != nil {
			return nil, bad
		}
		k, err := seal.KeyFromBytes(raw)
		clear(raw)
		if err != nil {
			return nil, bad
		}
		kr.epochs[e.Epoch] = k
	}
	if kr.epochs[kr.current] == nil {
		return nil, errors.New("keyring: current epoch key missing")
	}
	return kr, nil
}

// save 는 키링을 원자적으로 다시 쓴다(임시 파일 → fsync → rename).
func (k *Keyring) save(path string, passphrase []byte) error {
	b, err := k.marshal(passphrase)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}

// Rotate 는 새 데이터 epoch 를 만들고 현재 epoch 로 지정한다. 이후 새 레코드는 새 키로 암호화된다.
func Rotate(path string, passphrase []byte) (uint32, error) {
	kr, err := Open(path, passphrase)
	if err != nil {
		return 0, err
	}
	defer kr.Close()
	next := kr.current
	for e := range kr.epochs {
		next = max(next, e)
	}
	next++
	kr.epochs[next] = seal.NewKey()
	kr.current = next
	return next, kr.save(path, passphrase)
}

// Drop 은 epoch 키를 영구 폐기한다. inUse 에 들어 있는 epoch(아직 데이터가 그 키로 암호화됨)나
// 현재 epoch 는 폐기할 수 없다.
func Drop(path string, passphrase []byte, epoch uint32, inUse map[uint32]bool) error {
	kr, err := Open(path, passphrase)
	if err != nil {
		return err
	}
	defer kr.Close()
	if epoch == kr.current {
		return errors.New("keyring: cannot drop the current epoch")
	}
	if inUse[epoch] {
		return fmt.Errorf("keyring: epoch %d is still used by stored data; rewrite the store first", epoch)
	}
	if kr.epochs[epoch] == nil {
		return fmt.Errorf("keyring: no epoch %d", epoch)
	}
	kr.epochs[epoch].Wipe()
	delete(kr.epochs, epoch)
	return kr.save(path, passphrase)
}

// ForTesting 은 테스트 전용 임시 키링.
func ForTesting() *Keyring {
	return &Keyring{ServerID: "test", base: seal.NewKey(), epochs: map[uint32]*seal.Key{1: seal.NewKey()}, current: 1}
}

// Key 는 순환하지 않는 base 키에서 용도별 하위 키를 유도한다.
func (k *Keyring) Key(purpose string) *seal.Key {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.base.Derive(purpose)
}

// CurrentEpoch 는 현재 데이터 epoch.
func (k *Keyring) CurrentEpoch() uint32 {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.current
}

// EpochKey 는 데이터 epoch 의 용도별 키.
func (k *Keyring) EpochKey(epoch uint32, purpose string) (*seal.Key, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	e, ok := k.epochs[epoch]
	if !ok {
		return nil, false
	}
	return e.Derive(purpose), true
}

// SigningKey 는 서버 신원 서명키(체크포인트 서명). base 에서 결정적으로 유도된다.
func (k *Keyring) SigningKey() (*hybridsig.PrivateKey, error) {
	seed := k.Key("server-sign").Bytes()
	defer clear(seed)
	// hybridsig 시드 형식: 버전 1 + ML-DSA 시드 32 + Ed25519 시드 32
	ed := k.Key("server-sign/ed25519").Bytes()
	defer clear(ed)
	return hybridsig.ParseSeed(append(append([]byte{1}, seed...), ed...))
}

// DataKeys 는 domain("store", "audit" 등)용 store.KeySource 를 반환한다.
func (k *Keyring) DataKeys(domain string) *DataKeys { return &DataKeys{kr: k, domain: domain} }

// DataKeys 는 store.KeySource 구현.
type DataKeys struct {
	kr     *Keyring
	domain string
}

func (d *DataKeys) Current() uint32 { return d.kr.CurrentEpoch() }

func (d *DataKeys) Keys(epoch uint32) (enc, mac *seal.Key, ok bool) {
	if enc, ok = d.kr.EpochKey(epoch, d.domain+"/enc"); !ok {
		return nil, nil, false
	}
	mac, _ = d.kr.EpochKey(epoch, d.domain+"/mac")
	return enc, mac, true
}

// KeystoreSealer 는 keystore.Sealer 구현(데이터 키 파일 봉인용 epoch 키).
func (k *Keyring) KeystoreSealer() *KeystoreSealer { return &KeystoreSealer{kr: k} }

// KeystoreSealer 는 keystore.Sealer 구현.
type KeystoreSealer struct{ kr *Keyring }

func (s *KeystoreSealer) Current() (uint32, *seal.Key) {
	e := s.kr.CurrentEpoch()
	k, _ := s.kr.EpochKey(e, "keystore")
	return e, k
}

func (s *KeystoreSealer) Epoch(e uint32) (*seal.Key, bool) { return s.kr.EpochKey(e, "keystore") }

// Close 는 키를 메모리에서 지운다.
func (k *Keyring) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.base.Wipe()
	for _, e := range k.epochs {
		e.Wipe()
	}
}
