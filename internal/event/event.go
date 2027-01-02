// Package event 는 저장소(store.Log)에 기록되는 이벤트 종류와 재생(replay)·스냅샷 규칙을 정의한다.
//
// 원칙:
//   - 모든 상태 변경은 "검증 → 이벤트 기록(fsync) → 메모리 반영" 순서로 한다.
//     기록이 실패하면 메모리 상태는 바뀌지 않는다.
//   - 실시간 변경과 기동 시 재생은 같은 apply 함수를 거친다. 따라서 재생 결과가
//     실행 중이던 상태와 항상 같다.
//   - 알 수 없는 이벤트 종류를 만나면 재생을 중단한다(fail closed).
//   - 이벤트 종류 번호는 한번 쓰이면 절대 재사용하지 않는다. 형식이 바뀌면 새 번호를 쓴다.
//   - 스냅샷은 모든 구성 요소의 상태를 한 시점에 직렬화한 레코드다. 기동 시 마지막 스냅샷에서
//     복원한 뒤 그 이후 이벤트만 재생한다. Journal 이 변경과 스냅샷을 상호 배제해 일관성을 보장한다.
package event

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"manaboard/internal/store"
)

// 이벤트 종류. 상위 바이트가 소유 패키지를 나타낸다. 0x0001 은 store.SnapshotKind.
const (
	// auth (0x01xx)
	AccountRegistered     store.Kind = 0x0101
	AccountApproved       store.Kind = 0x0102
	BackupPasswordChanged store.Kind = 0x0103
	KeyAdded              store.Kind = 0x0104
	KeyRevoked            store.Kind = 0x0105
	WebAuthnAdded         store.Kind = 0x0106
	WebAuthnRemoved       store.Kind = 0x0107
	WebAuthnCounter       store.Kind = 0x0108
	AccountSuspended      store.Kind = 0x0109
	AccountReinstated     store.Kind = 0x010A
	AccountDeleted        store.Kind = 0x010B
	AccountRejected       store.Kind = 0x010C
	RecoveryRequested     store.Kind = 0x010D
	RecoveryIssued        store.Kind = 0x010E
	RecoveryUsed          store.Kind = 0x010F
	RecoveryCancelled     store.Kind = 0x0110
	InviteIssued          store.Kind = 0x0111
	InviteConsumed        store.Kind = 0x0112

	// acl (0x02xx)
	ACLSet store.Kind = 0x0201 // 예전 사용자 기준 부여. 재생할 때 문서 기준 규칙으로 바꾼다(새로 쓰지 않는다)
	// 문서 기준 권한 모델
	ACLRule          store.Kind = 0x0202 // 문서·단락 규칙 설정
	ACLInherit       store.Kind = 0x0203 // 그룹형 문서의 권한 상속
	ACLUserAttrs     store.Kind = 0x0204 // 사용자 특성
	ACLUserGroup     store.Kind = 0x0205 // 사용자 그룹 정의·삭제
	ACLDocGroup      store.Kind = 0x0206 // 문서 그룹 정의·삭제
	ACLPreset        store.Kind = 0x0207 // 권한 프리셋·권한 그룹 정의·삭제
	ACLDocRenamed    store.Kind = 0x0208 // 문서 이름 변경(규칙·그룹·범위를 새 이름으로)
	ACLDocForgotten  store.Kind = 0x0209 // 문서 파기(규칙·그룹·범위에서 지움)
	ACLUserForgotten store.Kind = 0x020A // 계정 삭제(특성과 그 사용자를 주체로 한 규칙을 지움)

	// doc (0x03xx)
	DocCreated      store.Kind = 0x0301
	DocRevised      store.Kind = 0x0302
	DocPurged       store.Kind = 0x0303
	ArticlePosted   store.Kind = 0x0304
	FileTagSet      store.Kind = 0x0305
	TagRequested    store.Kind = 0x0306
	TagApproved     store.Kind = 0x0307
	SubthreadOpened store.Kind = 0x0308
	FileRebased     store.Kind = 0x0309
	DocRenamed      store.Kind = 0x030A
	DocTrashed      store.Kind = 0x030B
	DocRestored     store.Kind = 0x030C

	// keystore (0x04xx)
	DataKeyCreated   store.Kind = 0x0401
	DataKeyDestroyed store.Kind = 0x0402

	// notify (0x05xx) — 사용자별 알림함과 주시 목록. 내용은 사용자별 데이터 키로 봉인된다.
	InboxOpened  store.Kind = 0x0501
	InboxItem    store.Kind = 0x0502
	InboxRead    store.Kind = 0x0503
	InboxWatch   store.Kind = 0x0504
	InboxDeleted store.Kind = 0x0505
)

// Sink 는 이벤트를 영속화하는 곳. *Journal 이 구현한다.
// apply 는 기록(fsync) 성공 후 같은 임계 구역 안에서 호출된다.
type Sink interface {
	Commit(kind store.Kind, payload []byte, apply func() error) error
}

// Applier 는 자기 소유의 이벤트를 메모리 상태에 반영한다.
// 자기 이벤트가 아니면 handled=false 를 반환한다.
type Applier interface {
	ApplyEvent(kind store.Kind, payload []byte) (handled bool, err error)
}

// Component 는 스냅샷에 참여하는 Applier.
type Component interface {
	Applier
	// SnapshotName 은 스냅샷 안의 고유 이름.
	SnapshotName() string
	// SnapshotLock/SnapshotUnlock 은 구성 요소의 쓰기 잠금을 쥐고 놓는다. Commit 은 반드시 이 잠금 안에서 호출되어야 한다.
	SnapshotLock()
	SnapshotUnlock()
	// Snapshot 은 현재 상태를 직렬화한다(SnapshotLock 을 쥔 상태에서 호출됨).
	Snapshot() ([]byte, error)
	// Restore 는 빈 상태에 스냅샷을 적용한다.
	Restore([]byte) error
}

// Replay 는 store.Open 에 넘길 재생 함수를 만든다(스냅샷 레코드는 건너뜀).
func Replay(appliers ...Applier) func(store.Record) error {
	return func(r store.Record) error {
		if r.Kind == store.SnapshotKind {
			return nil
		}
		for _, a := range appliers {
			handled, err := a.ApplyEvent(r.Kind, r.Payload)
			if err != nil {
				return fmt.Errorf("event: replay seq %d kind %#04x: %w", r.Seq, uint16(r.Kind), err)
			}
			if handled {
				return nil
			}
		}
		return fmt.Errorf("event: replay seq %d: unknown kind %#04x", r.Seq, uint16(r.Kind))
	}
}

// Journal 은 store.Log 를 감싸 변경(Commit)과 스냅샷을 조율한다.
type Journal struct {
	Log   *store.Log
	snap  sync.Mutex // 스냅샷끼리의 직렬화
	comps []Component
	// OnCommit 은 성공한 각 커밋 뒤 호출된다(체크포인트 주기 판단 등). 잠금 밖에서 호출된다.
	OnCommit func(seq uint64)
}

// Load 는 열린 로그에서 상태를 복원한다: 마지막 스냅샷 복원 → 이후 이벤트 재생.
// 모든 Component 는 빈 상태여야 한다. comps 순서 규칙: 다른 구성 요소를 호출하는 쪽(의존하는 쪽)을 앞에,
// 호출당하는 쪽(keystore 등)을 뒤에 둔다. 스냅샷은 이 순서로 잠그고, 복원은 역순으로 한다. extra 는 스냅샷에 참여하지 않는 Applier.
func Load(l *store.Log, comps []Component, extra ...Applier) (*Journal, error) {
	from := uint64(1)
	if snap := l.LastSnapshot(); snap > 0 {
		var restored bool
		err := l.ReplayFrom(snap, func(r store.Record) error {
			if restored || r.Seq != snap {
				return nil
			}
			restored = true
			var parts map[string][]byte
			if err := json.Unmarshal(r.Payload, &parts); err != nil {
				return fmt.Errorf("event: bad snapshot at seq %d: %w", r.Seq, err)
			}
			// 복원은 등록의 역순: 의존 대상(예: keystore, 마지막에 등록)을 먼저 복원해야
			// 그것을 쓰는 구성 요소(예: auth)가 복원 중에 데이터 키를 찾을 수 있다.
			for i := len(comps) - 1; i >= 0; i-- {
				c := comps[i]
				p, ok := parts[c.SnapshotName()]
				if !ok {
					return fmt.Errorf("event: snapshot at seq %d lacks %q", r.Seq, c.SnapshotName())
				}
				if err := c.Restore(p); err != nil {
					return fmt.Errorf("event: restore %s: %w", c.SnapshotName(), err)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		from = snap + 1
	}
	appliers := make([]Applier, 0, len(comps)+len(extra))
	for _, c := range comps {
		appliers = append(appliers, c)
	}
	appliers = append(appliers, extra...)
	if err := l.ReplayFrom(from, Replay(appliers...)); err != nil {
		return nil, err
	}
	return &Journal{Log: l, comps: comps}, nil
}

// Commit 은 이벤트를 기록하고, 성공하면 apply 를 호출한다.
func (j *Journal) Commit(kind store.Kind, payload []byte, apply func() error) error {
	if kind == store.SnapshotKind {
		return errors.New("event: snapshot kind is reserved")
	}
	seq, err := j.Log.Append(kind, payload)
	if err == nil {
		err = apply()
		if err != nil {
			// 기록은 됐는데 적용이 실패했다: 재생도 실패할 것이므로 즉시 드러낸다(불변식 위반).
			err = fmt.Errorf("event: BUG: committed event %#04x failed to apply: %w", uint16(kind), err)
		}
	}
	if err == nil && j.OnCommit != nil {
		j.OnCommit(seq)
	}
	return err
}

// Snapshot 은 모든 구성 요소의 상태를 스냅샷 레코드로 기록한다.
func (j *Journal) Snapshot() (uint64, error) {
	j.snap.Lock()
	defer j.snap.Unlock()
	// 모든 구성 요소의 쓰기 잠금을 등록 순서대로 쥔다 → 진행 중인 Commit 이 없는 일관된 시점.
	for _, c := range j.comps {
		c.SnapshotLock()
		defer c.SnapshotUnlock()
	}
	parts := map[string][]byte{}
	for _, c := range j.comps {
		b, err := c.Snapshot()
		if err != nil {
			return 0, fmt.Errorf("event: snapshot %s: %w", c.SnapshotName(), err)
		}
		parts[c.SnapshotName()] = b
	}
	payload, err := json.Marshal(parts)
	if err != nil {
		return 0, err
	}
	return j.Log.Append(store.SnapshotKind, payload)
}

// Freeze 는 모든 구성 요소의 쓰기 잠금을 쥔 채 fn 을 실행한다(진행 중인 Commit 이 없는 일관된 시점).
// 온라인 백업처럼 저장소·데이터 키·첨부를 한 시점으로 맞춰 복사할 때 쓴다. fn 안에서 Commit 하면 교착된다.
func (j *Journal) Freeze(fn func() error) error {
	j.snap.Lock()
	defer j.snap.Unlock()
	for _, c := range j.comps {
		c.SnapshotLock()
		defer c.SnapshotUnlock()
	}
	return fn()
}

// Memory 는 영속화하지 않는 Sink (테스트, 도구용).
type Memory struct{}

func (Memory) Commit(_ store.Kind, _ []byte, apply func() error) error { return apply() }
