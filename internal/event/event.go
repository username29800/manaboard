// Package event 는 저장소(store.Log)에 기록되는 이벤트 종류와 재생(replay) 규칙을 정의한다.
//
// 원칙:
//   - 모든 상태 변경은 "검증 → 이벤트 기록(fsync) → 메모리 반영" 순서로 한다.
//     기록이 실패하면 메모리 상태는 바뀌지 않는다.
//   - 실시간 변경과 기동 시 재생은 같은 apply 함수를 거친다. 따라서 재생 결과가
//     실행 중이던 상태와 항상 같다.
//   - 알 수 없는 이벤트 종류를 만나면 재생을 중단한다(fail closed). 구버전 바이너리가
//     새 이벤트를 무시하고 잘못된 권한 상태로 기동하는 일을 막기 위함이다.
//   - 이벤트 종류 번호는 한번 쓰이면 절대 재사용하지 않는다. 형식이 바뀌면 새 번호를 쓴다.
package event

import (
	"fmt"

	"manaboard/internal/store"
)

// 이벤트 종류. 상위 바이트가 소유 패키지를 나타낸다.
const (
	// auth (0x01xx)
	AccountRegistered     store.Kind = 0x0101
	AccountApproved       store.Kind = 0x0102
	BackupPasswordChanged store.Kind = 0x0103
	KeyAdded              store.Kind = 0x0104
	KeyRevoked            store.Kind = 0x0105

	// acl (0x02xx)
	ACLSet store.Kind = 0x0201
)

// Sink 는 이벤트를 영속화하는 곳. *store.Log 가 구현한다.
// Append 가 성공(fsync 완료)한 뒤에만 메모리 상태를 바꿔야 한다.
type Sink interface {
	Append(kind store.Kind, payload []byte) (uint64, error)
}

// Applier 는 자기 소유의 이벤트를 메모리 상태에 반영한다.
// 자기 이벤트가 아니면 handled=false 를 반환한다.
type Applier interface {
	ApplyEvent(kind store.Kind, payload []byte) (handled bool, err error)
}

// Replay 는 store.Open 에 넘길 재생 함수를 만든다.
func Replay(appliers ...Applier) func(store.Record) error {
	return func(r store.Record) error {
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
