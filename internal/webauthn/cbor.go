package webauthn

import (
	"encoding/binary"
	"errors"
	"math"
)

// 최소 CBOR(RFC 8949) 디코더. WebAuthn/CTAP2 가 쓰는 부분집합만 지원한다:
// 정수, 바이트열, 텍스트, 배열, 맵, true/false/null. 길이 무한(indefinite) 인코딩, 태그, 실수는 거부.
// 맵 키는 int64 또는 string.

var errCBOR = errors.New("webauthn: malformed CBOR")

const (
	maxDepth = 16
	maxItems = 4096
)

type cborDecoder struct {
	b     []byte
	items int
}

// decodeCBOR 는 b 의 첫 항목을 디코딩하고 남은 바이트를 반환한다.
func decodeCBOR(b []byte) (any, []byte, error) {
	d := &cborDecoder{b: b}
	v, err := d.value(0)
	if err != nil {
		return nil, nil, err
	}
	return v, d.b, nil
}

func (d *cborDecoder) head() (major byte, arg uint64, err error) {
	if len(d.b) < 1 {
		return 0, 0, errCBOR
	}
	ib := d.b[0]
	d.b = d.b[1:]
	major, info := ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24:
		if len(d.b) < 1 {
			return 0, 0, errCBOR
		}
		arg, d.b = uint64(d.b[0]), d.b[1:]
	case info == 25:
		if len(d.b) < 2 {
			return 0, 0, errCBOR
		}
		arg, d.b = uint64(binary.BigEndian.Uint16(d.b)), d.b[2:]
	case info == 26:
		if len(d.b) < 4 {
			return 0, 0, errCBOR
		}
		arg, d.b = uint64(binary.BigEndian.Uint32(d.b)), d.b[4:]
	case info == 27:
		if len(d.b) < 8 {
			return 0, 0, errCBOR
		}
		arg, d.b = binary.BigEndian.Uint64(d.b), d.b[8:]
	default:
		return 0, 0, errCBOR // 무한 길이 및 예약값
	}
	return major, arg, nil
}

func (d *cborDecoder) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, errCBOR
	}
	d.items++
	if d.items > maxItems {
		return nil, errCBOR
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > math.MaxInt64 {
			return nil, errCBOR
		}
		return int64(arg), nil
	case 1:
		if arg > math.MaxInt64 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2, 3:
		if arg > uint64(len(d.b)) {
			return nil, errCBOR
		}
		s := d.b[:arg]
		d.b = d.b[arg:]
		if major == 2 {
			return append([]byte(nil), s...), nil
		}
		return string(s), nil
	case 4:
		if arg > maxItems {
			return nil, errCBOR
		}
		out := make([]any, 0, arg)
		for range arg {
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > maxItems {
			return nil, errCBOR
		}
		out := make(map[any]any, arg)
		for range arg {
			k, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, errCBOR
			}
			if _, dup := out[k]; dup {
				return nil, errCBOR
			}
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
	}
	return nil, errCBOR
}
