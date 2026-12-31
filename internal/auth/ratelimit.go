package auth

import (
	"sync"
	"time"
)

// RateLimiter 는 키(IP, 사용자 ID 등)별 토큰 버킷.
type RateLimiter struct {
	mu    sync.Mutex
	rate  float64 // 초당 토큰
	burst float64
	b     map[string]*bucket
	now   func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewRateLimiter: perMinute 회/분, burst 회까지 순간 허용.
func NewRateLimiter(perMinute, burst int) *RateLimiter {
	return &RateLimiter{rate: float64(perMinute) / 60, burst: float64(burst), b: map[string]*bucket{}, now: time.Now}
}

// Allow 는 요청 허용 여부를 반환한다.
func (r *RateLimiter) Allow(key string) bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.b) > 100_000 {
		r.gcLocked(now)
	}
	bk, ok := r.b[key]
	if !ok {
		bk = &bucket{tokens: r.burst, last: now}
		r.b[key] = bk
	}
	bk.tokens = min(r.burst, bk.tokens+now.Sub(bk.last).Seconds()*r.rate)
	bk.last = now
	if bk.tokens < 1 {
		return false
	}
	bk.tokens--
	return true
}

func (r *RateLimiter) gcLocked(now time.Time) {
	for k, bk := range r.b {
		if bk.tokens+now.Sub(bk.last).Seconds()*r.rate >= r.burst {
			delete(r.b, k)
		}
	}
}
