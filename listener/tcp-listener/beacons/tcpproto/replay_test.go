package tcpproto

import (
	"testing"
	"time"
)

// TestReplayCacheRejectsSameNonce 校验同一 nonce_c 第二次出现被判定为重放。
//
// 这是重放缓存的核心性质：抓到一次握手后原样重放，nonce_c 不变，因此必然
// 被缓存命中。
func TestReplayCacheRejectsSameNonce(t *testing.T) {
	c := NewReplayCache(HandshakeSkew)
	nonce := make([]byte, NonceSize)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	now := time.Now()
	if !c.Seen(nonce, now) {
		t.Fatal("首次出现的 nonce_c 应放行")
	}
	if c.Seen(nonce, now) {
		t.Fatal("重复的 nonce_c 必须被判定为重放")
	}
}

// TestReplayCacheDistinctNoncesPass 校验不同 nonce_c 互不影响。
func TestReplayCacheDistinctNoncesPass(t *testing.T) {
	c := NewReplayCache(HandshakeSkew)
	now := time.Now()
	for i := 0; i < 100; i++ {
		nonce := make([]byte, NonceSize)
		nonce[0] = byte(i)
		nonce[1] = byte(i >> 8)
		if !c.Seen(nonce, now) {
			t.Fatalf("第 %d 个 nonce_c 应放行", i)
		}
	}
}

// TestReplayCacheEvictsOutsideWindow 校验窗口期外的条目会被清掉。
//
// 缓存不能无限增长——超出时间戳窗口的重放本来就该被时间戳挡住，没有必要
// 一直记着。
func TestReplayCacheEvictsOutsideWindow(t *testing.T) {
	window := 10 * time.Minute
	c := NewReplayCache(window)
	nonce := make([]byte, NonceSize)
	now := time.Now()
	if !c.Seen(nonce, now) {
		t.Fatal("首次出现应放行")
	}
	if c.Size() != 1 {
		t.Fatalf("应有 1 条记录，实得 %d", c.Size())
	}
	// 窗口外再看同��� nonce_c：应被当成新的一次（旧的已淘汰）。
	later := now.Add(window + time.Minute)
	if !c.Seen(nonce, later) {
		t.Fatal("窗口外的 nonce_c 应重新放行（旧记录已淘汰）")
	}
	// 淘汰是惰性的：Size 只在 Seen 时更新。
	if c.Size() != 1 {
		t.Fatalf("淘汰后应只剩 1 条，实得 %d", c.Size())
	}
}

// TestReplayCacheRejectsBadNonceLength 校验非法长度的 nonce 被拒。
//
// fail-closed：长度不对时无法确定它是不是重放，就不放行。
func TestReplayCacheRejectsBadNonceLength(t *testing.T) {
	c := NewReplayCache(HandshakeSkew)
	if c.Seen(make([]byte, 8), time.Now()) {
		t.Fatal("长度非法的 nonce 必须被拒绝")
	}
	if c.Seen(nil, time.Now()) {
		t.Fatal("空 nonce 必须被拒绝")
	}
}

// TestReplayCacheDefaultWindow 校验缺省窗口与时间戳窗口一致。
func TestReplayCacheDefaultWindow(t *testing.T) {
	c := NewReplayCache(0)
	if c.window != HandshakeSkew {
		t.Fatalf("缺省窗口应为 %s，实得 %s", HandshakeSkew, c.window)
	}
}
