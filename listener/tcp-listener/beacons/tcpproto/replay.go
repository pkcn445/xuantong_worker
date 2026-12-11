package tcpproto

// 握手重放缓存：记住近期见过的 nonce_c，挡掉「抓包重放」。
//
// 为什么需要：HELLO 帧带时间戳，服务器按 ±300 秒窗口校验，这能挡住**陈旧**
// 的重放，但挡不住**新鲜**的——攻击者抓到一次握手（PSK 已知的话更糟），
// 在窗口内原样重放就能把真实后门顶下线。nonce_c 每次握手都是 32 字节随机数，
// 因此「同一个 nonce_c 出现两次」就是重放的确凿证据。
//
// 语义与取舍：
//   - 缓存按 nonce_c 的**指纹**（sha256 前 8 字节）记账，不存原始随机数本身——
//     即使内存被读，攻击者也无法用指纹反推 nonce_c；
//   - 缓存只保留**窗口期**内的条目（与时间戳窗口同长），过期即忘——
//     无限增长的缓存会成为内存负担，且超出窗口的重放本来就该被时间戳挡住；
//   - 命中重放时回 ErrCodeAuth（与时间戳超窗同一类），**不**透露「这是重放」
//     还是「认证失败」：未认证的对端不该获得任何探测信息。
//
// 这是**基线防护**而非完整防护：它挡不住「攻击者在窗口内自己发起一次合法握手
// 再重放自己的那次」——那种情况下 nonce_c 本来就是新的。完整的防护需要服务端
// 侧的单连接计数或双向 challenge，这里不做（超出协议本身的改动范围）。

import (
	"crypto/sha256"
	"sync"
	"time"
)

// ReplayCache 是握手 nonce_c 的重放缓存。
type ReplayCache struct {
	mu sync.Mutex
	// seen 保存 nonce_c 指纹 → 首次见到的时间。
	seen map[[8]byte]time.Time
	// window 是条目的保留时长（应与握手时间戳窗口同长）。
	window time.Duration
}

// NewReplayCache 构造重放缓存。
//
// window <= 0 时用 HandshakeSkew（与时间戳窗口一致）。
func NewReplayCache(window time.Duration) *ReplayCache {
	if window <= 0 {
		window = HandshakeSkew
	}
	return &ReplayCache{seen: map[[8]byte]time.Time{}, window: window}
}

// nonceFingerprint 取 nonce_c 的 8 字节指纹。
func nonceFingerprint(nonce []byte) ([8]byte, bool) {
	if len(nonce) != NonceSize {
		return [8]byte{}, false
	}
	sum := sha256.Sum256(nonce)
	var fp [8]byte
	copy(fp[:], sum[:8])
	return fp, true
}

// Seen reports 该 nonce_c 是否**首次**出现。
//
// 返回 true 表示可以继续握手；返回 false 表示这个 nonce_c 之前见过（重放），
// 调用方应当拒绝该次握手。
func (c *ReplayCache) Seen(nonce []byte, now time.Time) bool {
	fp, ok := nonceFingerprint(nonce)
	if !ok {
		// nonce 长度非法：握手解析阶段已经拒绝过，这里按「见过」处理
		// （fail-closed：不确定就不放行）。
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictLocked(now)
	if _, dup := c.seen[fp]; dup {
		return false
	}
	c.seen[fp] = now
	return true
}

// evictLocked 清掉窗口期外的条目。
//
// 调用方必须持锁。
func (c *ReplayCache) evictLocked(now time.Time) {
	cutoff := now.Add(-c.window)
	for fp, at := range c.seen {
		if at.Before(cutoff) {
			delete(c.seen, fp)
		}
	}
}

// Size 返回当前缓存的条目数（测试与运维观测用）。
func (c *ReplayCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}
