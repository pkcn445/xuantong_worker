package lateral

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

const handshakeSkew = 300 * time.Second

// hkdfExtract 是 RFC 5869 的 extract。
func hkdfExtract(salt, ikm []byte) []byte {
	h := hmac.New(sha256.New, salt)
	_, _ = h.Write(ikm)
	return h.Sum(nil)
}

// hkdfExpand 是 RFC 5869 的 expand（SHA-256）。
func hkdfExpand(prk, info []byte, n int) []byte {
	out := make([]byte, 0, n)
	var t []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, prk)
		_, _ = h.Write(t)
		_, _ = h.Write(info)
		_, _ = h.Write([]byte{i})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}

// deriveKeys 按双方 nonce 派生双向密钥。
func deriveKeys(psk, linkID, nonceC, nonceS []byte) (kC2S, kS2C []byte) {
	prk := hkdfExtract(linkID, psk)
	base := make([]byte, 0, 40)
	base = append(base, nonceC...)
	base = append(base, nonceS...)
	infoC := append([]byte("xt-lateral/v1 c2s"), base...)
	infoS := append([]byte("xt-lateral/v1 s2c"), base...)
	return hkdfExpand(prk, infoC, 32), hkdfExpand(prk, infoS, 32)
}

// signHandshake 计算握手消息的 HMAC。
func signHandshake(psk, domain, body []byte) []byte {
	h := hmac.New(sha256.New, psk)
	_, _ = h.Write(domain)
	_, _ = h.Write(body)
	return h.Sum(nil)
}

// validTimestamp 校验时间戳窗口。
func validTimestamp(ts int64, now time.Time) bool {
	delta := now.Unix() - ts
	if delta < 0 {
		delta = -delta
	}
	return delta <= int64(handshakeSkew/time.Second)
}

// be64 编码 uint64。
func be64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

// be32 编码 uint32。
func be32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

var errAuth = errors.New("链路握手认证失败")
