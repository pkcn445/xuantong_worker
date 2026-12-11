package tcpproto

import (
	"bytes"
	"testing"
	"time"
)

// TestHelloRoundTrip 校验上线请求的编解码与 MAC 校验。
func TestHelloRoundTrip(t *testing.T) {
	now := time.Unix(1730000000, 0)
	host := HostInfo{ID: "h1", BeaconID: "h1", Hostname: "win7", Username: "admin", OsType: "windows", Cpu: "amd64", Caps: "proc_list_v2"}
	infoJSON, err := MarshalHostInfo(host)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHello("h1", "proc_list_v2", infoJSON, now)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := h.Encode(testPSK)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseHello(testPSK, payload)
	if err != nil {
		t.Fatalf("解析 HELLO 失败：%v", err)
	}
	if got.BeaconID != "h1" || got.Caps != "proc_list_v2" || got.TS != now.Unix() {
		t.Fatalf("HELLO 字段不符：%+v", got)
	}
	if !bytes.Equal(got.NonceC, h.NonceC) {
		t.Fatal("nonce_c 不一致")
	}
	parsedHost, err := ParseHostInfo(got.HostInfo)
	if err != nil || parsedHost.Hostname != "win7" || parsedHost.BeaconID != "h1" {
		t.Fatalf("主机信息不符：%+v %v", parsedHost, err)
	}

	wrong := make([]byte, PSKSize)
	if _, err := ParseHello(wrong, payload); err == nil {
		t.Fatal("错误 PSK 应当被拒绝")
	}
	if _, err := ParseHello(testPSK, payload[:len(payload)-1]); err == nil {
		t.Fatal("截断的 HELLO 应当被拒绝")
	}
	tampered := append([]byte(nil), payload...)
	tampered[6] ^= 0x01
	if _, err := ParseHello(testPSK, tampered); err == nil {
		t.Fatal("被篡改的 HELLO 应当被拒绝")
	}
}

// TestHelloAckBindsClientNonce 校验应答 MAC 绑定客户端 nonce：
// 把同一份应答搬到另一条连接（nonce_c 不同）必须失败。
func TestHelloAckBindsClientNonce(t *testing.T) {
	now := time.Unix(1730000000, 0)
	ack, err := NewHelloAck("sess-1", now)
	if err != nil {
		t.Fatal(err)
	}
	nonceC := bytes.Repeat([]byte{0x33}, NonceSize)
	payload, err := ack.Encode(testPSK, nonceC)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseHelloAck(testPSK, nonceC, payload)
	if err != nil {
		t.Fatalf("解析 HELLO_ACK 失败：%v", err)
	}
	if got.SessionID != "sess-1" || got.TS != now.Unix() {
		t.Fatalf("HELLO_ACK 字段不符：%+v", got)
	}
	other := bytes.Repeat([]byte{0x44}, NonceSize)
	if _, err := ParseHelloAck(testPSK, other, payload); err == nil {
		t.Fatal("换一条连接重放应答应当被拒绝")
	}
}

// TestValidTimestamp 校验握手时间窗口（双向 ±300s）。
func TestValidTimestamp(t *testing.T) {
	now := time.Unix(1730000000, 0)
	cases := []struct {
		ts   int64
		want bool
	}{
		{now.Unix(), true},
		{now.Unix() - 299, true},
		{now.Unix() + 299, true},
		{now.Unix() - 301, false},
		{now.Unix() + 301, false},
	}
	for _, c := range cases {
		if got := ValidTimestamp(c.ts, now); got != c.want {
			t.Fatalf("ts=%d 期望 %v，实际 %v", c.ts, c.want, got)
		}
	}
}

// TestDeriveKeysRejectsBadInput 校验密钥派生的入参约束。
func TestDeriveKeysRejectsBadInput(t *testing.T) {
	nonce := make([]byte, NonceSize)
	if _, _, err := DeriveKeys(make([]byte, 16), nonce, nonce); err == nil {
		t.Fatal("16 字节 PSK 应当被拒绝")
	}
	if _, _, err := DeriveKeys(testPSK, nonce, nil); err == nil {
		t.Fatal("缺失 nonce_s 应当被拒绝")
	}
}

// TestHandshakeSidesAgree 校验两端用同一 (psk, nonce 对) 派生出可互通的会话。
func TestHandshakeSidesAgree(t *testing.T) {
	nonceC := bytes.Repeat([]byte{0x01}, NonceSize)
	nonceS := bytes.Repeat([]byte{0x02}, NonceSize)
	beacon, err := NewSessionKeys(testPSK, nonceC, nonceS, SideBeacon)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := NewSessionKeys(testPSK, nonceC, nonceS, SideListener)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := listener.Write(&wire, FramePollAck, []byte("no-task")); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := beacon.Read(&wire, false)
	if err != nil || typ != FramePollAck || string(payload) != "no-task" {
		t.Fatalf("s2c 方向不通：%v %s %q", err, typ, payload)
	}
}
