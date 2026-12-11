package main

// 本文件用一台「假文件节点」验证 0xA8 的取件链：WS 握手 → 凭据握手 → get/chunk 拉取。
// 它把 fsproto v2 的帧编解码、AES-128-GCM 的 AAD 方向、WS 帧的掩码规则一起跑通，
// 避免真机联调时把「协议细节写错」误判成「文件节点拒绝」。

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeFileNode 是一台最小的文件节点数据面：只服务一次拉取。
type fakeFileNode struct {
	ln       net.Listener
	object   []byte
	cred     string
	reject   string // 非空则以明文错误拒绝握手
	sawHello map[string]any
}

// startFakeFileNode 起假节点。
func startFakeFileNode(t *testing.T, object []byte) *fakeFileNode {
	t.Helper()
	cred := make([]byte, 16)
	if _, err := rand.Read(cred); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeFileNode{ln: ln, object: object, cred: hex.EncodeToString(cred), sawHello: map[string]any{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		f.serve(conn, cred)
	}()
	return f
}

// serve 处理一条 WS 连接。
func (f *fakeFileNode) serve(conn net.Conn, cred []byte) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if ok := f.upgrade(conn); !ok {
		return
	}
	srv := &fsClient{conn: conn, br: bufio.NewReaderSize(conn, 32<<10)}

	// 1) 凭据握手：hello 用凭据加密，AAD 方向 req、会话为空。
	raw, err := srv.readMessage()
	if err != nil {
		return
	}
	hello, _, err := fsDecodeFrame(raw, cred, fsAAD(fsRequest, ""))
	if err != nil {
		// 凭据/帧不合法：明文回错误（与真实节点一致）。
		_ = f.writePlainError(conn, "400", "凭据无效")
		return
	}
	f.sawHello["magic"] = hello.Magic
	f.sawHello["op"] = hello.Op
	f.sawHello["fingerprint"] = hello.Fingerprint
	if f.reject != "" {
		_ = f.writePlainError(conn, "400", f.reject)
		return
	}

	// 2) 下发会话：会话密钥 16 字节。
	sessionID := "sess-test"
	sessionKey := make([]byte, 16)
	if _, err := rand.Read(sessionKey); err != nil {
		return
	}
	ack := &fsFrame{
		Type: fsFrameHelloAck, Session: sessionID,
		Key: hex.EncodeToString(sessionKey), Total: int64(len(f.object)),
	}
	pkt, err := fsEncodeFrame(ack, nil, cred, fsAAD(fsResponse, ""))
	if err != nil {
		return
	}
	if err := srv.writeFrame(wsOpBinary, pkt, false); err != nil {
		return
	}

	// 3) 按 get/chunk 分片回数据。
	for {
		raw, err := srv.readMessage()
		if err != nil {
			return
		}
		req, _, err := fsDecodeFrame(raw, sessionKey, fsAAD(fsRequest, sessionID))
		if err != nil {
			return
		}
		if req.Type != fsFrameGet {
			return
		}
		offset := int(req.Offset)
		if offset < 0 || offset > len(f.object) {
			return
		}
		if offset == len(f.object) {
			done, _ := fsEncodeFrame(&fsFrame{Type: fsFrameEnd, Total: int64(len(f.object))}, nil, sessionKey, fsAAD(fsResponse, sessionID))
			_ = srv.writeFrame(wsOpBinary, done, false)
			return
		}
		chunk := f.object[offset:]
		if len(chunk) > fsChunkSize {
			chunk = chunk[:fsChunkSize]
		}
		frame, err := fsEncodeFrame(&fsFrame{
			Type: fsFrameChunk, Offset: int64(offset), Length: int64(len(chunk)), Total: int64(len(f.object)),
		}, chunk, sessionKey, fsAAD(fsResponse, sessionID))
		if err != nil {
			return
		}
		if err := srv.writeFrame(wsOpBinary, frame, false); err != nil {
			return
		}
	}
}

// upgrade 完成 WS 握手（校验 Accept 头由客户端检查，这里只回 101）。
func (f *fakeFileNode) upgrade(conn net.Conn) bool {
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return false
	}
	if !strings.Contains(line, "GET /api/v1/r/abc HTTP/1.1") {
		// 路由/前缀不对：返回 200 伪装页（与真实节点一致）。
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nblocked"))
		return false
	}
	key := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return false
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if name, value, ok := strings.Cut(trimmed, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Key") {
			key = strings.TrimSpace(value)
		}
	}
	if key == "" {
		return false
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	_, err = conn.Write([]byte(resp))
	return err == nil
}

// writePlainError 回一帧明文 JSON 错误。
func (f *fakeFileNode) writePlainError(conn net.Conn, code, message string) error {
	// 真实节点在握手被拒时直接回明文 JSON 包（HTTP 形态）或一条 WS 文本消息；
	// 这里用二进制消息承载，与 fsclient 的 plainErrorMessage 口径一致。
	raw, _ := json.Marshal(map[string]string{"code": code, "message": message})
	srv := &fsClient{conn: conn, br: bufio.NewReader(conn)}
	return srv.writeFrame(wsOpBinary, raw, false)
}

// TestDialFSAndPull 校完整取件：WS 握手 → 凭据握手 → 分片拉取。
func TestDialFSAndPull(t *testing.T) {
	object := make([]byte, fsChunkSize+1234) // 触发两个分片
	for i := range object {
		object[i] = byte(i % 251)
	}
	node := startFakeFileNode(t, object)

	c, err := dialFS(node.ln.Addr().String(), "/r/abc", node.cred)
	if err != nil {
		t.Fatalf("取件握手失败：%v", err)
	}
	defer c.close()

	if c.total != int64(len(object)) {
		t.Fatalf("对象总长不符：%d", c.total)
	}
	got, err := c.pull(int64(len(object)))
	if err != nil {
		t.Fatalf("拉取失败：%v", err)
	}
	if len(got) != len(object) {
		t.Fatalf("拉取长度不符：%d/%d", len(got), len(object))
	}
	for i := range got {
		if got[i] != object[i] {
			t.Fatalf("第 %d 字节不符：%02x != %02x", i, got[i], object[i])
		}
	}
	if node.sawHello["magic"] != fsMagic || node.sawHello["op"] != fsOpPull {
		t.Fatalf("握手帧字段不符：%v", node.sawHello)
	}
}

// TestDialFSRejectsWrongCredential 校凭据错误时把节点给的可读原因带出来。
func TestDialFSRejectsWrongCredential(t *testing.T) {
	node := startFakeFileNode(t, []byte("x"))
	node.reject = "凭据已过期"
	wrong := strings.Repeat("ab", 16)
	_, err := dialFS(node.ln.Addr().String(), "/r/abc", wrong)
	if err == nil {
		t.Fatal("错误凭据应当握手失败")
	}
	if !strings.Contains(err.Error(), "凭据无效") && !strings.Contains(err.Error(), "凭据已过期") {
		t.Fatalf("错误信息应当可读：%v", err)
	}
}

// TestDialFSRejectsWrongRoute 校路由前缀不对时识别为「节点拒绝」而不是超时。
func TestDialFSRejectsWrongRoute(t *testing.T) {
	node := startFakeFileNode(t, []byte("x"))
	_, err := dialFS(node.ln.Addr().String(), "/wrong/route", node.cred)
	if err == nil || !strings.Contains(err.Error(), "WS 握手") {
		t.Fatalf("错误路由应当被识别：%v", err)
	}
}

// TestFSFrameAADDirection 校方向与 AAD 绑定：换方向或换会话都解不开。
func TestFSFrameAADDirection(t *testing.T) {
	key, err := aes.NewCipher([]byte(strings.Repeat("k", 16)))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	_ = gcm

	cred := []byte(strings.Repeat("c", 16))
	pkt, err := fsEncodeFrame(&fsFrame{Type: fsFrameGet, Offset: 3}, nil, cred, fsAAD(fsRequest, "s1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fsDecodeFrame(pkt, cred, fsAAD(fsRequest, "s1")); err != nil {
		t.Fatalf("同方向同会话应当解开：%v", err)
	}
	if _, _, err := fsDecodeFrame(pkt, cred, fsAAD(fsResponse, "s1")); err == nil {
		t.Fatal("换方向应当解不开")
	}
	if _, _, err := fsDecodeFrame(pkt, cred, fsAAD(fsRequest, "s2")); err == nil {
		t.Fatal("换会话应当解不开")
	}
	// 篡改一个字节必须被发现。
	tampered := append([]byte(nil), pkt...)
	tampered[len(tampered)-1] ^= 0xff
	if _, _, err := fsDecodeFrame(tampered, cred, fsAAD(fsRequest, "s1")); err == nil {
		t.Fatal("篡改应当被发现")
	}
}

// TestFSCredentialKeyShape 校凭据必须是 16 字节 hex。
func TestFSCredentialKeyShape(t *testing.T) {
	if _, ok := fsCredentialKey("0123456789abcdef0123456789abcdef"); !ok {
		t.Fatal("合法凭据应被接受")
	}
	for _, bad := range []string{"", "zz", "0123", "0123456789abcdef0123456789abcdefff"} {
		if _, ok := fsCredentialKey(bad); ok {
			t.Fatalf("非法凭据应当被拒绝：%q", bad)
		}
	}
}
