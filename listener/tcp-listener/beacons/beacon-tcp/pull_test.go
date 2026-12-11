package main

// 本文件用 httptest 搭一台最小 HTTP 文件节点，验证 0xA3/0xB4 的取件链：
// 凭据 hello → helloack → get/chunk 分片 → hex 流式解码 → sha256(hex 原文) 校验。
//
// 服务端复用 fsDecodeFrame / fsEncodeFrame 的反方向实现，与真实文件节点
// （internal/fileworker/beaconapi）的帧语义、AAD 方向与 X-VB-Session 请求头
// 口径一致——避免真机联调时把「协议细节写错」误判成「文件节点拒绝」。

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakePullNode 是一台最小的 HTTP 文件节点：只服务拉取方向的一次会话。
type fakePullNode struct {
	server *httptest.Server
	cred   []byte // 一次性凭据（16 字节 AES-128 密钥）
	object []byte // 线上对象：hex 文本

	reject   string // 非空时以明文错误拒绝 hello
	errFrame string // 非空时对首个 get 回 err 帧（模拟会话缺失 / 失效）
	chunk    int    // 分片块长，0 表示 fsHTTPChunkSize

	sessionID  string
	sessionKey []byte

	mu               sync.Mutex
	sawHello         *fsFrame
	helloHasSession  string // hello 请求携带的会话头（应为空）
	sawSessionHeader string // get 请求携带的会话头（应为会话标识）
	gets             int
}

// startFakePullNode 起一台假 HTTP 文件节点并返回它。
func startFakePullNode(t *testing.T, object []byte) *fakePullNode {
	t.Helper()
	cred := make([]byte, 16)
	sessionKey := make([]byte, 16)
	if _, err := rand.Read(cred); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(sessionKey); err != nil {
		t.Fatal(err)
	}
	n := &fakePullNode{
		cred:       cred,
		object:     object,
		sessionID:  "pull-session-test",
		sessionKey: sessionKey,
	}
	n.server = httptest.NewServer(n)
	t.Cleanup(n.server.Close)
	return n
}

// addr 返回任务第 1 段口径的数据面地址（host:port）。
func (n *fakePullNode) addr() string {
	return strings.TrimPrefix(n.server.URL, "http://")
}

// credential 返回任务第 3 段口径的一次性凭据（32 位十六进制）。
func (n *fakePullNode) credential() string {
	return hex.EncodeToString(n.cred)
}

// observation 是假节点的观测快照（并发安全地取测试断言用字段）。
type fakePullObservation struct {
	hello            *fsFrame
	helloHasSession  string
	sawSessionHeader string
	gets             int
}

// observed 取观测快照。
func (n *fakePullNode) observed() fakePullObservation {
	n.mu.Lock()
	defer n.mu.Unlock()
	return fakePullObservation{
		hello:            n.sawHello,
		helloHasSession:  n.helloHasSession,
		sawSessionHeader: n.sawSessionHeader,
		gets:             n.gets,
	}
}

// ServeHTTP 实现文件节点的 HTTP 数据面：无会话头 = 凭据握手，有会话头 = 会话内帧。
func (n *fakePullNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeFakeNodeError(w, http.StatusMethodNotAllowed, "只接受 POST")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, fsHTTPFrameLimit+1))
	if err != nil || len(body) == 0 {
		writeFakeNodeError(w, http.StatusBadRequest, "请求体为空")
		return
	}
	session := strings.TrimSpace(r.Header.Get(fsSessionHeader))
	if session == "" {
		n.mu.Lock()
		n.helloHasSession = r.Header.Get(fsSessionHeader)
		n.mu.Unlock()
		n.serveHello(w, body)
		return
	}
	n.mu.Lock()
	n.sawSessionHeader = session
	n.mu.Unlock()
	n.serveSession(w, body, session)
}

// serveHello 处理凭据握手：解密 hello、核对魔数与指纹，回 helloack。
func (n *fakePullNode) serveHello(w http.ResponseWriter, body []byte) {
	hello, _, err := fsDecodeFrame(body, n.cred, fsAAD(fsRequest, ""))
	if err != nil {
		writeFakeNodeError(w, http.StatusBadRequest, "凭据无效或已使用")
		return
	}
	if hello.Magic != fsMagic || hello.Type != fsFrameHello || hello.Op != fsOpPull {
		writeFakeNodeError(w, http.StatusBadRequest, "握手帧不合法")
		return
	}
	if hello.Fingerprint != fsFingerprint(n.cred) {
		writeFakeNodeError(w, http.StatusBadRequest, "凭据指纹不匹配")
		return
	}
	n.mu.Lock()
	n.sawHello = hello
	n.mu.Unlock()
	if n.reject != "" {
		writeFakeNodeError(w, http.StatusBadRequest, n.reject)
		return
	}
	ack := &fsFrame{
		Type: fsFrameHelloAck, Session: n.sessionID,
		Key: hex.EncodeToString(n.sessionKey), Total: int64(len(n.object)),
	}
	pkt, err := fsEncodeFrame(ack, nil, n.cred, fsAAD(fsResponse, ""))
	if err != nil {
		writeFakeNodeError(w, http.StatusInternalServerError, "应答封装失败")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(pkt)
}

// serveSession 处理会话内帧：按 get 偏移回 chunk，偏移走完回 end。
func (n *fakePullNode) serveSession(w http.ResponseWriter, body []byte, session string) {
	if session != n.sessionID {
		writeFakeNodeError(w, http.StatusBadRequest, "会话不存在或已过期")
		return
	}
	frame, _, err := fsDecodeFrame(body, n.sessionKey, fsAAD(fsRequest, session))
	if err != nil {
		writeFakeNodeError(w, http.StatusBadRequest, "数据帧无法解密")
		return
	}
	aad := fsAAD(fsResponse, session)
	if frame.Type != fsFrameGet {
		n.writeFrameError(w, aad, "意外帧："+frame.Type)
		return
	}
	n.mu.Lock()
	n.gets++
	n.mu.Unlock()
	if n.errFrame != "" {
		n.writeFrameError(w, aad, n.errFrame)
		return
	}
	if frame.Offset < 0 || frame.Offset > int64(len(n.object)) {
		n.writeFrameError(w, aad, "分片偏移非法")
		return
	}
	if frame.Offset == int64(len(n.object)) {
		pkt, _ := fsEncodeFrame(&fsFrame{Type: fsFrameEnd, Total: int64(len(n.object))},
			nil, n.sessionKey, aad)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(pkt)
		return
	}
	size := n.chunk
	if size <= 0 || size > fsHTTPChunkSize {
		size = fsHTTPChunkSize
	}
	chunk := n.object[frame.Offset:]
	if len(chunk) > size {
		chunk = chunk[:size]
	}
	pkt, err := fsEncodeFrame(&fsFrame{
		Type: fsFrameChunk, Offset: frame.Offset, Length: int64(len(chunk)),
		Total: int64(len(n.object)),
	}, chunk, n.sessionKey, aad)
	if err != nil {
		writeFakeNodeError(w, http.StatusInternalServerError, "应答封装失败")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(pkt)
}

// writeFrameError 回一个加密的 err 帧。
func (n *fakePullNode) writeFrameError(w http.ResponseWriter, aad, message string) {
	pkt, err := fsEncodeFrame(&fsFrame{Type: fsFrameErr, Error: message}, nil, n.sessionKey, aad)
	if err != nil {
		writeFakeNodeError(w, http.StatusInternalServerError, "应答封装失败")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(pkt)
}

// writeFakeNodeError 用真机口径的明文 JSON 拒绝请求。
func writeFakeNodeError(w http.ResponseWriter, status int, message string) {
	raw, _ := json.Marshal(map[string]string{
		"code":    fmt.Sprintf("%d", status),
		"message": message,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// payloadHexText 返回二进制载荷的 hex 文本。
func payloadHexText(bin []byte) []byte {
	return []byte(hex.EncodeToString(bin))
}

// payloadSHAHex 返回数据的 sha256（hex）。
func payloadSHAHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// payloadSplitEvery 把字符串按固定长度切片。
func payloadSplitEvery(s string, n int) []string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	return append(out, s)
}

// TestPullPayloadHTTP 校完整取件：hello → helloack → 多轮 get/chunk → hex 解码 → sha256。
func TestPullPayloadHTTP(t *testing.T) {
	bin := make([]byte, 4096)
	for i := range bin {
		bin[i] = byte(i % 251)
	}
	// hex 文本里插入空白：拉取侧必须容忍（大小写由摘要比对覆盖，这里用大写摘要）。
	text := []byte(strings.Join(payloadSplitEvery(hex.EncodeToString(bin), 64), " \r\n"))
	node := startFakePullNode(t, text)
	node.chunk = 333 // 小分片，强制多轮请求

	got, err := pullPayload(node.addr(), "/pull/abc", node.credential(),
		strings.ToUpper(payloadSHAHex(text)), maxPayloadHexBytes)
	if err != nil {
		t.Fatalf("拉取应成功：%v", err)
	}
	if !bytesEqual(got, bin) {
		t.Fatalf("解码结果不符：%d 字节 vs %d 字节", len(got), len(bin))
	}

	obs := node.observed()
	if obs.hello == nil {
		t.Fatal("握手帧未到达假节点")
	}
	if obs.hello.Magic != fsMagic || obs.hello.Type != fsFrameHello || obs.hello.Op != fsOpPull {
		t.Fatalf("握手帧字段不符：%+v", obs.hello)
	}
	if obs.hello.Fingerprint != fsFingerprint(node.cred) {
		t.Fatalf("握手指纹不符：%q", obs.hello.Fingerprint)
	}
	if len(obs.hello.Nonce) != 32 {
		t.Fatalf("握手 nonce 应为 16 字节 hex（32 字符），实得 %q", obs.hello.Nonce)
	}
	if obs.helloHasSession != "" {
		t.Fatalf("hello 不该携带会话头：%q", obs.helloHasSession)
	}
	if obs.sawSessionHeader != node.sessionID {
		t.Fatalf("数据请求应携带会话头 %q，实得 %q", node.sessionID, obs.sawSessionHeader)
	}
	if obs.gets < 2 {
		t.Fatalf("小分片应触发多轮 get，实际只有 %d 轮", obs.gets)
	}
}

// TestPullPayloadDigestMismatch 校第 5 段摘要不符时拒绝交付载荷。
func TestPullPayloadDigestMismatch(t *testing.T) {
	node := startFakePullNode(t, payloadHexText([]byte{1, 2, 3, 4}))
	_, err := pullPayload(node.addr(), "/pull/abc", node.credential(),
		strings.Repeat("00", 32), maxPayloadHexBytes)
	if err == nil || !strings.Contains(err.Error(), "载荷摘要不匹配") {
		t.Fatalf("摘要不符应报「载荷摘要不匹配」，实得：%v", err)
	}
}

// TestPullPayloadRejectsBadHex 校非法 hex 字符与奇数长度都在解码阶段报错。
func TestPullPayloadRejectsBadHex(t *testing.T) {
	cases := []struct {
		name   string
		object []byte
		want   string
	}{
		{"非法字符", []byte("zz"), "非法字符"},
		{"奇数长度", []byte("abc"), "奇数"},
	}
	for _, c := range cases {
		node := startFakePullNode(t, c.object)
		_, err := pullPayload(node.addr(), "/pull/abc", node.credential(),
			payloadSHAHex(c.object), maxPayloadHexBytes)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s 应报 %q，实得：%v", c.name, c.want, err)
		}
	}
}

// TestPullPayloadRejectsOversize 校握手回带的总长超过上限时提前拒绝（不落到解码）。
func TestPullPayloadRejectsOversize(t *testing.T) {
	node := startFakePullNode(t, payloadHexText([]byte{0, 1, 2, 3, 4, 5, 6, 7}))
	_, err := pullPayload(node.addr(), "/pull/abc", node.credential(),
		payloadSHAHex(node.object), 8)
	if err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("超过上限应报错，实得：%v", err)
	}
}

// TestPullPayloadRejectsEmptyObject 校空对象（总长 0）报可读原因。
func TestPullPayloadRejectsEmptyObject(t *testing.T) {
	node := startFakePullNode(t, nil)
	_, err := pullPayload(node.addr(), "/pull/abc", node.credential(),
		payloadSHAHex(nil), maxPayloadHexBytes)
	if err == nil || !strings.Contains(err.Error(), "为空") {
		t.Fatalf("空对象应报错，实得：%v", err)
	}
}

// TestPullPayloadSessionError 校会话内 err 帧的可读原因被带出来
//
// 「会话头缺失 / 会话失效」在真实节点上就是走这条路径：get 请求被拒时节点回
// 加密的 err 帧（HTTP 通道上也可能回明文 400），操作员要能看到原因。
func TestPullPayloadSessionError(t *testing.T) {
	node := startFakePullNode(t, payloadHexText([]byte{1}))
	node.errFrame = "请求缺少会话标识"
	_, err := pullPayload(node.addr(), "/pull/abc", node.credential(),
		payloadSHAHex(node.object), maxPayloadHexBytes)
	if err == nil || !strings.Contains(err.Error(), "请求缺少会话标识") {
		t.Fatalf("会话错误应可读，实得：%v", err)
	}
}

// TestPullPayloadRejectsHello 校握手被节点拒绝时的明文原因被带出来。
func TestPullPayloadRejectsHello(t *testing.T) {
	node := startFakePullNode(t, payloadHexText([]byte{1}))
	node.reject = "凭据无效或已使用"
	_, err := pullPayload(node.addr(), "/pull/abc", node.credential(),
		payloadSHAHex(node.object), maxPayloadHexBytes)
	if err == nil || !strings.Contains(err.Error(), "凭据无效或已使用") {
		t.Fatalf("握手拒绝原因应可读，实得：%v", err)
	}
}

// TestPullPayloadRejectsBadCredential 校凭据形状非法时在本地报错（不发起请求）。
func TestPullPayloadRejectsBadCredential(t *testing.T) {
	_, err := pullPayload("127.0.0.1:1", "/pull/abc", "not-hex", strings.Repeat("00", 32),
		maxPayloadHexBytes)
	if err == nil || !strings.Contains(err.Error(), "凭据") {
		t.Fatalf("非法凭据应报错，实得：%v", err)
	}
	if strings.Contains(err.Error(), "not-hex") {
		t.Fatalf("错误文本不得回显凭据：%v", err)
	}
}

// TestPullPayloadRedactsSecrets 校服务端回显的凭据 / 路由原文会被抹除。
func TestPullPayloadRedactsSecrets(t *testing.T) {
	node := startFakePullNode(t, payloadHexText([]byte{1}))
	cred := node.credential()
	node.reject = "路由 /api/v1/pull/abc 与凭据 " + cred + " 无效"
	_, err := pullPayload(node.addr(), "/pull/abc", cred, payloadSHAHex(node.object), maxPayloadHexBytes)
	if err == nil {
		t.Fatal("握手应被拒绝")
	}
	msg := err.Error()
	if strings.Contains(msg, cred) {
		t.Fatalf("错误文本泄漏凭据：%s", msg)
	}
	if strings.Contains(msg, "pull/abc") {
		t.Fatalf("错误文本泄漏路由：%s", msg)
	}
	if !strings.Contains(msg, "***") {
		t.Fatalf("敏感原文应被替换为 ***：%s", msg)
	}
}

// TestPullPayloadConnectErrorRedacted 校请求失败的错误文本不含路由原文
// （net/http 默认错误会带完整 URL，取件层必须剥掉）。
func TestPullPayloadConnectErrorRedacted(t *testing.T) {
	// 起一个只接受连接、立刻断开的本机假节点：请求必然失败，但不依赖外部服务。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.Close()
	}()
	_, err = pullPayload(ln.Addr().String(), "/pull/secret-route",
		strings.Repeat("ab", 16), strings.Repeat("00", 32), maxPayloadHexBytes)
	if err == nil {
		t.Fatal("对端断连应当失败")
	}
	if strings.Contains(err.Error(), "secret-route") {
		t.Fatalf("请求错误不得回显路由：%v", err)
	}
}

// TestPayloadHexTotalGuard 校 hex 总量护栏（含 64 MiB 常量口径）。
func TestPayloadHexTotalGuard(t *testing.T) {
	if maxPayloadHexBytes != 64<<20 {
		t.Fatalf("hex 总量上限应为 64 MiB，实得 %d", maxPayloadHexBytes)
	}
	if err := payloadHexTotalGuard(0, maxPayloadHexBytes); err == nil {
		t.Fatal("总长 0 应报错")
	}
	if err := payloadHexTotalGuard(-1, maxPayloadHexBytes); err == nil {
		t.Fatal("负总长应报错")
	}
	if err := payloadHexTotalGuard(maxPayloadHexBytes+1, maxPayloadHexBytes); err == nil ||
		!strings.Contains(err.Error(), "上限") {
		t.Fatalf("超过 64 MiB 应报上限错误，实得：%v", err)
	}
	if err := payloadHexTotalGuard(1024, maxPayloadHexBytes); err != nil {
		t.Fatalf("正常总长不应报错：%v", err)
	}
	// maxHex <= 0 时回落到默认上限。
	if err := payloadHexTotalGuard(maxPayloadHexBytes, 0); err != nil {
		t.Fatalf("maxHex<=0 应回落到默认上限：%v", err)
	}
}

// TestVerifyPayloadDigest 校摘要比对（大小写不敏感、空摘要视为不匹配）。
func TestVerifyPayloadDigest(t *testing.T) {
	digest := sha256.Sum256([]byte("shellcode"))
	good := hex.EncodeToString(digest[:])
	if err := verifyPayloadDigest(digest[:], good); err != nil {
		t.Fatalf("正确摘要应通过：%v", err)
	}
	if err := verifyPayloadDigest(digest[:], strings.ToUpper(good)); err != nil {
		t.Fatalf("大写摘要应通过：%v", err)
	}
	if err := verifyPayloadDigest(digest[:], ""); err == nil {
		t.Fatal("空摘要应视为不匹配")
	}
	if err := verifyPayloadDigest(digest[:], strings.Repeat("00", 32)); err == nil {
		t.Fatal("错误摘要应不匹配")
	}
}

// TestNormalizeFSRoute 校拉取路由归一化（与 0xA8 的 WS 拨号同口径）。
func TestNormalizeFSRoute(t *testing.T) {
	cases := map[string]string{
		"/pull/abc":        "/api/v1/pull/abc",
		"pull/abc":         "/api/v1/pull/abc",
		" /pull/abc ":      "/api/v1/pull/abc",
		"/api/v1/pull/abc": "/api/v1/pull/abc",
		"api/v1/pull/abc":  "/api/v1/pull/abc",
	}
	for in, want := range cases {
		if got := normalizeFSRoute(in); got != want {
			t.Fatalf("normalizeFSRoute(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestRedactPayloadText 校抹除工具按长串优先、去重且不动无关文本。
func TestRedactPayloadText(t *testing.T) {
	msg := "请求 /api/v1/r/abc 用凭据 abcdef0123456789 失败"
	got := redactPayloadText(msg, "abcdef0123456789", "/r/abc", "/api/v1/r/abc")
	if strings.Contains(got, "abcdef0123456789") || strings.Contains(got, "/api/v1/r/abc") ||
		strings.Contains(got, "/r/abc") {
		t.Fatalf("敏感原串应被抹除：%s", got)
	}
	if !strings.Contains(got, "请求") || !strings.Contains(got, "失败") {
		t.Fatalf("无关文本应保留：%s", got)
	}
}
