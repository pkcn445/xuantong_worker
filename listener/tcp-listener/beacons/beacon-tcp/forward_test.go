package main

// 0xB5 端口转发的单元测试。
//
// 全部用例只在本机回环上跑：不连真实代理节点、不注入/终止任何进程，
// 只校验解析封装、数据帧编解码、HTTP/WS 协议交互与失败路径。

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"xuantong/tcpproto"
)

// 测试用的固定凭据（与平台格式一致）。
const (
	// testForwardKey 是 16 位转发 key。
	testForwardKey = "0123456789abcdef"
	// testStreamKey 是 32 位 hex 的 per-stream 帧密钥（解码后 16 字节）。
	testStreamKey = "00112233445566778899aabbccddeeff"
)

// TestParseForwardTask 覆盖 0xB5 解析封装：六段 / 旧四段 / socks5 / 非法内容。
func TestParseForwardTask(t *testing.T) {
	const base = "ws://127.0.0.1:27006/ctl"
	cases := []struct {
		name       string
		content    string
		wantMode   string
		wantTrans  string
		wantTarget string
		wantID     string
		wantErr    bool
		// wantUnsupported 表示预期的错误属于能力边界（StatusUnsupported 口径）。
		wantUnsupported bool
	}{
		{
			name: "六段固定目标", content: base + "|" + testForwardKey + "|10.0.0.5:445|fwd-1|port|direct",
			wantMode: tcpproto.ForwardModePort, wantTrans: tcpproto.ForwardTransportDirect,
			wantTarget: "10.0.0.5:445", wantID: "fwd-1",
		},
		{
			name: "旧四段缺省 port/direct", content: base + "|" + testForwardKey + "|10.0.0.5:445|fwd-2",
			wantMode: tcpproto.ForwardModePort, wantTrans: tcpproto.ForwardTransportDirect,
			wantTarget: "10.0.0.5:445", wantID: "fwd-2",
		},
		{
			name: "空模式与空传输按缺省", content: base + "|" + testForwardKey + "|10.0.0.5:445|fwd-3||",
			wantMode: tcpproto.ForwardModePort, wantTrans: tcpproto.ForwardTransportDirect,
			wantTarget: "10.0.0.5:445", wantID: "fwd-3",
		},
		{
			name: "socks5 动态目标", content: base + "|" + testForwardKey + "|-|fwd-4|socks5|direct",
			wantMode: tcpproto.ForwardModeSOCKS5, wantTrans: tcpproto.ForwardTransportDirect,
			wantTarget: "-", wantID: "fwd-4",
		},
		{
			name: "socks5 回落固定目标", content: base + "|" + testForwardKey + "|127.0.0.1:8080|fwd-5|socks5",
			wantMode: tcpproto.ForwardModeSOCKS5, wantTrans: tcpproto.ForwardTransportDirect,
			wantTarget: "127.0.0.1:8080", wantID: "fwd-5",
		},
		{
			name: "lateral 传输解析通过", content: base + "|" + testForwardKey + "|10.0.0.5:445|fwd-6|port|lateral",
			wantMode: tcpproto.ForwardModePort, wantTrans: tcpproto.ForwardTransportLateral,
			wantTarget: "10.0.0.5:445", wantID: "fwd-6",
		},
		{
			name: "段数不足", content: "ws://h|" + testForwardKey + "|10.0.0.5:445",
			wantErr: true,
		},
		{
			name: "未知目标模式", content: base + "|" + testForwardKey + "|10.0.0.5:445|fwd|bogus",
			wantErr: true,
		},
		{
			name: "未知数据面传输", content: base + "|" + testForwardKey + "|10.0.0.5:445|fwd|port|bogus",
			wantErr: true,
		},
		{
			name: "转发 key 过短", content: base + "|0123456789abcde|10.0.0.5:445|fwd",
			wantErr: true,
		},
		{
			name: "转发 key 过长", content: base + "|0123456789abcdef0|10.0.0.5:445|fwd",
			wantErr: true,
		},
		{
			name: "转发 ID 为空", content: base + "|" + testForwardKey + "|10.0.0.5:445|",
			wantErr: true,
		},
		{
			name: "port 模式目标缺失", content: base + "|" + testForwardKey + "|-|fwd|port",
			wantErr: true,
		},
		{
			name: "目标没有端口", content: base + "|" + testForwardKey + "|10.0.0.5|fwd|port",
			wantErr: true,
		},
		{
			name: "目标端口越界", content: base + "|" + testForwardKey + "|10.0.0.5:70000|fwd|port",
			wantErr: true,
		},
		{
			name: "控制地址协议非法", content: "http://h/ctl|" + testForwardKey + "|10.0.0.5:445|fwd",
			wantErr: true,
		},
		{
			name: "控制地址缺主机", content: "ws:///ctl|" + testForwardKey + "|10.0.0.5:445|fwd",
			wantErr: true,
		},
		{
			name: "wss 是能力边界", content: "wss://h/ctl|" + testForwardKey + "|10.0.0.5:445|fwd",
			wantUnsupported: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := parseForwardTask(tc.content)
			switch {
			case tc.wantUnsupported:
				if !errorsIsUnsupported(err) {
					t.Fatalf("应判能力边界：err=%v", err)
				}
				if !strings.HasPrefix(err.Error(), "不支持该功能") {
					t.Fatalf("能力边界文案不符：%q", err.Error())
				}
				return
			case tc.wantErr:
				if err == nil {
					t.Fatalf("非法内容应当解析失败：%q", tc.content)
				}
				// 解析错误不得回显 16 位转发 key（凭据卫生）。
				if strings.Contains(err.Error(), testForwardKey) {
					t.Fatalf("解析错误泄露了转发 key：%q", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败：%v", err)
			}
			if spec.Mode != tc.wantMode {
				t.Fatalf("mode = %q，期望 %q", spec.Mode, tc.wantMode)
			}
			if spec.Transport != tc.wantTrans {
				t.Fatalf("transport = %q，期望 %q", spec.Transport, tc.wantTrans)
			}
			if spec.Target != tc.wantTarget {
				t.Fatalf("target = %q，期望 %q", spec.Target, tc.wantTarget)
			}
			if spec.ForwardID != tc.wantID {
				t.Fatalf("forward_id = %q，期望 %q", spec.ForwardID, tc.wantID)
			}
			// 控制隧道按查询串寻址：type=t&key=<16 位转发 key>。
			q := spec.ctrlURL.Query()
			if q.Get("type") != "t" || q.Get("key") != testForwardKey {
				t.Fatalf("控制 URL 查询串不符：%q", spec.ctrlURL.RawQuery)
			}
		})
	}
}

// errorsIsUnsupported 判断错误是否是能力边界错误。
func errorsIsUnsupported(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), errForwardUnsupported.Error())
}

// TestForwardFrameCrypto 覆盖数据帧加解密：往返、确定性、与独立实现交叉验证、
// 空串/非法 hex/错误 key 拒绝。
func TestForwardFrameCrypto(t *testing.T) {
	raw, err := hex.DecodeString(testStreamKey)
	if err != nil || len(raw) != 16 {
		t.Fatalf("测试帧密钥非法：%v", err)
	}
	key := string(raw)
	otherKey := "fedcba9876543210"

	plaintexts := []string{
		"hello",
		"中文与空格的往返",
		strings.Repeat("A", 4096),
		strings.Repeat("0123456789abcdef", 1024), // 16 KiB，超过单帧读取块
	}
	for _, plain := range plaintexts {
		frame, err := sealForwardFrame([]byte(plain), key)
		if err != nil {
			t.Fatalf("加密失败：%v", err)
		}
		// 旧格式：小写 hex、长度是 16 字节块的整数倍（32 个 hex 字符）。
		if !isLowerHexText(frame) || len(frame)%32 != 0 {
			t.Fatalf("密文形态不符（期望小写 hex、块整数倍）：len=%d", len(frame))
		}
		// 固定 IV：同一明文两次加密必须得到同一密文（平台 AESEncrypt 的语义）。
		again, err := sealForwardFrame([]byte(plain), key)
		if err != nil || again != frame {
			t.Fatalf("旧格式应当确定性加密：err=%v same=%v", err, again == frame)
		}
		// 与测试侧独立实现交叉验证：生产加密 = 独立加密，两侧解密互通。
		if got := testSealFrame(plain, key); got != frame {
			t.Fatalf("加密布局与独立实现不一致")
		}
		plainOut, ok := openForwardFrame(frame, key)
		if !ok || string(plainOut) != plain {
			t.Fatalf("解密往返失败：ok=%v len=%d", ok, len(plainOut))
		}
		if got, ok := testOpenFrame(frame, key); !ok || got != plain {
			t.Fatalf("独立实现解密生产密文失败：ok=%v", ok)
		}
		if got, ok := openForwardFrame(testSealFrame(plain, key), key); !ok || string(got) != plain {
			t.Fatalf("生产实现解密独立密文失败：ok=%v", ok)
		}
	}

	frame, err := sealForwardFrame([]byte("hello"), key)
	if err != nil {
		t.Fatal(err)
	}
	rejects := []struct {
		name  string
		frame string
		key   string
	}{
		{"空帧", "", key},
		{"非 hex", "not-hex-text", key},
		{"奇数长度 hex", "abc", key},
		{"长度非块整数倍", strings.Repeat("00", 15), key},
		{"错误 key", frame, otherKey},
		{"v2 前缀", "v2:" + frame, key},
		{"v3 前缀", "v3:" + frame, key},
		{"密钥过短", frame, "short-key"},
		{"密钥过长", frame, "0123456789abcdefg"},
	}
	for _, tc := range rejects {
		t.Run("拒绝/"+tc.name, func(t *testing.T) {
			if plain, ok := openForwardFrame(tc.frame, tc.key); ok {
				t.Fatalf("应当解密失败，却得到 %q", string(plain))
			}
		})
	}
	// 空明文加密后解密必须拒绝（协议约定空串视为失败，不能写进目标连接）。
	if empty, ok := openForwardFrame(testSealFrame("", key), key); ok {
		t.Fatalf("空明文应当拒绝：%q", string(empty))
	}
	// 加密侧密钥长度非法必须报错（不 panic、不产出半成品）。
	if _, err := sealForwardFrame([]byte("x"), "short"); err == nil {
		t.Fatal("短密钥加密应当报错")
	}
}

// TestForwardPKCS7Padding 覆盖补码/去补码的边界与非法填充。
func TestForwardPKCS7Padding(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i + 1)
		}
		padded := forwardPKCS7Pad(data, aes.BlockSize)
		if len(padded) <= len(data) || len(padded)%aes.BlockSize != 0 {
			t.Fatalf("n=%d 补码后长度不符：%d", n, len(padded))
		}
		got, ok := forwardPKCS7Unpad(padded)
		if !ok || !bytes.Equal(got, data) {
			t.Fatalf("n=%d 去补码往返失败：ok=%v", n, ok)
		}
	}
	bad := [][]byte{
		nil,
		make([]byte, 15),                     // 非块整数倍
		append(make([]byte, 15), 0x00),       // 填充值 0 非法
		append(make([]byte, 15), 0x11),       // 填充值 >16 非法
		append(make([]byte, 14), 0x02, 0x03), // 填充字节不一致
	}
	for i, data := range bad {
		if _, ok := forwardPKCS7Unpad(data); ok {
			t.Fatalf("非法填充 #%d 应当拒绝", i)
		}
	}
}

// TestForwardFramePlatformVector 用平台权威实现（internal proxyworker 依赖的
// pkg/crypto.AESEncrypt）算出的固定向量钉住帧布局：IV=16 字节密钥本身、PKCS7、
// 小写 hex。任何一处漂移都会让这里失败（与代理节点互通的关键点）。
func TestForwardFramePlatformVector(t *testing.T) {
	const key = "0123456789abcdef"
	vectors := map[string]string{
		"hello":          "30e7cbb71cd9d18812e3ee5c3f294563",
		"ping-from-node": "0c6696b9b19b7e3b65e066bc2287a379",
	}
	for plain, want := range vectors {
		got, err := sealForwardFrame([]byte(plain), key)
		if err != nil {
			t.Fatalf("加密 %q 失败：%v", plain, err)
		}
		if got != want {
			t.Fatalf("与平台 AESEncrypt 向量不符：plain=%q got=%s want=%s", plain, got, want)
		}
		plainOut, ok := openForwardFrame(want, key)
		if !ok || string(plainOut) != plain {
			t.Fatalf("平台向量解密失败：ok=%v", ok)
		}
	}
	// 空明文同样按平台补码，但解密侧按协议拒绝空串（不会写进目标连接）。
	emptyFrame, err := sealForwardFrame(nil, key)
	if err != nil || emptyFrame != "ed47fee0545c3fa7dd070d44b86e98d9" {
		t.Fatalf("空明文向量不符：%q err=%v", emptyFrame, err)
	}
	if _, ok := openForwardFrame(emptyFrame, key); ok {
		t.Fatal("空明文解密应当拒绝")
	}
}

// TestParseForwardOpenFrame 覆盖 open 控制帧段数口径（port 3 段 / socks5 4 段 /
// 带版本段）与帧密钥校验。
func TestParseForwardOpenFrame(t *testing.T) {
	cases := []struct {
		name       string
		frame      string
		mode       string
		wantToken  string
		wantTarget string
		wantCipher int
		wantErr    bool
	}{
		{name: "port 三段", frame: "open|tok-1|" + testStreamKey, mode: tcpproto.ForwardModePort, wantToken: "tok-1"},
		{name: "port 带版本段", frame: "open|tok-2|" + testStreamKey + "|3", mode: tcpproto.ForwardModePort, wantToken: "tok-2", wantCipher: 3},
		{name: "socks5 四段", frame: "open|tok-3|" + testStreamKey + "|10.0.0.9:3389", mode: tcpproto.ForwardModeSOCKS5, wantToken: "tok-3", wantTarget: "10.0.0.9:3389"},
		{name: "socks5 带版本段", frame: "open|tok-4|" + testStreamKey + "|10.0.0.9:3389|3", mode: tcpproto.ForwardModeSOCKS5, wantToken: "tok-4", wantTarget: "10.0.0.9:3389", wantCipher: 3},
		{name: "socks5 目标缺失回落", frame: "open|tok-5|" + testStreamKey, mode: tcpproto.ForwardModeSOCKS5, wantToken: "tok-5"},
		{name: "非 open 前缀", frame: "ready|a|b", mode: tcpproto.ForwardModePort, wantErr: true},
		{name: "缺帧密钥", frame: "open|tok", mode: tcpproto.ForwardModePort, wantErr: true},
		{name: "空 token", frame: "open||" + testStreamKey, mode: tcpproto.ForwardModePort, wantErr: true},
		{name: "帧密钥非 hex", frame: "open|tok|zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", mode: tcpproto.ForwardModePort, wantErr: true},
		{name: "帧密钥长度不足", frame: "open|tok|00112233445566778899aabbccddee", mode: tcpproto.ForwardModePort, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			open, err := parseForwardOpenFrame(tc.frame, tc.mode)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("非法 open 帧应当解析失败：%q", tc.frame)
				}
				// 帧密钥不得回显在错误里。
				if strings.Contains(err.Error(), testStreamKey) {
					t.Fatalf("错误泄露了帧密钥：%q", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败：%v", err)
			}
			if open.token != tc.wantToken || open.target != tc.wantTarget || open.cipherVer != tc.wantCipher {
				t.Fatalf("解析结果不符：%+v", open)
			}
			if len(open.key) != 16 {
				t.Fatalf("帧密钥长度 = %d，期望 16", len(open.key))
			}
		})
	}
	// 畸形帧也要尽量抠出 token，供回 error 帧用。
	if got := forwardOpenToken("open|tok-x|bad"); got != "tok-x" {
		t.Fatalf("forwardOpenToken = %q", got)
	}
	if got := forwardOpenToken("open|"); got != "" {
		t.Fatalf("畸形帧不应抠出 token：%q", got)
	}
}

// startTestEchoServer 起一个只在本机回环上的最小 TCP echo 服务。
func startTestEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo 服务监听失败：%v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// writeTestCloseFrame 写一个带自定义关闭码的服务端 Close 帧。
func writeTestCloseFrame(w io.Writer, code int) error {
	payload := []byte{byte(code >> 8), byte(code)}
	head := []byte{0x80 | wsOpClose, byte(len(payload))}
	_, err := w.Write(append(head, payload...))
	return err
}

// fakeProxyNode 是最小代理节点模拟器：同一个本机 TCP 监听上按查询串区分控制面
// （type=t）与数据面（type=d），完成手写 WS 握手后按 0xB5 协议与后门交互。
//
// 它独立实现旧格式数据帧的加解密（testSealFrame/testOpenFrame），和生产实现
// 交叉验证帧布局，避免「两边错成一样」。
type fakeProxyNode struct {
	t  *testing.T
	ln net.Listener

	forwardKey string
	streamKey  string
	token      string

	// dataDone 在数据面交互结束（含失败）后关闭；dataResult 带断言结果。
	dataDone   chan struct{}
	dataMu     sync.Mutex
	dataResult error
	// controlErr 是控制面断言结果。
	controlErr chan error
}

// newFakeProxyNode 起一个假代理节点。
func newFakeProxyNode(t *testing.T) *fakeProxyNode {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("假代理节点监听失败：%v", err)
	}
	n := &fakeProxyNode{
		t:          t,
		ln:         ln,
		forwardKey: testForwardKey,
		streamKey:  testStreamKey,
		token:      "stream-e2e",
		dataDone:   make(chan struct{}),
		controlErr: make(chan error, 1),
	}
	t.Cleanup(func() { _ = ln.Close() })
	go n.acceptLoop()
	return n
}

// dataError 返回数据面断言结果（须在 <-dataDone 之后调用）。
func (n *fakeProxyNode) dataError() error {
	n.dataMu.Lock()
	defer n.dataMu.Unlock()
	return n.dataResult
}

// wsURL 返回控制 WebSocket 地址（不含查询串）。
func (n *fakeProxyNode) wsURL() string { return "ws://" + n.ln.Addr().String() + "/forward" }

// acceptLoop 接受控制面与数据面的所有连接。
func (n *fakeProxyNode) acceptLoop() {
	for {
		conn, err := n.ln.Accept()
		if err != nil {
			return
		}
		go n.handleConn(conn)
	}
}

// handleConn 读 WS 握手请求 → 回 101 → 按 type 分派控制/数据面。
func (n *fakeProxyNode) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	acceptKey := ""
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if name, value, ok := strings.Cut(trimmed, ":"); ok &&
			strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Key") {
			acceptKey = strings.TrimSpace(value)
		}
	}
	fields := strings.Fields(reqLine)
	if len(fields) < 2 || acceptKey == "" {
		return
	}
	u, err := url.Parse(fields[1])
	if err != nil {
		return
	}
	q := u.Query()
	if q.Get("key") != n.forwardKey {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: "+wsAccept(acceptKey)+"\r\n\r\n"); err != nil {
		return
	}
	switch q.Get("type") {
	case "t":
		n.serveControl(conn, br)
	case "d":
		if q.Get("stream") != n.token {
			return
		}
		n.serveData(conn, br)
	}
}

// serveControl 模拟控制隧道：hello → ready → open → 等数据面交互完 → 4001 关闭。
func (n *fakeProxyNode) serveControl(conn net.Conn, br *bufio.Reader) {
	var err error
	defer func() { n.controlErr <- err }()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hello, herr := readTestTextFrame(br)
	if herr != nil {
		err = fmt.Errorf("读取 hello 失败：%w", herr)
		return
	}
	if hello != proxyHelloFrame {
		err = fmt.Errorf("hello 帧不符：%q", hello)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	// ready 的第 4 段是节点自报的密文版本；后门必须忽略它（绝不声明 v3）。
	if werr := writeTestTextFrame(conn, "ready|fwd-e2e|27015|3"); werr != nil {
		err = fmt.Errorf("发送 ready 失败：%w", werr)
		return
	}
	if werr := writeTestTextFrame(conn, "open|"+n.token+"|"+n.streamKey); werr != nil {
		err = fmt.Errorf("发送 open 失败：%w", werr)
		return
	}
	select {
	case <-n.dataDone:
	case <-time.After(10 * time.Second):
		err = fmt.Errorf("等待后门数据通道超时")
		return
	}
	if derr := n.dataError(); derr != nil {
		err = derr
		return
	}
	// 数据面验完：按 4001 关闭控制隧道，后门应判「永久退出」。
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = writeTestCloseFrame(conn, proxyCloseForwardClosed)
}

// serveData 模拟数据隧道：发一段加密数据 → 校验后门回显帧 → 发 fin → 校验
// 后门回传的 fin。数据帧加解密用测试侧独立实现。
func (n *fakeProxyNode) serveData(conn net.Conn, br *bufio.Reader) {
	var err error
	defer func() {
		n.dataMu.Lock()
		n.dataResult = err
		n.dataMu.Unlock()
		close(n.dataDone)
	}()
	raw, kerr := hex.DecodeString(n.streamKey)
	if kerr != nil || len(raw) != 16 {
		err = fmt.Errorf("测试帧密钥非法")
		return
	}
	streamKey := string(raw)

	// 节点 → 后门：加密的固定内容；后门解密后写进 echo 目标，回显再加密回传。
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if werr := writeTestTextFrame(conn, testSealFrame("ping-from-node", streamKey)); werr != nil {
		err = fmt.Errorf("发送数据帧失败：%w", werr)
		return
	}
	// 后门 → 节点：收加密帧并独立解密，必须拿到 echo 回来的同一段内容。
	deadline := time.Now().Add(10 * time.Second)
	gotEcho := false
	for !gotEcho && time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		msg, rerr := readTestTextFrame(br)
		if rerr != nil {
			err = fmt.Errorf("读取后门回帧失败：%w", rerr)
			return
		}
		plain, ok := testOpenFrame(msg, streamKey)
		if !ok {
			err = fmt.Errorf("后门回帧解密失败（帧布局与平台旧格式不一致）")
			return
		}
		if plain == "ping-from-node" {
			gotEcho = true
		}
	}
	if !gotEcho {
		err = fmt.Errorf("未收到后门回显的加密帧")
		return
	}
	// 半关闭：节点发 fin，后门应对 echo 目标 CloseWrite，随后回传自己的 fin。
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if werr := writeTestTextFrame(conn, proxyFinFrame); werr != nil {
		err = fmt.Errorf("发送 fin 失败：%w", werr)
		return
	}
	gotFin := false
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		msg, rerr := readTestTextFrame(br)
		if rerr != nil {
			break
		}
		if msg == proxyFinFrame {
			gotFin = true
			break
		}
	}
	if !gotFin {
		err = fmt.Errorf("未收到后门回传的 fin 帧")
		return
	}
}

// waitTestError 在超时内等一个 chan error 的结果。
func waitTestError(t *testing.T, ch <-chan error, timeout time.Duration, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(timeout):
		t.Fatalf("等待%s超时", what)
		return nil
	}
}

// TestForwardTunnelAgainstFakeProxyNode 是正向端到端用例：
// 控制握手（hello/ready/open）+ 数据帧加解密双向 + fin 半关闭 + 4001 永久退出。
func TestForwardTunnelAgainstFakeProxyNode(t *testing.T) {
	echoAddr := startTestEchoServer(t)
	node := newFakeProxyNode(t)

	content := node.wsURL() + "|" + testForwardKey + "|" + echoAddr + "|fwd-e2e|port|direct"
	spec, err := parseForwardTask(content)
	if err != nil {
		t.Fatalf("解析任务内容失败：%v", err)
	}
	permanent, reason := forwardControlLoop(spec)
	if !permanent {
		t.Fatalf("4001 应判永久退出：permanent=%v reason=%q", permanent, reason)
	}
	if reason != "转发已关闭" {
		t.Fatalf("退出原因不符：%q", reason)
	}
	select {
	case <-node.dataDone:
	case <-time.After(5 * time.Second):
		t.Fatal("等待数据面断言超时")
	}
	if derr := node.dataError(); derr != nil {
		t.Fatalf("数据面协议不符：%v", derr)
	}
	if cerr := waitTestError(t, node.controlErr, 5*time.Second, "控制面断言"); cerr != nil {
		t.Fatalf("控制面协议不符：%v", cerr)
	}
}

// startTestCloseCodeProxy 起一个只完成「hello → ready → Close(code)」的假控制隧道。
func startTestCloseCodeProxy(t *testing.T, code int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败：%v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		acceptKey := ""
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				return
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			if name, value, ok := strings.Cut(trimmed, ":"); ok &&
				strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Key") {
				acceptKey = strings.TrimSpace(value)
			}
		}
		if _, werr := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+wsAccept(acceptKey)+"\r\n\r\n"); werr != nil {
			return
		}
		if _, rerr := readTestTextFrame(br); rerr != nil {
			return
		}
		_ = writeTestTextFrame(conn, "ready|fwd-code|27015|3")
		_ = writeTestCloseFrame(conn, code)
	}()
	return "ws://" + ln.Addr().String() + "/ctl"
}

// TestForwardControlCloseClassification 覆盖控制 WS 关闭码分类。
func TestForwardControlCloseClassification(t *testing.T) {
	cases := []struct {
		name      string
		code      int
		permanent bool
		reason    string
	}{
		{name: "4001 转发已关闭", code: proxyCloseForwardClosed, permanent: true, reason: "转发已关闭"},
		{name: "4002 被新连接取代", code: proxyCloseReplaced, permanent: true, reason: "转发任务已被新连接取代"},
		{name: "4003 协议校验失败", code: proxyCloseProtocol, permanent: true, reason: "代理节点协议校验失败"},
		{name: "1001 停机稍后重试", code: 1001, permanent: false, reason: "控制隧道断开"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := startTestCloseCodeProxy(t, tc.code) + "|" + testForwardKey + "|127.0.0.1:1|fwd-code"
			spec, err := parseForwardTask(content)
			if err != nil {
				t.Fatalf("解析任务内容失败：%v", err)
			}
			permanent, reason := forwardControlLoop(spec)
			if permanent != tc.permanent || reason != tc.reason {
				t.Fatalf("分类不符：permanent=%v reason=%q，期望 %v/%q",
					permanent, reason, tc.permanent, tc.reason)
			}
		})
	}
}

// startTestHTTPStatusServer 起一个只回固定 HTTP 状态行的 TCP 服务（不做 WS 握手）。
func startTestHTTPStatusServer(t *testing.T, statusLine string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败：%v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				return
			}
			if strings.TrimSpace(line) == "" {
				break
			}
		}
		_, _ = io.WriteString(conn, statusLine+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}()
	return "ws://" + ln.Addr().String() + "/ctl"
}

// TestForwardControlHandshakeStatus 覆盖 WS 握手 HTTP 状态码的永久退出/重试分类。
func TestForwardControlHandshakeStatus(t *testing.T) {
	cases := []struct {
		name      string
		status    string
		permanent bool
		reason    string
	}{
		{name: "401 永久退出", status: "HTTP/1.1 401 Unauthorized", permanent: true, reason: "转发已关闭或代理节点拒绝接入"},
		{name: "404 永久退出", status: "HTTP/1.1 404 Not Found", permanent: true, reason: "转发已关闭或代理节点拒绝接入"},
		{name: "503 稍后重试", status: "HTTP/1.1 503 Service Unavailable", permanent: false, reason: "代理节点监听器未就绪"},
		{name: "502 稍后重试", status: "HTTP/1.1 502 Bad Gateway", permanent: false, reason: "代理节点握手失败（HTTP 502）"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := startTestHTTPStatusServer(t, tc.status) + "|" + testForwardKey + "|127.0.0.1:1|fwd-status"
			spec, err := parseForwardTask(content)
			if err != nil {
				t.Fatalf("解析任务内容失败：%v", err)
			}
			permanent, reason := forwardControlLoop(spec)
			if permanent != tc.permanent || reason != tc.reason {
				t.Fatalf("分类不符：permanent=%v reason=%q，期望 %v/%q",
					permanent, reason, tc.permanent, tc.reason)
			}
		})
	}
}

// resetForwardRuns 停掉本进程内的后台转发循环并清空去重表（测试隔离用）。
func resetForwardRuns() {
	forwardRuns.mu.Lock()
	runs := forwardRuns.active
	forwardRuns.active = make(map[string]chan struct{})
	forwardRuns.mu.Unlock()
	for _, stop := range runs {
		close(stop)
	}
}

// forwardRunActive 报告某个 forward_id 是否仍在后台循环里（测试观测用）。
func forwardRunActive(forwardID string) bool {
	forwardRuns.mu.Lock()
	defer forwardRuns.mu.Unlock()
	_, ok := forwardRuns.active[forwardID]
	return ok
}

// TestExecuteForwardLifecycle 覆盖任务受理语义：立即回执、去重、参数错误、
// 能力边界文案。
func TestExecuteForwardLifecycle(t *testing.T) {
	resetForwardRuns()
	t.Cleanup(resetForwardRuns)
	b, err := newBeacon(&config{ListenerAddr: "127.0.0.1:1", PSK: testPSKHex, SleepSeconds: 5})
	if err != nil {
		t.Fatal(err)
	}
	content := "ws://127.0.0.1:1/ctl|" + testForwardKey + "|127.0.0.1:445|fwd-accept"
	task := tcpproto.Task{ID: "t1", Type: tcpproto.TaskPortForward, Content: []byte(content), Token: 7}
	res := b.execute(task)
	if res.Status != tcpproto.StatusOK || string(res.Output) != "正在等待代理节点接入" {
		t.Fatalf("受理结果不符：%+v", res)
	}
	if res.TaskID != "t1" || res.Token != 7 {
		t.Fatalf("结果信封不符：%+v", res)
	}
	// 同一 forward_id 重复下发：去重，不再启动第二条循环。
	res = b.executeForward(task)
	if res.Status != tcpproto.StatusOK || string(res.Output) != "转发任务已在运行" {
		t.Fatalf("去重结果不符：%+v", res)
	}

	// 参数错误：StatusError，且原因不回显转发 key。
	bad := tcpproto.Task{ID: "t2", Content: []byte("ws://127.0.0.1:1/ctl|" + testForwardKey + "|bad-target|fwd-bad")}
	res = b.executeForward(bad)
	if res.Status != tcpproto.StatusError {
		t.Fatalf("非法内容应当失败：%+v", res)
	}
	if !strings.Contains(string(res.Output), "端口转发参数错误") {
		t.Fatalf("失败原因不符：%q", res.Output)
	}
	if strings.Contains(string(res.Output), testForwardKey) {
		t.Fatalf("失败原因泄露了转发 key：%q", res.Output)
	}

	// lateral：未配置横向链路的直连后门按能力边界回报。
	lateral := tcpproto.Task{ID: "t3", Content: []byte("ws://127.0.0.1:1/ctl|" + testForwardKey + "|-|fwd-lat|socks5|lateral")}
	res = b.executeForward(lateral)
	if res.Status != tcpproto.StatusUnsupported || string(res.Output) != "不支持该功能：当前后门未配置横向链路" {
		t.Fatalf("lateral 能力边界结果不符：%+v", res)
	}
	// 配了横向链路的后门：本轮仍只实现 direct，同样是能力边界。
	leaf, err := newBeacon(&config{
		ListenerAddr: "127.0.0.1:1", PSK: testPSKHex, SleepSeconds: 5,
		Lateral: lateralConfig{Role: lateralRoleParent},
	})
	if err != nil {
		t.Fatal(err)
	}
	res = leaf.executeForward(lateral)
	if res.Status != tcpproto.StatusUnsupported || !strings.Contains(string(res.Output), "横向链路") {
		t.Fatalf("已配置链路时的能力边界结果不符：%+v", res)
	}

	// wss：手写 WS 客户端没有 TLS 分支，按能力边界回报。
	wss := tcpproto.Task{ID: "t4", Content: []byte("wss://127.0.0.1:1/ctl|" + testForwardKey + "|127.0.0.1:445|fwd-wss")}
	res = b.executeForward(wss)
	if res.Status != tcpproto.StatusUnsupported || !strings.HasPrefix(string(res.Output), "不支持该功能") {
		t.Fatalf("wss 能力边界结果不符：%+v", res)
	}
}

// TestExecuteForwardPermanentExitReleasesRun 覆盖后台循环：控制隧道被 4001 关闭
// 后，后台应永久退出并释放 forward_id 去重登记（否则同一转发无法重新下发）。
func TestExecuteForwardPermanentExitReleasesRun(t *testing.T) {
	resetForwardRuns()
	t.Cleanup(resetForwardRuns)
	b, err := newBeacon(&config{ListenerAddr: "127.0.0.1:1", PSK: testPSKHex, SleepSeconds: 5})
	if err != nil {
		t.Fatal(err)
	}
	content := startTestCloseCodeProxy(t, proxyCloseForwardClosed) + "|" + testForwardKey + "|127.0.0.1:1|fwd-perm"
	res := b.executeForward(tcpproto.Task{ID: "t5", Content: []byte(content), Token: 1})
	if res.Status != tcpproto.StatusOK || string(res.Output) != "正在等待代理节点接入" {
		t.Fatalf("受理结果不符：%+v", res)
	}
	deadline := time.Now().Add(10 * time.Second)
	for forwardRunActive("fwd-perm") {
		if time.Now().After(deadline) {
			t.Fatal("4001 后后台转发循环未永久退出")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// testSealFrame 是旧格式数据帧的测试侧独立实现：
// AES-128-CBC + PKCS7，IV = 16 字节密钥本身，输出小写 hex。
func testSealFrame(plain, key string) string {
	if len(key) != aes.BlockSize {
		return ""
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return ""
	}
	padding := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append([]byte(plain), bytes.Repeat([]byte{byte(padding)}, padding)...)
	out := make([]byte, len(buf))
	cipher.NewCBCEncrypter(block, []byte(key)).CryptBlocks(out, buf)
	return hex.EncodeToString(out)
}

// testOpenFrame 是测试侧独立的旧格式解密实现。
func testOpenFrame(frame, key string) (string, bool) {
	if len(key) != aes.BlockSize || frame == "" {
		return "", false
	}
	raw, err := hex.DecodeString(frame)
	if err != nil || len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return "", false
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", false
	}
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, []byte(key)).CryptBlocks(out, raw)
	padding := int(out[len(out)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(out) {
		return "", false
	}
	for _, b := range out[len(out)-padding:] {
		if int(b) != padding {
			return "", false
		}
	}
	return string(out[:len(out)-padding]), true
}

// isLowerHexText 判断 s 是否是小写十六进制文本（长度偶数）。
func isLowerHexText(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
