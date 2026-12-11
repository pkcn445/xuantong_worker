package main

// 本文件是 0xA8 的取件链：WebSocket 承载 + 文件面帧协议（fsproto v2）+ 凭据握手。
//
// 事实来源：
//   - 帧格式与常量：sdk/beaconsdk/fsproto.go（逐字节同形，这里为 go 1.20 的后门
//     重新实现一份，因为 beacon 模块不能引用声明 go 1.27 的 SDK 模块）
//   - 线上行为：sdk/spec/beacon-development.md §5（0xA8 固定走 WS RAPI[1]）
//
// 纪律：一次性凭据只作为握手首帧的 AES-128 密钥使用，绝不进 URL / 请求头 /
// 错误信息；会话密钥与凭据都不落盘、不进结果正文。

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

// 文件面协议常量（与 sdk/beaconsdk/fsproto.go 同值）。
const (
	// fsMagic 是握手帧魔数。
	fsMagic = "XTDPC2"
	// fsVersion 是文件面协议版本。
	fsVersion = 2
	// fsWSFrameLimit 是 WebSocket 传输的线上包上限。
	fsWSFrameLimit = 1024 * 1024
	// fsHeaderBudget 是帧头 JSON 的长度上限。
	fsHeaderBudget = 1024
	// fsOverhead 是 nonce + tag + 长度前缀的固定开销。
	fsOverhead = 12 + 16 + 4
	// fsChunkSize 是拉取时单帧原始数据块长（与 SDK 的 FSWSChunkSize 一致）。
	fsChunkSize = fsWSFrameLimit - fsOverhead - fsHeaderBudget

	// fsRequest / fsResponse 是 AAD 里的方向段。
	fsRequest  = "req"
	fsResponse = "rsp"
	// fsAADPrefix 是文件面 AAD 的命名空间前缀。
	fsAADPrefix = "vb2fs|"
	// fsAPIPrefix 是文件节点数据面的固定路由前缀：WS/HTTP 路由都挂在它下面
	// （与 sdk/beaconsdk.NewFSClient 拼 endpoint 的口径一致）。
	fsAPIPrefix = "/api/v1"
)

// 帧类型（与 SDK 同值）。
const (
	fsFrameHello    = "hello"
	fsFrameHelloAck = "helloack"
	fsFrameOpen     = "open"
	fsFrameOpenOK   = "openok"
	fsFrameGet      = "get"
	fsFrameChunk    = "chunk"
	fsFrameChunkOK  = "chunkok"
	fsFrameEnd      = "end"
	fsFrameEndOK    = "endok"
	fsFrameErr      = "err"
)

// 握手操作。
const (
	fsOpPull = "pull"
	fsOpPush = "push"
)

// 取件护栏。
const (
	// fsDialTimeout 是数据面建连超时。
	fsDialTimeout = 10 * time.Second
	// fsIOTimeout 是单帧往返超时。
	fsIOTimeout = 30 * time.Second
	// fsHandshakeSkew 未使用（保留与 SDK 对齐的说明位）。
	fsMaxObjectBytes = 32 << 20
)

// fsFrame 是文件面帧的元数据（JSON 字段名与 SDK 完全一致）。
type fsFrame struct {
	Magic       string `json:"m,omitempty"`
	Fingerprint string `json:"f,omitempty"`
	Nonce       string `json:"n,omitempty"`
	Op          string `json:"o,omitempty"`

	Type      string `json:"t"`
	Session   string `json:"id,omitempty"`
	Seq       int64  `json:"seq,omitempty"`
	Offset    int64  `json:"off,omitempty"`
	Length    int64  `json:"len,omitempty"`
	Received  int64  `json:"rcv,omitempty"`
	Total     int64  `json:"total,omitempty"`
	Name      string `json:"name,omitempty"`
	Extra     string `json:"extra,omitempty"`
	ObjectKey string `json:"obj,omitempty"`
	Key       string `json:"k,omitempty"`
	Error     string `json:"err,omitempty"`
}

// fsAAD 构造附加认证数据："vb2fs|<方向>|<会话标识>"。
func fsAAD(direction, session string) string {
	return fsAADPrefix + direction + "|" + session
}

// fsSeal 用 AES-128-GCM 加密：nonce(12) ‖ 密文 ‖ tag(16)。
func fsSeal(plaintext, key []byte, aad string) ([]byte, error) {
	if len(key) != 16 {
		return nil, errors.New("文件面密钥长度非法")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, []byte(aad))
	out := make([]byte, 0, len(nonce)+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// fsOpen 解开 fsSeal 的输出。
func fsOpen(sealed, key []byte, aad string) ([]byte, error) {
	if len(key) != 16 {
		return nil, errors.New("文件面密钥长度非法")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("密文长度非法")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], []byte(aad))
	if err != nil {
		return nil, errors.New("文件面帧认证失败")
	}
	return plain, nil
}

// fsEncodeFrame 编码一帧：4 字节大端帧头长度 ‖ 帧头 JSON ‖ 原始数据，整体加密。
func fsEncodeFrame(f *fsFrame, data, key []byte, aad string) ([]byte, error) {
	head, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(head) > fsHeaderBudget {
		return nil, errors.New("帧头过长")
	}
	plain := make([]byte, 0, 4+len(head)+len(data))
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(head)))
	plain = append(plain, lb[:]...)
	plain = append(plain, head...)
	plain = append(plain, data...)
	return fsSeal(plain, key, aad)
}

// fsDecodeFrame 解开一个包。
func fsDecodeFrame(pkt, key []byte, aad string) (*fsFrame, []byte, error) {
	plain, err := fsOpen(pkt, key, aad)
	if err != nil {
		return nil, nil, err
	}
	if len(plain) < 4 {
		return nil, nil, errors.New("帧体过短")
	}
	headLen := int(binary.BigEndian.Uint32(plain[:4]))
	if headLen <= 0 || headLen > fsHeaderBudget || 4+headLen > len(plain) {
		return nil, nil, errors.New("帧头长度非法")
	}
	var f fsFrame
	if err := json.Unmarshal(plain[4:4+headLen], &f); err != nil {
		return nil, nil, fmt.Errorf("解析帧头失败：%w", err)
	}
	data := plain[4+headLen:]
	if f.Length != 0 && f.Length != int64(len(data)) {
		return nil, nil, errors.New("分片长度与帧头声明不一致")
	}
	return &f, data, nil
}

// fsCredentialKey 把 32 位十六进制凭据解析成 16 字节 AES 密钥。
func fsCredentialKey(credential string) ([]byte, bool) {
	raw, err := hex.DecodeString(strings.TrimSpace(credential))
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	return raw, true
}

// fsFingerprint 计算凭据指纹（hex(sha256(key)[:8])），用于握手确定性判别。
func fsFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// wsGUID 是 WebSocket 握手固定 GUID（RFC 6455）。
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WebSocket 帧操作码。
const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

// fsClient 是到文件节点数据面的最小 WebSocket 客户端（只做拉取）。
type fsClient struct {
	conn    net.Conn
	br      *bufio.Reader
	session string
	key     []byte
	total   int64
}

// dialFS 建立 WS 连接并完成凭据握手（拉取方向）。
//
// addr 是任务第 1 段的数据面地址（host:port），route 是插件拉取路由
// （0xA8 固定 RAPI[1]，由部署配置提供——任务内容里不带路由）。
func dialFS(addr, route, credential string) (*fsClient, error) {
	return dialFSOp(addr, route, credential, fsOpPull)
}

// dialFSOp 与 dialFS 相同，但显式指定握手方向（pull / push）。
//
// 推送方向（0xA6）复用同一条凭据握手与 WS 通道，只是 hello 帧的 op 段不同：
// 文件节点据此铸发「写入」会话。分开成两个入口而不是给 dialFS 加参数，
// 是为了让调用点自解释——读代码的人一眼能看出这是取件还是回传。
func dialFSOp(addr, route, credential, op string) (*fsClient, error) {
	key, ok := fsCredentialKey(credential)
	if !ok {
		return nil, errors.New("凭据格式非法（需 32 位十六进制）")
	}
	route = strings.TrimSpace(route)
	if route == "" {
		return nil, errors.New("未配置插件拉取路由（beacon.json 的 file_node.plugin_route）")
	}
	conn, err := net.DialTimeout("tcp", addr, fsDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("连接文件节点 %s 失败：%w", addr, err)
	}
	c := &fsClient{conn: conn, br: bufio.NewReaderSize(conn, 64<<10)}
	if err := conn.SetDeadline(time.Now().Add(fsIOTimeout)); err != nil {
		conn.Close()
		return nil, err
	}
	if err := c.upgrade(addr, route); err != nil {
		conn.Close()
		return nil, err
	}
	if err := c.handshake(key, op); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

// upgrade 完成 WebSocket 握手（Sec-WebSocket-Key 校验）。
func (c *fsClient) upgrade(addr, route string) error {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	keyB64 := base64.StdEncoding.EncodeToString(nonce)
	if !strings.HasPrefix(route, "/") {
		route = "/" + route
	}
	if !strings.HasPrefix(route, fsAPIPrefix+"/") {
		route = fsAPIPrefix + route
	}
	// 用 url.URL 拼出合法的 HTTP 请求行（host:port 原样进 Host 头）。
	u := url.URL{Scheme: "http", Host: addr, Path: route}
	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + keyB64 + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(c.conn, req); err != nil {
		return fmt.Errorf("发送 WS 握手失败：%w", err)
	}
	statusLine, err := c.br.ReadString('\n')
	if err != nil {
		return fmt.Errorf("读取 WS 握手应答失败：%w", err)
	}
	if !strings.Contains(statusLine, "101") {
		// 非 101 说明被前置网关/节点拒绝：把状态行与一小段正文带出去（不含凭据）。
		snippet := statusLine
		rest, _ := io.ReadAll(io.LimitReader(c.br, 256))
		msg := plainFSMessage(rest)
		if msg == "" {
			msg = strings.TrimSpace(snippet)
		}
		return fmt.Errorf("文件节点拒绝 WS 握手：%s", msg)
	}
	wantAccept := wsAccept(keyB64)
	for {
		line, err := c.br.ReadString('\n')
		if err != nil {
			return fmt.Errorf("读取 WS 握手头失败：%w", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if name, value, ok := strings.Cut(trimmed, ":"); ok {
			if strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Accept") &&
				strings.TrimSpace(value) != wantAccept {
				return errors.New("WS 握手校验失败（Accept 不匹配）")
			}
		}
	}
	return nil
}

// wsAccept 计算 Sec-WebSocket-Accept。
func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// handshake 用一次性凭据加密 hello 首帧，换取会话标识与会话密钥。
func (c *fsClient) handshake(credKey []byte, op string) error {
	if op == "" {
		op = fsOpPull
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	hello := &fsFrame{
		Magic:       fsMagic,
		Fingerprint: fsFingerprint(credKey),
		Nonce:       hex.EncodeToString(nonce),
		Op:          op,
		Type:        fsFrameHello,
	}
	pkt, err := fsEncodeFrame(hello, nil, credKey, fsAAD(fsRequest, ""))
	if err != nil {
		return fmt.Errorf("加密握手帧失败：%w", err)
	}
	if err := c.writeMessage(pkt); err != nil {
		return fmt.Errorf("发送握手帧失败：%w", err)
	}
	raw, err := c.readMessage()
	if err != nil {
		return fmt.Errorf("读取握手应答失败：%w", err)
	}
	ack, _, err := fsDecodeFrame(raw, credKey, fsAAD(fsResponse, ""))
	if err != nil {
		if reason := plainFSMessage(raw); reason != "" {
			return errors.New(reason)
		}
		return fmt.Errorf("握手应答解密失败（凭据可能无效或已过期）")
	}
	if ack.Error != "" {
		return errors.New(ack.Error)
	}
	if ack.Session == "" || ack.Key == "" {
		return errors.New("握手应答缺少会话信息")
	}
	sessionKey, err := hex.DecodeString(ack.Key)
	if err != nil || len(sessionKey) != 16 {
		return errors.New("会话密钥非法")
	}
	c.session = ack.Session
	c.key = sessionKey
	c.total = ack.Total
	return nil
}

// pull 把对象拉到内存：循环 get(offset) → chunk / end。
func (c *fsClient) pull(maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || maxBytes > fsMaxObjectBytes {
		maxBytes = fsMaxObjectBytes
	}
	total := c.total
	if total < 0 || total > maxBytes {
		return nil, fmt.Errorf("对象长度非法或超过上限：%d 字节（上限 %d）", total, maxBytes)
	}
	out := make([]byte, 0, total)
	var offset int64
	for offset < total {
		if err := c.conn.SetDeadline(time.Now().Add(fsIOTimeout)); err != nil {
			return nil, err
		}
		req, err := fsEncodeFrame(&fsFrame{Type: fsFrameGet, Offset: offset, Total: total},
			nil, c.key, fsAAD(fsRequest, c.session))
		if err != nil {
			return nil, err
		}
		if err := c.writeMessage(req); err != nil {
			return nil, fmt.Errorf("发送取数请求失败：%w", err)
		}
		raw, err := c.readMessage()
		if err != nil {
			return nil, fmt.Errorf("读取数据帧失败：%w", err)
		}
		reply, data, err := fsDecodeFrame(raw, c.key, fsAAD(fsResponse, c.session))
		if err != nil {
			return nil, fmt.Errorf("数据帧解密失败：%w", err)
		}
		switch reply.Type {
		case fsFrameErr:
			return nil, errors.New(reply.Error)
		case fsFrameEnd:
			if int64(len(out)) != total {
				return nil, fmt.Errorf("对象长度不一致：收到 %d，期望 %d", len(out), total)
			}
			return out, nil
		case fsFrameChunk:
			if len(data) == 0 {
				return nil, errors.New("文件节点返回空分片")
			}
			if int64(len(out))+int64(len(data)) > maxBytes {
				return nil, fmt.Errorf("对象超过上限 %d 字节", maxBytes)
			}
			out = append(out, data...)
			offset += int64(len(data))
		default:
			return nil, fmt.Errorf("文件节点返回意外帧：%s", reply.Type)
		}
	}
	return out, nil
}

// push 把对象推到文件节点：open → chunk* → end，返回对象 key。
//
// 帧序与 SDK 的 FSClient.PushObject 完全一致（open 带落地名与总长，文件节点
// 回 openok + 对象 key；chunk 按偏移递增、逐片确认；end 收尾）。偏移与序号
// 必须与已发送字节严格对齐，否则文件节点会按脏数据落盘。
func (c *fsClient) push(data []byte, name, extra string) (string, error) {
	total := int64(len(data))
	open := &fsFrame{Type: fsFrameOpen, Name: name, Extra: extra, Total: total}
	reply, err := c.exchange(open, nil)
	if err != nil {
		return "", fmt.Errorf("发送打开传输失败：%w", err)
	}
	if reply.Type == fsFrameErr {
		return "", errors.New(reply.Error)
	}
	if reply.Type != fsFrameOpenOK {
		return "", fmt.Errorf("文件节点拒绝打开传输：%s", reply.Type)
	}
	objectKey := reply.ObjectKey

	var offset int64
	for offset < total {
		end := offset + int64(fsChunkSize)
		if end > total {
			end = total
		}
		chunk := data[offset:end]
		reply, err = c.exchange(&fsFrame{
			Type:   fsFrameChunk,
			Seq:    offset / int64(fsChunkSize),
			Offset: offset,
			Length: int64(len(chunk)),
			Total:  total,
		}, chunk)
		if err != nil {
			return "", fmt.Errorf("发送分片失败：%w", err)
		}
		if reply.Type == fsFrameErr {
			return "", errors.New(reply.Error)
		}
		if reply.Type != fsFrameChunkOK {
			return "", fmt.Errorf("文件节点拒绝分片：%s", reply.Type)
		}
		offset += int64(len(chunk))
	}
	reply, err = c.exchange(&fsFrame{Type: fsFrameEnd, Total: offset}, nil)
	if err != nil {
		return "", fmt.Errorf("发送结束帧失败：%w", err)
	}
	if reply.Type == fsFrameErr {
		return "", errors.New(reply.Error)
	}
	if reply.Type != fsFrameEndOK {
		return "", fmt.Errorf("文件节点拒绝结束传输：%s", reply.Type)
	}
	if reply.ObjectKey != "" {
		objectKey = reply.ObjectKey
	}
	return objectKey, nil
}

// exchange 发一帧并读应答帧（推送方向专用）。
func (c *fsClient) exchange(frame *fsFrame, data []byte) (*fsFrame, error) {
	if err := c.conn.SetDeadline(time.Now().Add(fsIOTimeout)); err != nil {
		return nil, err
	}
	pkt, err := fsEncodeFrame(frame, data, c.key, fsAAD(fsRequest, c.session))
	if err != nil {
		return nil, err
	}
	if err := c.writeMessage(pkt); err != nil {
		return nil, err
	}
	raw, err := c.readMessage()
	if err != nil {
		return nil, err
	}
	reply, _, err := fsDecodeFrame(raw, c.key, fsAAD(fsResponse, c.session))
	if err != nil {
		return nil, fmt.Errorf("应答帧解密失败：%w", err)
	}
	return reply, nil
}

// close 关闭连接。
func (c *fsClient) close() {
	if c == nil || c.conn == nil {
		return
	}
	_ = c.writeControl(wsOpClose, nil)
	_ = c.conn.Close()
}

// plainFSMessage 从明文错误回包里取出可读原因。
func plainFSMessage(raw []byte) string {
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &e); err != nil || e.Message == "" {
		return ""
	}
	return e.Message
}

// writeMessage 把 payload 作为一条二进制 WS 消息写出（客户端必须掩码）。
func (c *fsClient) writeMessage(payload []byte) error {
	return c.writeFrame(wsOpBinary, payload, true)
}

// writeControl 写控制帧（close/ping/pong）。
func (c *fsClient) writeControl(op byte, payload []byte) error {
	return c.writeFrame(op, payload, true)
}

// writeFrame 写一个 WS 帧。客户端发出的帧必须加掩码。
func (c *fsClient) writeFrame(op byte, payload []byte, mask bool) error {
	if len(payload) > fsWSFrameLimit {
		return errors.New("WS 消息超过上限")
	}
	head := make([]byte, 0, 14)
	head = append(head, 0x80|op) // FIN + opcode
	maskBit := byte(0)
	if mask {
		maskBit = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		head = append(head, maskBit|byte(n))
	case n <= 0xffff:
		head = append(head, maskBit|126, byte(n>>8), byte(n))
	default:
		head = append(head, maskBit|127)
		var lb [8]byte
		binary.BigEndian.PutUint64(lb[:], uint64(n))
		head = append(head, lb[:]...)
	}
	body := payload
	if mask {
		var key [4]byte
		if _, err := rand.Read(key[:]); err != nil {
			return err
		}
		head = append(head, key[:]...)
		body = make([]byte, len(payload))
		for i, b := range payload {
			body[i] = b ^ key[i%4]
		}
	}
	if _, err := c.conn.Write(append(head, body...)); err != nil {
		return err
	}
	return nil
}

// readMessage 读一条完整的（可能分片的）WS 消息；心跳帧内部消化。
func (c *fsClient) readMessage() ([]byte, error) {
	var out []byte
	for {
		var op byte
		var fin bool
		var payload []byte
		var err error
		fin, op, payload, err = c.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case wsOpPing:
			if err := c.writeControl(wsOpPong, payload); err != nil {
				return nil, err
			}
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			return nil, errors.New("文件节点关闭了连接")
		case wsOpBinary:
			out = append(out, payload...)
		case wsOpContinuation:
			out = append(out, payload...)
		case wsOpText:
			return nil, errors.New("文件节点返回文本帧（期望二进制）")
		default:
			return nil, fmt.Errorf("未知 WS 操作码：0x%x", op)
		}
		if fin {
			if len(out) == 0 {
				return nil, errors.New("文件节点返回空消息")
			}
			if len(out) > fsWSFrameLimit {
				return nil, errors.New("WS 消息超过上限")
			}
			return out, nil
		}
	}
}

// readFrame 读一个 WS 帧（服务端帧不应带掩码；带了也按规范解掉）。
func (c *fsClient) readFrame() (fin bool, op byte, payload []byte, err error) {
	var b [2]byte
	if _, err = io.ReadFull(c.br, b[:]); err != nil {
		return false, 0, nil, err
	}
	fin = b[0]&0x80 != 0
	op = b[0] & 0x0f
	masked := b[1]&0x80 != 0
	length := int64(b[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	if length < 0 || length > fsWSFrameLimit {
		return false, 0, nil, fmt.Errorf("WS 帧长度超限：%d", length)
	}
	var key [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, key[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return fin, op, payload, nil
}
