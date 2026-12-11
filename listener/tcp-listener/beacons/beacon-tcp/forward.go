package main

// 0xB5 端口转发的后门侧实现。
//
// 线上格式见 sdk/spec/beacon-development.md §8 与 tcpproto.ParseForward：
//
//	控制ws地址|16位转发key|目标地址或 -|转发ID|mode(port|socks5)|transport(direct|lateral)
//
// 语义：后门主动出站连代理节点控制 WebSocket（hello|proxyv1 → ready），每收到
// 一条 open 控制帧就为目标 TCP 连接开一条数据 WebSocket 并双向加密转发。
// 长驻任务：受理即回执一条结果，隧道在后台维持（控制断开 5 秒重试，
// 4001/4002/4003 或握手 401/404 永久退出）。
//
// # 为什么任务受理与隧道运行分离
//
// 转发是长驻任务：控制隧道要等操作员在代理节点上建好转发、节点接线后才建立，
// 之后还可能断线重连。executeForward 只做「参数校验 + 登记去重 + 启动后台」，
// 立即回一条结果；ready / 永久退出 / 重试都只写日志——单条结果通道已经回执过，
// 再回第二次结果没有意义，也会把任务标成两次执行。
//
// # 数据帧密文格式
//
// 用旧格式（v1/v2）：AES-128-CBC + PKCS7，IV 固定为 16 字节帧密钥本身，输出
// 小写 hex 文本。本端**绝不**声明 v3 能力（不发 "cipher|3"）：声明了却解不了
// v3（GCM + AAD 绑定方向与 token）会让节点切到新格式，双向数据全成乱码。
// 节点在 ready 帧里自报的密文版本忽略即可。

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"xuantong/tcpproto"
)

// 控制/数据隧道的运行参数。
const (
	// proxyDialTimeout 是控制/数据 WebSocket 的 TCP 建连超时。
	proxyDialTimeout = 10 * time.Second
	// proxyTargetDialTimeout 是单条 stream 的目标拨号上限（设计 §3：≤8 秒）。
	// 目标拨号必须早于数据 WS，且要给节点的 stream token TTL 留出余量。
	proxyTargetDialTimeout = 8 * time.Second
	// proxyRetryDelay 是控制隧道断开后的重试间隔。
	proxyRetryDelay = 5 * time.Second
	// proxyPingInterval 是控制隧道主动发 WS Ping 的间隔。
	proxyPingInterval = 25 * time.Second
	// proxyPongWait 是读侧空闲上限：节点每 25 秒 ping 一次，60 秒内没有任何帧
	// 就判定隧道半开（与节点侧的 pongWait 同口径）。
	proxyPongWait = 60 * time.Second
	// proxyFrameChunk 是单次 TCP 读取并封装成一帧的最大字节数。
	proxyFrameChunk = 32 * 1024
	// proxyFinFrame 是数据 WS 上的明文半关闭哨兵：AES 帧是 hex 文本，
	// 不会与该前缀冲突。
	proxyFinFrame = "vbfwd1:fin"
	// proxyHelloFrame 是控制隧道的首帧：旧节点要求精确匹配 "hello|proxyv1"，
	// 多一段（能力声明）会被拒。
	proxyHelloFrame = "hello|proxyv1"
	// proxyLingerTimeout 是单向结束后的半关闭等待上限：对端迟迟不结束就强制关闭，
	// 避免半开 stream 永久占着协程与 fd。
	proxyLingerTimeout = 2 * time.Minute
	// proxyFrameKeyBytes 是 per-stream 数据帧密钥的字节数：32 位 hex 解码后 16 字节。
	proxyFrameKeyBytes = 16
	// proxyForwardKeyLen 是控制/数据 WS 鉴权用的 16 位转发 key 长度。
	proxyForwardKeyLen = 16
)

// 代理节点在控制 WS 上使用的自定义关闭码（与 internal/proxyworker/forward 一致）。
const (
	proxyCloseForwardClosed = 4001 // 操作员关闭转发：后门永久退出
	proxyCloseReplaced      = 4002 // 控制连接被新连接取代：旧后门永久退出
	proxyCloseProtocol      = 4003 // 协议错误：永久退出
)

// errForwardUnsupported 标记「能力边界」而不是参数错误：执行结果按
// StatusUnsupported 回报（文案必须以「不支持该功能」开头）。
var errForwardUnsupported = errors.New("不支持该功能")

// unsupportedf 构造一条能力边界错误（保留 errors.Is 的分类能力）。
func unsupportedf(format string, args ...interface{}) error {
	return fmt.Errorf("%w：%s", errForwardUnsupported, fmt.Sprintf(format, args...))
}

// forwardTask 是 0xB5 任务内容的校验结果。
type forwardTask struct {
	tcpproto.Forward
	// ctrlURL 是拼好 type=t&key=<转发key> 查询串的控制 WebSocket 地址。
	ctrlURL *url.URL
}

// forwardRuns 是进程内去重表：同一个 forward_id 只允许一个后台转发循环。
//
// value 是停止信号：生产环境进程退出即结束，不需要主动停止；测试用它让后台
// 循环退出，避免上一个用例的 goroutine 拖到下一个用例。
var forwardRuns = struct {
	mu     sync.Mutex
	active map[string]chan struct{}
}{active: make(map[string]chan struct{})}

// claimForwardRun 为 forward_id 登记一条后台转发循环；已在运行返回 false。
func claimForwardRun(forwardID string) (chan struct{}, bool) {
	forwardRuns.mu.Lock()
	defer forwardRuns.mu.Unlock()
	if _, ok := forwardRuns.active[forwardID]; ok {
		return nil, false
	}
	stop := make(chan struct{})
	forwardRuns.active[forwardID] = stop
	return stop, true
}

// releaseForwardRun 注销一条后台转发循环（幂等）。
func releaseForwardRun(forwardID string) {
	forwardRuns.mu.Lock()
	delete(forwardRuns.active, forwardID)
	forwardRuns.mu.Unlock()
}

// executeForward 处理 0xB5：立即返回受理结果，转发循环在后台运行。
func (b *beacon) executeForward(task tcpproto.Task) tcpproto.Result {
	res := tcpproto.Result{
		TaskID: task.ID, Token: task.Token, Status: tcpproto.StatusOK,
		Sleep: uint16(b.sleepSeconds()),
	}
	spec, err := parseForwardTask(string(task.Content))
	if err != nil {
		// wss / lateral 不是参数错误而是能力边界：按「不支持该功能」回报，
		// 操作员能直接看出是后门做不到，而不是内容拼错了。
		if errors.Is(err, errForwardUnsupported) {
			res.Status = tcpproto.StatusUnsupported
			res.Output = []byte(err.Error())
			return res
		}
		return failed(res, fmt.Errorf("端口转发参数错误：%w", err))
	}
	// transport=lateral 要求后门本身是内网叶子（编译期写入了横向链路配置）。
	// 直连后门没有链路配置，按「不支持该功能」回报并继续运行（不崩）；
	// 配了链路的实现留待后续，本轮只做 direct。
	if spec.Transport == tcpproto.ForwardTransportLateral {
		res.Status = tcpproto.StatusUnsupported
		if !b.lateralConfigured() {
			res.Output = []byte("不支持该功能：当前后门未配置横向链路")
		} else {
			res.Output = []byte("不支持该功能：经横向链路承载的端口转发尚未实现")
		}
		return res
	}

	stop, ok := claimForwardRun(spec.ForwardID)
	if !ok {
		res.Output = []byte("转发任务已在运行")
		return res
	}
	go runForwardTunnel(spec, stop)
	res.Output = []byte("正在等待代理节点接入")
	return res
}

// lateralConfigured 报告本后门是否配置了横向链路（叶子或父级）。
//
// 与平台参考实现的口径一致：lateral 转发只在链路配置存在时才谈得上「链路
// 承载」，没配置就是明确的能力边界。
func (b *beacon) lateralConfigured() bool {
	lc := b.cfg.Lateral
	return lc.Role != "" || lc.LinkID != ""
}

// parseForwardTask 解析并校验 0xB5 内容。
//
// 协议段数直接交给 tcpproto.ParseForward（不重复实现协议解析），这里只补
// 转发面自己的校验：控制地址协议（本后门只实现明文 ws）、转发 key 长度、
// 目标 host:port、以及把查询串拼好。
func parseForwardTask(content string) (forwardTask, error) {
	f, err := tcpproto.ParseForward(content)
	if err != nil {
		return forwardTask{}, err
	}
	f.ControlWS = strings.TrimSpace(f.ControlWS)
	f.Target = strings.TrimSpace(f.Target)
	f.ForwardID = strings.TrimSpace(f.ForwardID)
	if len(f.ForwardKey) != proxyForwardKeyLen {
		return forwardTask{}, fmt.Errorf("转发 key 必须是 %d 位", proxyForwardKeyLen)
	}
	if f.ForwardID == "" {
		return forwardTask{}, errors.New("转发 ID 为空")
	}
	u, err := url.Parse(f.ControlWS)
	if err != nil {
		return forwardTask{}, errors.New("控制地址非法")
	}
	if u.Host == "" {
		return forwardTask{}, errors.New("控制地址缺少主机部分")
	}
	switch u.Scheme {
	case "ws":
	case "wss":
		// 本后门的 WS 客户端是手写的明文实现（复用终端面的帧层），没有 TLS
		// 分支。明确报不支持，而不是静默用明文连一个 TLS 端口——那只会得到
		// 难懂的握手错误。
		return forwardTask{}, unsupportedf("当前后门只实现明文 ws:// 控制隧道，不支持 wss")
	default:
		return forwardTask{}, fmt.Errorf("控制地址协议非法：%q", u.Scheme)
	}
	switch f.Mode {
	case tcpproto.ForwardModePort:
		if err := validateForwardTarget(f.Target); err != nil {
			return forwardTask{}, fmt.Errorf("目标非法：%v", err)
		}
	case tcpproto.ForwardModeSOCKS5:
		// 动态目标模式下第 3 段固定为 "-"；若给了别的值则作为 open 帧目标
		// 缺失时的回落固定目标，同样要求合法。
		if f.Target != "-" {
			if err := validateForwardTarget(f.Target); err != nil {
				return forwardTask{}, fmt.Errorf("目标非法：%v", err)
			}
		}
	}
	// 控制隧道按查询串反查转发：type=t 表示后门侧，key 是 16 位转发 key。
	q := u.Query()
	q.Set("type", "t")
	q.Set("key", f.ForwardKey)
	u.RawQuery = q.Encode()
	return forwardTask{Forward: f, ctrlURL: u}, nil
}

// validateForwardTarget 校验目标为 host:port。
func validateForwardTarget(target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || strings.TrimSpace(host) == "" {
		return errors.New("目标必须是 host:port")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("目标端口非法")
	}
	return nil
}

// runForwardTunnel 是后台转发循环：建立控制隧道 → 断开后 5 秒重试。
//
// 进程退出时不需要特殊关闭（进程结束即结束）；recover 兜底保证后台 panic
// 只结束本循环，绝不拖垮进程。
func runForwardTunnel(spec forwardTask, stop <-chan struct{}) {
	defer func() {
		releaseForwardRun(spec.ForwardID)
		if p := recover(); p != nil {
			log.Printf("端口转发 %s 后台循环 panic：%v\n%s", spec.ForwardID, p, debug.Stack())
		}
	}()
	log.Printf("端口转发 %s 已受理，后台等待代理节点接入", spec.ForwardID)
	for {
		permanent, reason := forwardControlLoop(spec)
		if permanent {
			log.Printf("端口转发 %s 已退出：%s", spec.ForwardID, reason)
			return
		}
		log.Printf("端口转发 %s：%s，%d 秒后重试", spec.ForwardID, reason, int(proxyRetryDelay/time.Second))
		// 抖动避免一批后门在同一秒重连风暴；同时响应停止信号（测试隔离）。
		jitter := time.Duration(time.Now().UnixNano()%1000) * time.Millisecond
		timer := time.NewTimer(proxyRetryDelay + jitter)
		select {
		case <-timer.C:
		case <-stop:
			timer.Stop()
			return
		}
	}
}

// forwardControlLoop 建立一条控制隧道并处理 ready/open；返回是否永久退出。
func forwardControlLoop(spec forwardTask) (bool, string) {
	ctrl, status, err := upgradeProxyWS(spec.ctrlURL)
	if err != nil {
		return forwardDialFailure(status, err)
	}
	defer ctrl.close()

	stopPing := startForwardPing(ctrl)
	defer stopPing()

	// hello 用旧格式：旧节点要求精确匹配 "hello|proxyv1"，多一段会被拒。
	if err := ctrl.writeText(proxyHelloFrame); err != nil {
		return false, "控制隧道写入失败"
	}
	streams := newForwardStreamSet()
	defer streams.closeAll()

	readySeen := false
	for {
		text, closeCode, err := readForwardControlText(ctrl)
		if err != nil {
			return classifyForwardControlClose(closeCode, err)
		}
		switch {
		case strings.HasPrefix(text, "ready|"):
			if !readySeen {
				readySeen = true
				log.Printf("端口转发 %s：代理节点已接入%s", spec.ForwardID, forwardReadySuffix(text))
			}
		case strings.HasPrefix(text, "open|"):
			go handleForwardOpen(spec, text, ctrl, streams)
		default:
			// cipher|… 等控制帧：本端不声明 v3，节点不会切到新格式，忽略即可。
		}
	}
}

// forwardDialFailure 把建连失败归类成「永久退出」或「稍后重试」。
//
//	401/404 → 转发已关闭或被节点拒绝（重试没有意义）
//	503     → 节点转发监听器未就绪（稍后重试）
//	其它    → 网络抖动/握手异常，稍后重试
func forwardDialFailure(status int, err error) (bool, string) {
	switch status {
	case 401, 404:
		return true, "转发已关闭或代理节点拒绝接入"
	case 503:
		return false, "代理节点监听器未就绪"
	case 0:
		return false, fmt.Sprintf("连接代理节点失败（%v）", err)
	default:
		return false, fmt.Sprintf("代理节点握手失败（HTTP %d）", status)
	}
}

// classifyForwardControlClose 把控制隧道的读错误归类成「永久退出」或「稍后重试」。
//
// 4001/4002/4003 是节点明确要求后门别再连了；1001（going away）与普通断开
// 都只是链路问题，5 秒后重试同一 key。
func classifyForwardControlClose(closeCode int, err error) (bool, string) {
	switch closeCode {
	case proxyCloseForwardClosed:
		return true, "转发已关闭"
	case proxyCloseReplaced:
		return true, "转发任务已被新连接取代"
	case proxyCloseProtocol:
		return true, "代理节点协议校验失败"
	}
	if err != nil && strings.Contains(err.Error(), "timeout") {
		return false, "控制隧道读超时"
	}
	return false, "控制隧道断开"
}

// forwardReadySuffix 从 ready 帧里取出可读的监听端口后缀（仅用于日志）。
func forwardReadySuffix(frame string) string {
	parts := strings.Split(strings.TrimPrefix(frame, "ready|"), "|")
	if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
		return ""
	}
	return "（监听端口 " + strings.TrimSpace(parts[1]) + "）"
}

// startForwardPing 启动控制隧道的周期 Ping；返回停止函数。
//
// 节点侧用 ping 保活并续期读超时；写失败说明隧道已断，关掉连接让控制读循环
// 立刻返回，由外层决定重试还是永久退出。
func startForwardPing(ws *terminalWS) func() {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		ticker := time.NewTicker(proxyPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if err := ws.writeControl(wsOpPing, nil); err != nil {
					ws.close()
					return
				}
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

// readForwardControlText 读一条控制隧道文本消息。
//
// 与 terminal.go 的 terminalWS.readText 的差别有两点：
//   - Close 帧要带回 close code：4001/4002/4003 决定永久退出还是重试；
//   - 每收到任何一帧都续期读超时（节点 25 秒 ping 一次，读超时按「多久没
//     任何帧」算，而不是从一次 readText 调用起算）。
//
// 其余帧语义与 readText 一致：Ping 自动回 Pong、Pong 丢弃、支持分片文本。
func readForwardControlText(ws *terminalWS) (string, int, error) {
	var out []byte
	for {
		if err := ws.conn.SetReadDeadline(time.Now().Add(proxyPongWait)); err != nil {
			return "", 0, err
		}
		fin, op, payload, err := ws.readFrame()
		if err != nil {
			return "", 0, err
		}
		switch op {
		case wsOpPing:
			if err := ws.writeControl(wsOpPong, payload); err != nil {
				return "", 0, err
			}
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			return "", forwardCloseCode(payload), errors.New("控制隧道已关闭")
		case wsOpText, wsOpContinuation:
			out = append(out, payload...)
			if len(out) > terminalMaxMessage {
				return "", 0, errors.New("控制隧道消息超过上限")
			}
		case wsOpBinary:
			return "", 0, errors.New("代理节点返回二进制帧（期望文本）")
		default:
			return "", 0, fmt.Errorf("未知 WS 操作码：0x%x", op)
		}
		if fin {
			return string(out), 0, nil
		}
	}
}

// forwardCloseCode 从 Close 帧载荷里取关闭码；没有载荷（无 code）返回 0。
func forwardCloseCode(payload []byte) int {
	if len(payload) < 2 {
		return 0
	}
	return int(binary.BigEndian.Uint16(payload[:2]))
}

// upgradeProxyWS 建立到代理节点的一条 WebSocket 连接并完成握手。
//
// 返回的 HTTP 状态码（101/401/503/…，0 表示没拿到应答）供控制隧道区分
// 「明确拒绝，永久退出」与「节点未就绪，稍后重试」。
func upgradeProxyWS(u *url.URL) (*terminalWS, int, error) {
	if u == nil || u.Scheme != "ws" {
		return nil, 0, errors.New("控制地址必须是 ws://")
	}
	if u.Host == "" {
		return nil, 0, errors.New("控制地址缺少主机部分")
	}
	conn, err := net.DialTimeout("tcp", u.Host, proxyDialTimeout)
	if err != nil {
		return nil, 0, fmt.Errorf("连接代理节点 %s 失败：%w", u.Host, err)
	}
	ws := &terminalWS{conn: conn, br: bufio.NewReaderSize(conn, 64<<10)}
	status, err := forwardWSHandshake(ws, u)
	if err != nil {
		_ = conn.Close()
		return nil, status, err
	}
	return ws, status, nil
}

// forwardWSHandshake 是 terminal.go 里 terminalWS.upgrade 的带状态码版本。
//
// 不能改 terminal.go（终端面用不到状态码），也不能复用它：它在非 101 时只回
// 错误，调用方拿不到 401/404/503——而控制隧道正是靠状态码区分永久退出与
// 5 秒重试。握手行与 Accept 校验逻辑与 terminalWS.upgrade 保持一致。
func forwardWSHandshake(c *terminalWS, u *url.URL) (int, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return 0, err
	}
	keyB64 := base64.StdEncoding.EncodeToString(nonce)
	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + keyB64 + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if err := c.conn.SetWriteDeadline(time.Now().Add(terminalIOTimeout)); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(c.conn, req); err != nil {
		return 0, fmt.Errorf("发送代理节点 WS 握手失败：%w", err)
	}
	if err := c.conn.SetReadDeadline(time.Now().Add(terminalIOTimeout)); err != nil {
		return 0, err
	}
	statusLine, err := c.br.ReadString('\n')
	if err != nil {
		return 0, fmt.Errorf("读取代理节点 WS 握手应答失败：%w", err)
	}
	status := proxyHTTPStatus(statusLine)
	if status != 101 {
		if status == 0 {
			return 0, errors.New("代理节点 WS 握手应答非法")
		}
		return status, fmt.Errorf("代理节点拒绝连接（HTTP %d）", status)
	}
	wantAccept := wsAccept(keyB64)
	for {
		line, err := c.br.ReadString('\n')
		if err != nil {
			return 0, fmt.Errorf("读取代理节点 WS 握手头失败：%w", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if name, value, ok := strings.Cut(trimmed, ":"); ok {
			if strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Accept") &&
				strings.TrimSpace(value) != wantAccept {
				return 0, errors.New("代理节点 WS 握手校验失败（Accept 不匹配）")
			}
		}
	}
	_ = c.conn.SetReadDeadline(time.Time{})
	_ = c.conn.SetWriteDeadline(time.Time{})
	return 101, nil
}

// proxyHTTPStatus 从 WS 握手的响应状态行里取 HTTP 状态码；解析不出返回 0。
func proxyHTTPStatus(statusLine string) int {
	fields := strings.Fields(strings.TrimSpace(statusLine))
	if len(fields) < 2 {
		return 0
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 100 || code > 599 {
		return 0
	}
	return code
}

// dialForwardDataWS 为一条 stream 建立数据 WebSocket：
// `<控制ws地址>?type=d&key=<转发key>&stream=<stream_token>`。
func dialForwardDataWS(spec forwardTask, token string) (*terminalWS, int, error) {
	u := *spec.ctrlURL
	q := u.Query()
	q.Set("type", "d")
	q.Set("stream", token)
	u.RawQuery = q.Encode()
	return upgradeProxyWS(&u)
}

// forwardOpenSpec 是校验后的 open 控制帧：帧密钥已从 32 位 hex 解码成
// 16 字节文本 key（旧格式 AES 的 key 必须是 16 字符字符串）。
type forwardOpenSpec struct {
	token     string
	key       string
	target    string
	cipherVer int
}

// parseForwardOpenFrame 解析并校验 open 控制帧。
//
// 段数口径交给 tcpproto.ParseForwardOpen（port 3 段 / socks5 4 段，末段可带
// 密文版本），这里只把 stream_key 解码成帧密钥并校验长度——密钥非法时既不能
// 建数据通道，也不能进入解密循环。
func parseForwardOpenFrame(frame, mode string) (forwardOpenSpec, error) {
	open, err := tcpproto.ParseForwardOpen(frame, mode)
	if err != nil {
		// tcpproto 的错误文案会带整帧原文（含 stream_key 十六进制）——它既会
		// 进日志也可能被写进 error 控制帧，这里统一换成不含凭据的短文案。
		return forwardOpenSpec{}, errors.New("open 控制帧格式非法")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(open.StreamKey))
	if err != nil || len(raw) != proxyFrameKeyBytes {
		return forwardOpenSpec{}, errors.New("stream 密钥非法")
	}
	return forwardOpenSpec{
		token:     open.Token,
		key:       string(raw),
		target:    strings.TrimSpace(open.Target),
		cipherVer: open.CipherVer,
	}, nil
}

// forwardOpenToken 尽量从一条畸形 open 帧里抠出 stream token，供回 error 帧。
func forwardOpenToken(frame string) string {
	parts := strings.Split(strings.TrimPrefix(frame, "open|"), "|")
	if len(parts) < 2 || strings.TrimSpace(parts[0]) == "" {
		return ""
	}
	return strings.TrimSpace(parts[0])
}

// handleForwardOpen 处理一条 open 控制帧：拨目标 → 连数据 WS → 双向搬运。
//
// 目标拨号失败要用 error|<token>|<原因> 回报节点，让节点尽快关闭外部连接并
// 把原因写进转发记录；原因可以带目标地址（操作员本来就要看），但绝不能带
// 转发 key / stream_key。
func handleForwardOpen(spec forwardTask, frame string, ctrl *terminalWS, streams *forwardStreamSet) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("端口转发 %s 的数据流 panic：%v\n%s", spec.ForwardID, p, debug.Stack())
		}
	}()
	open, err := parseForwardOpenFrame(frame, spec.Mode)
	if err != nil {
		if token := forwardOpenToken(frame); token != "" {
			_ = ctrl.writeText("error|" + token + "|控制帧格式非法")
		}
		log.Printf("端口转发 %s：%v", spec.ForwardID, err)
		return
	}
	// 动态目标（mode=socks5 的 open 第 4 段）优先；缺失时回落任务固定目标。
	// 两者都没有（socks5 的 "-"）说明控制帧不完整，按失败回报。
	target := open.target
	if target == "" {
		target = strings.TrimSpace(spec.Target)
	}
	if target == "" || target == "-" {
		_ = ctrl.writeText("error|" + open.token + "|目标缺失")
		return
	}
	if err := validateForwardTarget(target); err != nil {
		_ = ctrl.writeText("error|" + open.token + "|目标非法")
		return
	}
	// 先拨目标再连数据 WS：节点侧的数据配对窗口与 stream token TTL 都按
	// 「后门先拨目标」设计，反过来会在目标不可达时白等一次数据通道握手。
	tconn, err := net.DialTimeout("tcp", target, proxyTargetDialTimeout)
	if err != nil {
		_ = ctrl.writeText("error|" + open.token + "|目标连接失败：" + err.Error())
		return
	}
	dws, _, err := dialForwardDataWS(spec, open.token)
	if err != nil {
		_ = tconn.Close()
		_ = ctrl.writeText("error|" + open.token + "|数据通道连接失败：" + err.Error())
		return
	}
	// 数据 WS 的读侧半开检测：节点每 25 秒 ping 一次，Ping 到达即续期。
	dws.onPing = func(string) { _ = dws.conn.SetReadDeadline(time.Now().Add(proxyPongWait)) }
	_ = dws.conn.SetReadDeadline(time.Now().Add(proxyPongWait))

	s := &forwardStream{conn: tconn, ws: dws, key: open.key}
	if !streams.add(s) {
		s.close()
		return
	}
	go s.pumpTCP()
	go s.pumpWS()
}

// forwardStreamSet 跟踪一条控制隧道下的全部数据流，控制断开时统一关闭。
type forwardStreamSet struct {
	mu     sync.Mutex
	closed bool
	set    map[*forwardStream]struct{}
}

// newForwardStreamSet 构造数据流集合。
func newForwardStreamSet() *forwardStreamSet {
	return &forwardStreamSet{set: make(map[*forwardStream]struct{})}
}

// add 登记一条数据流；集合已关闭返回 false（控制隧道已断开）。
func (s *forwardStreamSet) add(st *forwardStream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.set[st] = struct{}{}
	st.owner = s
	return true
}

// remove 注销一条数据流。
func (s *forwardStreamSet) remove(st *forwardStream) {
	s.mu.Lock()
	delete(s.set, st)
	s.mu.Unlock()
}

// closeAll 关闭集合内全部数据流并拒绝后续登记。
func (s *forwardStreamSet) closeAll() {
	s.mu.Lock()
	s.closed = true
	list := make([]*forwardStream, 0, len(s.set))
	for st := range s.set {
		list = append(list, st)
	}
	s.set = make(map[*forwardStream]struct{})
	s.mu.Unlock()
	for _, st := range list {
		st.close()
	}
}

// forwardStream 是一条外部客户端流（后门侧：目标 TCP 连接 + 数据 WebSocket）。
type forwardStream struct {
	owner *forwardStreamSet
	conn  net.Conn
	ws    *terminalWS
	// key 是节点经 open 帧下发的 per-stream 帧密钥（16 字节文本）。
	key string

	mu        sync.Mutex
	readDone  bool
	writeDone bool
	closeOnce sync.Once
}

// pumpTCP 单向泵：目标 TCP → 加密文本帧 → 数据 WS。
// TCP EOF 时发 fin 哨兵并保留反向通道；其它错误关闭整个 stream。
func (s *forwardStream) pumpTCP() {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("端口转发数据流 panic：%v", p)
			s.close()
		}
	}()
	buf := make([]byte, proxyFrameChunk)
	for {
		n, err := s.conn.Read(buf)
		if n > 0 {
			frame, encErr := sealForwardFrame(buf[:n], s.key)
			if encErr != nil {
				s.close()
				return
			}
			if werr := s.ws.writeText(frame); werr != nil {
				s.close()
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				_ = s.ws.writeText(proxyFinFrame)
				s.markReadDone()
				return
			}
			s.close()
			return
		}
	}
}

// pumpWS 单向泵：数据 WS 解密 → 目标 TCP。收到 fin 时对目标 TCP CloseWrite。
func (s *forwardStream) pumpWS() {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("端口转发数据流 panic：%v", p)
			s.close()
		}
	}()
	for {
		msg, err := s.ws.readText()
		if err != nil {
			s.close()
			return
		}
		if msg == proxyFinFrame {
			// 半关闭：只关写方向，读方向继续等对端数据。
			if tc, ok := s.conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			s.markWriteDone()
			continue
		}
		plain, ok := openForwardFrame(msg, s.key)
		if !ok {
			// 解密失败/空帧：可能是串流或被篡改，直接关掉本 stream。
			s.close()
			return
		}
		_ = s.conn.SetWriteDeadline(time.Now().Add(terminalIOTimeout))
		if _, err := s.conn.Write(plain); err != nil {
			s.close()
			return
		}
	}
}

// markReadDone 记录「目标 TCP 读方向结束」；两个方向都结束才关 stream。
func (s *forwardStream) markReadDone() {
	s.mu.Lock()
	s.readDone = true
	both := s.readDone && s.writeDone
	s.mu.Unlock()
	if both {
		s.close()
		return
	}
	time.AfterFunc(proxyLingerTimeout, s.close)
}

// markWriteDone 记录「数据 WS 写方向结束（收到 fin）」；两方向都结束才关闭。
func (s *forwardStream) markWriteDone() {
	s.mu.Lock()
	s.writeDone = true
	both := s.readDone && s.writeDone
	s.mu.Unlock()
	if both {
		s.close()
		return
	}
	time.AfterFunc(proxyLingerTimeout, s.close)
}

// close 幂等关闭数据 WS 与目标 TCP，并从集合里注销。
func (s *forwardStream) close() {
	s.closeOnce.Do(func() {
		s.ws.close()
		_ = s.conn.Close()
		if s.owner != nil {
			s.owner.remove(s)
		}
	})
}

// sealForwardFrame 把一段 TCP 数据加密成旧格式文本帧：
// AES-128-CBC + PKCS7，IV 固定为 16 字节密钥本身，输出小写 hex。
func sealForwardFrame(plain []byte, key string) (string, error) {
	if len(key) != proxyFrameKeyBytes {
		return "", errors.New("数据帧密钥长度非法")
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", err
	}
	blockSize := block.BlockSize()
	padded := forwardPKCS7Pad(plain, blockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, []byte(key)).CryptBlocks(out, padded)
	return hex.EncodeToString(out), nil
}

// openForwardFrame 解密一条数据帧。
//
// 空串、非 hex、长度不是块大小整数倍、填充非法一律拒绝；带 "v2:" / "v3:"
// 前缀的帧也拒绝——本端从未声明 v3，节点只会回旧格式，出现新格式说明对端
// 状态不对，宁可断开也不能把解错的内容写进目标连接。
func openForwardFrame(frame, key string) ([]byte, bool) {
	if len(key) != proxyFrameKeyBytes || frame == "" {
		return nil, false
	}
	if strings.HasPrefix(frame, "v2:") || strings.HasPrefix(frame, "v3:") {
		return nil, false
	}
	raw, err := hex.DecodeString(frame)
	if err != nil || len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, false
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return nil, false
	}
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, []byte(key)).CryptBlocks(out, raw)
	out, ok := forwardPKCS7Unpad(out)
	if !ok || len(out) == 0 {
		return nil, false
	}
	return out, true
}

// forwardPKCS7Pad 按 PKCS7 补码（与平台 AESEncrypt 的补码一致）。
func forwardPKCS7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padText := make([]byte, padding)
	for i := range padText {
		padText[i] = byte(padding)
	}
	return append(append([]byte{}, data...), padText...)
}

// forwardPKCS7Unpad 去 PKCS7 补码；填充非法返回 ok=false（不 panic）。
func forwardPKCS7Unpad(data []byte) ([]byte, bool) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, false
	}
	padding := int(data[len(data)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(data) {
		return nil, false
	}
	for _, b := range data[len(data)-padding:] {
		if int(b) != padding {
			return nil, false
		}
	}
	return data[:len(data)-padding], true
}
