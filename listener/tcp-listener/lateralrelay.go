package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"xuantong/sdk/lateral"
	pb "xuantong/sdk/proto"
	"xuantong/tcpproto"
)

// 中继端点：父级后门连上来，节点终止 xt-lateral/v1，把链路里的 stream 还原成
// 连接，交给**既有**的 XTLP 会话处理——叶子主机的任务队列、结果回写、在线判定
// 与直连主机完全一致，横向只是换了条路进来。
//
// # 与规范的形态偏差
//
// 规范 §8.1 要求中继端点挂在控制面同一 HTTP(S) 服务上（随机路径的 WebSocket）。
// 本节点是 XTLP/1 over TCP，没有 HTTP 服务面，因此中继端点是**独立 TCP 端口**，
// 随机路由与 per-link 凭据的校验语义保持不变：
//
//   - 父级连上后先发一行握手：hello|xtlateral-relay/v1|<link_id>|<edge_id>|<route>|<relay_key>
//   - 节点校验通过回 ready|<link_id>，否则回 error|<code>|<reason> 并断开。
//
// 「链路不存在 / 路由不对 / 密钥不对」一律回同一个码（404）：区分开就等于给
// 扫描者一个 oracle，能判断某个 link_id 是否存在。

// lateralRemotePrefix 是横向虚拟连接的对端标识前缀。
//
// 虚拟连接的 RemoteAddr 必须可区分：直连是 IP，横向是 lateral:<link_id>。所有
// 叶子共享 127.0.0.1 会让按 IP 的限速与审计全部失效。
const lateralRemotePrefix = "lateral:"

// lateralHandshakeTimeout 是链路的握手时限。
//
// 比直连宽裕：父级要先连上中继端点、再接上叶子、最后才把字节搬过来，链路的
// HELLO 可能隔了一会儿才到。
const lateralHandshakeTimeout = 120 * time.Second

// lateralSession 是一条运行中的链路会话。
type lateralSession struct {
	// linkID 是链路标识。
	linkID string
	// link 是 xt-lateral/v1 链路会话。
	link *lateral.Link
	// cancel 关闭会话。
	cancel context.CancelFunc
	// done 在会话结束时关闭。
	done chan struct{}
}

// lateralRelay 是中继端点服务。
type lateralRelay struct {
	led *ledger
	lat *lateralLedger
	// ing 是数据面接入服务：横向流复用它的会话处理。
	ing *ingressServer
	// host 是节点对外可达地址（public_addr 的主机部分），中继 URL 用。
	host string

	mu     sync.Mutex
	ln     net.Listener
	closed bool
	wg     sync.WaitGroup
	// sessions 是运行中的链路会话（按 link_id）。
	sessions map[string]*lateralSession
	// handshaking 是还在握手中、尚未成为会话的连接。
	//
	// 它们必须单独记：握手的时限长达两分钟，节点关闭时如果只断会话，这些连接
	// 会把关闭流程拖到握手超时才结束。
	handshaking map[net.Conn]struct{}
}

// newLateralRelay 构造中继端点（不监听）。
func newLateralRelay(led *ledger, lat *lateralLedger, ing *ingressServer, host string) *lateralRelay {
	return &lateralRelay{
		led:         led,
		lat:         lat,
		ing:         ing,
		host:        host,
		sessions:    make(map[string]*lateralSession),
		handshaking: make(map[net.Conn]struct{}),
	}
}

// start 绑定端口并进入接受循环。
func (r *lateralRelay) start() error {
	addr := strings.TrimSpace(r.lat.cfg.Listen)
	if addr == "" {
		addr = defaultLateralListen
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("横向中继监听 %s 失败：%w", addr, err)
	}
	r.mu.Lock()
	r.ln = ln
	r.mu.Unlock()
	r.wg.Add(1)
	go r.acceptLoop(ln)
	return nil
}

// addr 返回实际监听地址（:0 端口时用得上）。
func (r *lateralRelay) addr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln == nil {
		return r.lat.cfg.Listen
	}
	return r.ln.Addr().String()
}

// close 停止接受新连接并断开现有会话。
func (r *lateralRelay) close() error {
	r.mu.Lock()
	r.closed = true
	ln := r.ln
	pending := make([]net.Conn, 0, len(r.handshaking))
	for c := range r.handshaking {
		pending = append(pending, c)
	}
	r.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	// 先断握手中的连接：它们还没进会话表，光断会话断不到。
	for _, c := range pending {
		_ = c.Close()
	}
	r.closeAll("节点正在关闭")
	r.wg.Wait()
	return nil
}

// closeAll 断开全部链路会话。
func (r *lateralRelay) closeAll(reason string) {
	r.mu.Lock()
	sessions := make([]*lateralSession, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessions = append(sessions, s)
	}
	r.sessions = make(map[string]*lateralSession)
	r.mu.Unlock()
	for _, s := range sessions {
		s.cancel()
		// 关掉链路才能让 AcceptStream 立刻返回：只取消 ctx 不解阻塞。
		_ = s.link.Close()
	}
	for _, s := range sessions {
		<-s.done
	}
	_ = reason
}

// closeLink 断开一条链路会话（撤销链路时用）。
func (r *lateralRelay) closeLink(linkID string) {
	r.mu.Lock()
	s, ok := r.sessions[linkID]
	delete(r.sessions, linkID)
	r.mu.Unlock()
	if !ok {
		return
	}
	s.cancel()
	_ = s.link.Close()
	<-s.done
}

// acceptLoop 逐连接处理父级拨来的中继请求。
func (r *lateralRelay) acceptLoop(ln net.Listener) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return
			}
			log.Printf("横向中继接受连接失败：%v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.handle(conn)
		}()
	}
}

// handle 处理一条中继连接：握手 → 校验 → 建立链路会话。
func (r *lateralRelay) handle(conn net.Conn) {
	defer conn.Close()
	// 握手中的连接单独登记：节点关闭时要能立刻断掉它们（握手上限两分钟，
	// 不登记的话关闭流程会被握手超时拖住）。
	r.mu.Lock()
	r.handshaking[conn] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.handshaking, conn)
		r.mu.Unlock()
	}()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	hello, err := readRelayHello(conn)
	if err != nil {
		log.Printf("横向中继握手失败（%s）：%v", conn.RemoteAddr(), err)
		return
	}
	_, edgeID, reason, code := r.authorize(hello)
	if reason != "" {
		log.Printf("横向中继拒绝（%s，link %s，edge %s）：%s", conn.RemoteAddr(), hello.LinkID, edgeID, reason)
		_ = writeRelayError(conn, code, reason)
		return
	}

	// 先应答 ready：父级收到后才开始搬运叶子字节，链路的 HELLO 才会到达。
	// 顺序反了会死锁——NewServer 在等 HELLO，而父级在等 ready。
	_ = conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, tcpproto.RelayReadyPrefix+hello.LinkID+"\n"); err != nil {
		log.Printf("横向中继应答失败（link %s）：%v", hello.LinkID, err)
		return
	}

	// 把连接变成链路的字节流：节点是 xt-lateral/v1 的服务端。
	link, err := lateral.NewServer(conn, lateral.Config{
		LinkID:    hello.LinkID,
		LinkKey:   r.linkKeyOf(hello.LinkID),
		Transport: lateral.TransportTCP,
		Direction: lateral.DirectionBind,
		Features:  nil,
		// 握手时限放宽：父级要先接上叶子、再把字节搬过来，链路的 HELLO 未必
		// 立刻就到。
		ConnectTimeout: lateralHandshakeTimeout,
	})
	if err != nil {
		log.Printf("横向链路会话建立失败（link %s）：%v", hello.LinkID, err)
		r.lat.setStateUnlessClosed(hello.LinkID, lateral.StateOffline, "链路握手失败")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	sess := &lateralSession{linkID: hello.LinkID, link: link, cancel: cancel, done: make(chan struct{})}
	r.mu.Lock()
	// 同一链路已有活跃中继：接管旧连接（规范 §8.1 的 4006 superseded）。
	if old, ok := r.sessions[hello.LinkID]; ok {
		old.cancel()
		_ = old.link.Close()
		<-old.done
	}
	r.sessions[hello.LinkID] = sess
	r.mu.Unlock()

	r.lat.setStateUnlessClosed(hello.LinkID, lateral.StateActive, "")
	log.Printf("横向中继已接入：链路 %s（父级 %s）", hello.LinkID, edgeID)

	r.serveSession(ctx, sess)

	// 只有仍是当前会话时才置 offline：
	//   - 被新中继接管的旧会话写 offline 会把新会话的 active 盖掉；
	//   - 撤销链路时（closed）不能再被改回 offline——否则被撤销的链路会因为
	//     状态回退而重新可接入。
	current := false
	r.mu.Lock()
	if cur, ok := r.sessions[hello.LinkID]; ok && cur == sess {
		delete(r.sessions, hello.LinkID)
		current = true
	}
	r.mu.Unlock()
	if current {
		r.lat.setStateUnlessClosed(hello.LinkID, lateral.StateOffline, "中继已断开")
	}
	log.Printf("横向中继已断开：链路 %s", hello.LinkID)
}

// serveSession 把链路里的控制流还原成连接，交给既有的 XTLP 会话处理。
//
// stream 0 与每个 OPEN(control) 流都是一条控制面连接。relay 流（多级中继）
// 不在这里处理——本节点未启用多级中继，SDK 会直接回 OPEN_ERR。
func (r *lateralRelay) serveSession(ctx context.Context, sess *lateralSession) {
	defer close(sess.done)
	defer sess.cancel()
	for {
		stream, err := sess.link.AcceptStream()
		if err != nil {
			return
		}
		if stream.Purpose() != lateral.PurposeControl {
			// 非控制流（connect / relay）本节点不受理：直接关掉这一条。
			_ = stream.Close()
			continue
		}
		remote := lateralRemotePrefix + sess.linkID
		r.ing.track(stream)
		go func(st *lateral.Stream) {
			defer r.ing.untrack(st)
			defer st.Close()
			r.ing.serveConn(st, remote)
		}(stream)
	}
}

// authorize 校验中继握手：路由、凭据、链路状态与父级身份。
//
// 返回 reason 非空表示拒绝，code 是回给父级的错误码。
func (r *lateralRelay) authorize(hello tcpproto.RelayHello) (linkID, edgeID, reason string, code int) {
	// 路由不对与链路不存在、密钥不对是同一种表现（404）。
	if !constantTimeEqual(hello.Route, r.lat.cfg.Route) {
		return hello.LinkID, hello.EdgeID, "中继端点不存在", tcpproto.RelayCodeNotFound
	}
	link, ok := r.lat.get(hello.LinkID)
	if !ok {
		return hello.LinkID, hello.EdgeID, "中继端点不存在", tcpproto.RelayCodeNotFound
	}
	relayKey, err := r.lat.relayKey(hello.LinkID)
	if err != nil {
		return hello.LinkID, hello.EdgeID, "中继端点不存在", tcpproto.RelayCodeNotFound
	}
	if !constantTimeEqual(hello.RelayKey, relayKey) {
		return hello.LinkID, hello.EdgeID, "中继端点不存在", tcpproto.RelayCodeNotFound
	}
	if link.parentHostID != hello.EdgeID {
		return hello.LinkID, hello.EdgeID, "父级身份与链路不符", tcpproto.RelayCodeMismatch
	}
	switch link.state {
	case lateral.StatePending, lateral.StateOffline, lateral.StateActive:
	default:
		return hello.LinkID, hello.EdgeID, "链路当前状态不可接入（" + link.state + "）", tcpproto.RelayCodeRevoked
	}
	return hello.LinkID, hello.EdgeID, "", 0
}

// linkKeyOf 取链路的 link_key（节点与叶子共享的 per-link 密钥）。
func (r *lateralRelay) linkKeyOf(linkID string) string {
	key, err := r.lat.linkKey(linkID)
	if err != nil {
		return ""
	}
	return key
}

// readRelayHello 读一行中继握手（上限 1 KiB）。
func readRelayHello(conn net.Conn) (tcpproto.RelayHello, error) {
	buf := make([]byte, 0, 256)
	one := make([]byte, 1)
	for len(buf) < 1024 {
		n, err := conn.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return tcpproto.ParseRelayHello(string(buf))
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			return tcpproto.RelayHello{}, err
		}
	}
	return tcpproto.RelayHello{}, errors.New("中继握手行过长")
}

// writeRelayError 回一条中继错误行。
func writeRelayError(conn net.Conn, code int, reason string) error {
	_, err := io.WriteString(conn, fmt.Sprintf("%s%d|%s\n", tcpproto.RelayErrorPrefix, code, reason))
	return err
}

// relayPort 返回中继端点的端口（0xB6 的中继地址用）。
func (s *service) relayPort() string {
	if s.relay == nil {
		return ""
	}
	_, port, err := net.SplitHostPort(s.relay.addr())
	if err != nil {
		return ""
	}
	return port
}

// hostLateralOf 返回主机的横向元数据（直连主机为 nil）。
func (s *service) hostLateralOf(hostID string) *pb.LateralInfo {
	if s.lateral == nil {
		return nil
	}
	return s.lateral.hostLateral(hostID)
}

// lateralParentIP 返回链路父级主机的出口 IP（横向叶子主机的 remote_ip 用它）。
//
// 平台口径（lateral/manager.go ApplyHost）：叶子主机的出口 IP 继承父级主机记录
// 的 remote_ip——父级直连时那是节点看到的对端 IP；父级自己也是叶子时继续向上
// 继承，最终得到根出口的 IP。链路不存在或父级主机已移除时返回空串，由调用方
// 保留后门自报值，绝不把 lateral:<link_id> 这类内部标识写进面向操作员的字段。
func (s *service) lateralParentIP(linkID string) string {
	if s.lateral == nil {
		return ""
	}
	linkID = strings.TrimSpace(linkID)
	if linkID == "" {
		return ""
	}
	link, ok := s.lateral.get(linkID)
	if !ok || link == nil || link.parentHostID == "" {
		return ""
	}
	parent, ok := s.led.getHost(link.parentHostID)
	if !ok || parent == nil {
		return ""
	}
	return strings.TrimSpace(parent.GetRemoteIp())
}

// wireLateralHooks 把横向链路台账接到数据面接入。
//
// 两件事必须一起接，否则叶子主机要么在拓扑里挂不上链路，要么「出口 IP」退化成
// lateral:<link_id>：
//  1. 叶子上线时按本地台账绑定链路（parent / root / depth 由节点算，不采信
//     后门自报）；
//  2. 叶子的 remote_ip 取父级主机的出口 IP（见 ingressServer.parentIPOf）。
//
// 生产装配（main.go）与集成测试共用这一份接线，避免两边各写一份后漂移。
func wireLateralHooks(svc *service, ing *ingressServer) {
	if svc == nil || svc.lateral == nil || ing == nil {
		return
	}
	ing.onHostOnline = func(beaconID, remote string) {
		if !strings.HasPrefix(remote, lateralRemotePrefix) {
			return
		}
		linkID := strings.TrimPrefix(remote, lateralRemotePrefix)
		if err := svc.lateral.bindHost(linkID, beaconID); err != nil {
			log.Printf("横向链路 %s 绑定主机 %s 失败：%v", linkID, beaconID, err)
		}
	}
	ing.parentIPOf = svc.lateralParentIP
}
