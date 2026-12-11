package main

import (
	"context"
	"encoding/hex"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xuantong/sdk/lateral"
	"xuantong/sdk/listenerworker"
	pb "xuantong/sdk/proto"
	"xuantong/sdk/workersdk"
	"xuantong/tcpproto"
)

const (
	testNodeSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testRoute      = "aabbccddeeff00112233445566778899"
	testLinkID     = "fedcba9876543210fedcba9876543210"
	testEdgeID     = "edge-host-1"
)

// newTestLateralLedger 构造一份可用的链路台账。
func newTestLateralLedger(t *testing.T) *lateralLedger {
	t.Helper()
	lat, err := newLateralLedger(lateralConfig{
		Enabled:    true,
		Route:      testRoute,
		NodeSecret: testNodeSecret,
		MaxLinks:   4,
		MaxDepth:   4,
		MaxStreams: 32,
	})
	if err != nil {
		t.Fatalf("构造链路台账失败：%v", err)
	}
	return lat
}

// TestLateralServicePassesSDKGates 校验：启用横向链路后，声明 lateral_v1 与
// builder_v1 能通过 SDK 的启动期一致性校验（lateral_v1 蕴含 builder_v1）。
func TestLateralServicePassesSDKGates(t *testing.T) {
	dir := t.TempDir()
	led := newLedger()
	onlineHost(t, led, testEdgeID)
	lat := newTestLateralLedger(t)
	svc := &service{led: led, sdkConfigPath: filepath.Join(dir, "listener_sdk.json"), lateral: lat}
	impl := &lateralService{service: svc}

	_, _, err := listenerworker.New(impl, listenerworker.Options{
		ConfigPath: filepath.Join(dir, "listener_sdk.json"),
		Name:       "test-listener",
		Protocol:   protocolID,
		Listen:     "127.0.0.1:0",
		PublicAddr: "127.0.0.1:27901",
		Features: []string{
			workersdk.FeatureConsoleV1,
			workersdk.FeatureHostCommandV1,
			workersdk.FeatureLateralV1,
			workersdk.FeatureBuilderV1,
		},
		Capability: buildCapability(true),
	})
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
}

// TestLateralServiceImplementsProvider 守护：Builder 在基础类型上常驻实现（载荷
// 生成与横向链路开关解耦），LateralProvider 只在扩展类型上实现（未启用横向时
// 横向 RPC 回 UNIMPLEMENTED，master 侧按未实现降级）。
func TestLateralServiceImplementsProvider(t *testing.T) {
	led := newLedger()
	base := &service{led: led, sdkConfigPath: "x"}
	if _, ok := interface{}(base).(listenerworker.LateralProvider); ok {
		t.Fatal("基础服务不应实现 LateralProvider（否则未启用横向时也会暴露入口）")
	}
	if _, ok := interface{}(base).(listenerworker.Builder); !ok {
		t.Fatal("基础服务应实现 Builder：注入/克隆与 payload 生成不依赖横向链路")
	}
	impl := &lateralService{service: base}
	if _, ok := interface{}(impl).(listenerworker.LateralProvider); !ok {
		t.Fatal("扩展服务应实现 LateralProvider")
	}
	if _, ok := interface{}(impl).(listenerworker.Builder); !ok {
		t.Fatal("扩展服务应实现 Builder")
	}
}

// TestDeriveKeysPerLink 守护：link_key 与 relay_key 是 per-link 的 256 位密钥，
// 不同链路不共享，同一链路每次派生结果一致。
func TestDeriveKeysPerLink(t *testing.T) {
	lat := newTestLateralLedger(t)
	k1, err := lat.linkKey(testLinkID)
	if err != nil {
		t.Fatalf("派生 link_key 失败：%v", err)
	}
	k2, _ := lat.linkKey(testLinkID)
	if k1 != k2 {
		t.Fatal("同一链路的 link_key 必须稳定")
	}
	if !isHexOfLength(k1, 64) {
		t.Fatalf("link_key 必须是 64 位十六进制：%q", k1)
	}
	r1, _ := lat.relayKey(testLinkID)
	if r1 == k1 {
		t.Fatal("link_key 与 relay_key 必须不同（域分离）")
	}
	other, _ := lat.linkKey("11111111111111111111111111111111")
	if other == k1 {
		t.Fatal("不同链路的 link_key 必须不同")
	}
	// 换一个节点秘密，同一链路的密钥必须全变（轮换 node_secret 令链路失效）。
	other2, err := newLateralLedger(lateralConfig{Enabled: true, Route: testRoute, NodeSecret: strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatalf("构造失败：%v", err)
	}
	k3, _ := other2.linkKey(testLinkID)
	if k3 == k1 {
		t.Fatal("更换 node_secret 后 link_key 必须变化")
	}
}

// TestLedgerStateMachine 守护链路状态迁移与列举口径。
func TestLedgerStateMachine(t *testing.T) {
	lat := newTestLateralLedger(t)
	link := &lateralLink{
		linkID:       testLinkID,
		parentHostID: testEdgeID,
		transport:    "tcp",
		direction:    "bind",
		parentAddr:   "10.0.0.7:44500",
		leafAddr:     ":44500",
		state:        lateral.StatePending,
		depth:        1,
	}
	if err := lat.create(link); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	// 同一 link_id 不能再落一条。
	if err := lat.create(&lateralLink{linkID: testLinkID}); err == nil {
		t.Fatal("同一 link_id 重复落账应当失败")
	}
	// 列举按父级过滤。
	if got := lat.list(testEdgeID, ""); len(got) != 1 {
		t.Fatalf("按父级列举结果不对：%d", len(got))
	}
	if got := lat.list("other", ""); len(got) != 0 {
		t.Fatalf("按其它父级列举应当为空：%d", len(got))
	}
	if got := lat.list("", lateral.StatePending); len(got) != 1 {
		t.Fatalf("按状态列举结果不对：%d", len(got))
	}
	if got := lat.list("", lateral.StateActive); len(got) != 0 {
		t.Fatalf("按其它状态列举应当为空：%d", len(got))
	}
	// 绑定主机。
	if err := lat.bindHost(testLinkID, "leaf-1"); err != nil {
		t.Fatalf("绑定主机失败：%v", err)
	}
	if err := lat.bindHost(testLinkID, "leaf-2"); err == nil {
		t.Fatal("改绑主机应当失败")
	}
	// 主机元数据由台账算出。
	info := lat.hostLateral("leaf-1")
	if info == nil {
		t.Fatal("叶子主机应当有横向元数据")
	}
	if info.GetLinkId() != testLinkID || info.GetParentHostId() != testEdgeID {
		t.Fatalf("横向元数据不对：%+v", info)
	}
	if info.GetRootHostId() != testEdgeID || info.GetDepth() != 1 {
		t.Fatalf("根/深度不对：%+v", info)
	}
	if info.GetState() != lateral.StatePending {
		t.Fatalf("状态不对：%q", info.GetState())
	}
	if lat.hostLateral("direct-host") != nil {
		t.Fatal("直连主机不应有横向元数据")
	}
}

// TestLedgerOrphanChildren 守护：父级链路结束后后代置 orphaned，而不是被删掉。
func TestLedgerOrphanChildren(t *testing.T) {
	lat := newTestLateralLedger(t)
	if err := lat.create(&lateralLink{linkID: testLinkID, parentHostID: testEdgeID, state: lateral.StateActive}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	child := "11111111111111111111111111111111"
	if err := lat.create(&lateralLink{linkID: child, parentHostID: testLinkID, state: lateral.StateActive}); err != nil {
		t.Fatalf("落子链路失败：%v", err)
	}
	lat.orphanChildrenOf(testLinkID)
	got, ok := lat.get(child)
	if !ok {
		t.Fatal("子链路记录不应被删除")
	}
	if got.state != lateral.StateOrphaned {
		t.Fatalf("子链路状态应当是 orphaned，实际 %q", got.state)
	}
}

// TestLateralRPCLifecycle 守护四个可选 RPC 的业务口径。
func TestLateralRPCLifecycle(t *testing.T) {
	dir := t.TempDir()
	led := newLedger()
	onlineHost(t, led, testEdgeID)
	lat := newTestLateralLedger(t)
	svc := &service{led: led, sdkConfigPath: dir + "/listener_sdk.json", lateral: lat}
	impl := &lateralService{service: svc}

	ctx := context.Background()

	// 没有链路时取任务：业务失败，不是节点故障。
	rsp, err := impl.GetLateralTask(ctx, &pb.LateralLinkReq{LinkId: testLinkID})
	if err != nil {
		t.Fatalf("gRPC error 应当为 nil：%v", err)
	}
	if rsp.GetOk() || rsp.GetContent() != "" {
		t.Fatalf("不存在的链路应当业务失败：%+v", rsp)
	}

	// 落一条链路（模拟创建成功）。
	if err := lat.create(&lateralLink{
		linkID: testLinkID, parentHostID: testEdgeID, transport: "tcp", direction: "bind",
		parentAddr: "10.0.0.7:44500", leafAddr: ":44500", state: lateral.StatePending, depth: 1,
	}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}

	// 列举：不带任何密钥。
	list, err := impl.ListLateralLinks(ctx, &pb.ListLateralLinksReq{})
	if err != nil {
		t.Fatalf("列举失败：%v", err)
	}
	if len(list.GetLinks()) != 1 {
		t.Fatalf("链路数量不对：%d", len(list.GetLinks()))
	}
	msg := list.GetLinks()[0]
	if msg.GetState() != lateral.StatePending || msg.GetLinkId() != testLinkID {
		t.Fatalf("链路信息不对：%+v", msg)
	}

	// 取任务：pending 状态应给出 0xB6 内容，且 relay_key 不出现在列表里。
	task, err := impl.GetLateralTask(ctx, &pb.LateralLinkReq{LinkId: testLinkID})
	if err != nil {
		t.Fatalf("取任务失败：%v", err)
	}
	if !task.GetOk() || task.GetContent() == "" {
		t.Fatalf("pending 链路应当给出任务内容：%+v", task)
	}
	relay, err := tcpproto.ParseRelay(task.GetContent())
	if err != nil {
		t.Fatalf("0xB6 内容非法：%v", err)
	}
	if relay.LinkID != testLinkID || relay.Transport != "tcp" || relay.Direction != "bind" {
		t.Fatalf("0xB6 内容不对：%+v", relay)
	}
	expectedKey, _ := lat.relayKey(testLinkID)
	if relay.RelayKey != expectedKey {
		t.Fatal("0xB6 的 relay_key 应当是派生出的那把")
	}

	// 链路进入 active 后不再给任务。
	lat.setState(testLinkID, lateral.StateActive, "")
	task, err = impl.GetLateralTask(ctx, &pb.LateralLinkReq{LinkId: testLinkID})
	if err != nil {
		t.Fatalf("取任务失败：%v", err)
	}
	if task.GetOk() || task.GetContent() != "" {
		t.Fatalf("已连接的链路不应当给出任务内容：%+v", task)
	}

	// 撤销：幂等 + 置 closed。
	ack, err := impl.RevokeLateralLink(ctx, &pb.LateralLinkReq{LinkId: testLinkID})
	if err != nil {
		t.Fatalf("撤销失败：%v", err)
	}
	if !ack.GetOk() {
		t.Fatalf("撤销应当成功：%+v", ack)
	}
	if got, _ := lat.get(testLinkID); got.state != lateral.StateClosed {
		t.Fatalf("撤销后状态应当是 closed，实际 %q", got.state)
	}
	ack, err = impl.RevokeLateralLink(ctx, &pb.LateralLinkReq{LinkId: testLinkID})
	if err != nil || !ack.GetOk() {
		t.Fatalf("重复撤销应当幂等成功：%+v %v", ack, err)
	}

	// purge：closed 才允许删；active 不允许。
	lat.setState(testLinkID, lateral.StateActive, "")
	ack, err = impl.RevokeLateralLink(ctx, &pb.LateralLinkReq{LinkId: testLinkID, Purge: true})
	if err != nil {
		t.Fatalf("purge 失败：%v", err)
	}
	if ack.GetOk() {
		t.Fatal("active 链路不应当被 purge 删除")
	}
	lat.setState(testLinkID, lateral.StateClosed, "")
	ack, err = impl.RevokeLateralLink(ctx, &pb.LateralLinkReq{LinkId: testLinkID, Purge: true})
	if err != nil || !ack.GetOk() {
		t.Fatalf("closed 链路应当可以 purge：%+v %v", ack, err)
	}
	if _, ok := lat.get(testLinkID); ok {
		t.Fatal("purge 之后链路记录应当被删除")
	}
}

// TestCreateLateralLinkRejectsBadInput 守护：非法参数一律业务失败，不产生链路。
func TestCreateLateralLinkRejectsBadInput(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, testEdgeID)
	lat := newTestLateralLedger(t)
	svc := &service{led: led, sdkConfigPath: t.TempDir() + "/listener_sdk.json", lateral: lat}
	impl := &lateralService{service: svc}
	ctx := context.Background()

	base := func() *pb.CreateLateralLinkReq {
		return &pb.CreateLateralLinkReq{
			ParentHostId: testEdgeID,
			LinkId:       testLinkID,
			Transport:    "tcp",
			Direction:    "bind",
			TargetHost:   "10.0.0.7",
			Port:         44500,
			Os:           "windows",
			Arch:         "amd64",
		}
	}
	// 父级不存在。
	req := base()
	req.ParentHostId = "no-such-host"
	rsp, err := impl.CreateLateralLink(ctx, req)
	if err != nil || rsp.GetOk() {
		t.Fatalf("父级不存在应当业务失败：%+v %v", rsp, err)
	}
	// 传输非法。
	req = base()
	req.Transport = "udp"
	rsp, _ = impl.CreateLateralLink(ctx, req)
	if rsp.GetOk() {
		t.Fatal("非法传输应当业务失败")
	}
	// 方向非法。
	req = base()
	req.Direction = "sideways"
	rsp, _ = impl.CreateLateralLink(ctx, req)
	if rsp.GetOk() {
		t.Fatal("非法方向应当业务失败")
	}
	// 端口非法。
	req = base()
	req.Port = 0
	rsp, _ = impl.CreateLateralLink(ctx, req)
	if rsp.GetOk() {
		t.Fatal("非法端口应当业务失败")
	}
	// link_id 非法。
	req = base()
	req.LinkId = "zz"
	rsp, _ = impl.CreateLateralLink(ctx, req)
	if rsp.GetOk() {
		t.Fatal("非法 link_id 应当业务失败")
	}
	// 自动投递技术未实现。
	req = base()
	req.Technique = "psexec"
	rsp, _ = impl.CreateLateralLink(ctx, req)
	if rsp.GetOk() {
		t.Fatal("未实现的投递技术应当业务失败")
	}
	// 父级没有声明 lateral_parent_v1。
	req = base()
	rsp, _ = impl.CreateLateralLink(ctx, req)
	if rsp.GetOk() {
		t.Fatal("父级未声明 lateral_parent_v1 时应当业务失败")
	}
	if len(lat.list("", "")) != 0 {
		t.Fatal("被拒绝的创建不应当留下链路记录")
	}
}

// TestRevokedLinkStaysRevoked 守护：撤销链路后，中继协程的收尾**不能**把状态
// 写回 offline——否则被撤销的链路重新变成「可接入」，父级能再接上、master 也能
// 再取到 0xB6。
func TestRevokedLinkStaysRevoked(t *testing.T) {
	led := newLedger()
	lat := newTestLateralLedger(t)
	psk, _ := tcpproto.NewPSK()
	ing, err := newIngressServer(led, &businessConfig{Listen: "127.0.0.1:0", PSK: hex.EncodeToString(psk)})
	if err != nil {
		t.Fatalf("装配接入服务失败：%v", err)
	}
	relay := newLateralRelay(led, lat, ing, "127.0.0.1")
	if err := relay.start(); err != nil {
		t.Fatalf("启动中继端点失败：%v", err)
	}
	defer func() { _ = relay.close() }()
	// 与生产装配同一份接线：叶子绑定链路 + 出口 IP 取父级。
	svc := &service{led: led, lateral: lat, relay: relay}
	wireLateralHooks(svc, ing)

	if err := lat.create(&lateralLink{
		linkID: testLinkID, parentHostID: testEdgeID, transport: "tcp", direction: "bind",
		parentAddr: "127.0.0.1:44500", leafAddr: ":44500", state: lateral.StatePending, depth: 1,
	}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	relayKey, _ := lat.relayKey(testLinkID)
	linkKey, _ := lat.linkKey(testLinkID)

	// 建立一条真实的链路会话。
	conn, err := net.Dial("tcp", relay.addr())
	if err != nil {
		t.Fatalf("连接中继端点失败：%v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	hello, _ := tcpproto.BuildRelayHello(testLinkID, testEdgeID, testRoute, relayKey)
	if _, err := conn.Write([]byte(hello)); err != nil {
		t.Fatalf("发送握手失败：%v", err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("读取应答失败：%v", err)
	}
	if ready, _, _, _ := tcpproto.ParseRelayReply(string(buf[:n])); !ready {
		t.Fatal("中继应当接受正确凭据")
	}
	link, err := lateral.NewClient(conn, lateral.Config{
		LinkID: testLinkID, LinkKey: linkKey, Transport: lateral.TransportTCP,
		Direction: lateral.DirectionBind, BeaconID: "leaf-beacon-1",
	})
	if err != nil {
		t.Fatalf("链路握手失败：%v", err)
	}
	defer link.Close()
	if _, err := link.OpenStream(lateral.PurposeControl, ""); err != nil {
		t.Fatalf("打开控制流失败：%v", err)
	}
	// 等链路进入 active。
	waitFor(t, func() bool {
		got, _ := lat.get(testLinkID)
		return got != nil && got.state == lateral.StateActive
	})

	// 撤销链路：会话被断掉，状态置 closed。
	impl := &lateralService{service: svc}
	ack, err := impl.RevokeLateralLink(context.Background(), &pb.LateralLinkReq{LinkId: testLinkID})
	if err != nil || !ack.GetOk() {
		t.Fatalf("撤销失败：%+v %v", ack, err)
	}
	// 给收尾协程一点时间把「中继已断开」写进来。
	time.Sleep(300 * time.Millisecond)
	got, _ := lat.get(testLinkID)
	if got.state != lateral.StateClosed {
		t.Fatalf("撤销后链路状态应当是 closed，实际 %q", got.state)
	}

	// 被撤销的链路不得再能接入。
	conn2, err := net.Dial("tcp", relay.addr())
	if err != nil {
		t.Fatalf("连接中继端点失败：%v", err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn2.Write([]byte(hello)); err != nil {
		t.Fatalf("发送握手失败：%v", err)
	}
	n2, err := conn2.Read(buf)
	if err == nil && n2 > 0 {
		ready, _, _, _ := tcpproto.ParseRelayReply(string(buf[:n2]))
		if ready {
			t.Fatal("被撤销的链路不应当再被接受")
		}
	}
}

// TestSetStateUnlessClosed 守护终态不被回退。
func TestSetStateUnlessClosed(t *testing.T) {
	lat := newTestLateralLedger(t)
	closed := testLinkID
	live := "11111111111111111111111111111111"
	if err := lat.create(&lateralLink{linkID: closed, state: lateral.StateClosed}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	if err := lat.create(&lateralLink{linkID: live, state: lateral.StateActive}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	lat.setStateUnlessClosed(closed, lateral.StateOffline, "中继已断开")
	got, _ := lat.get(closed)
	if got.state != lateral.StateClosed {
		t.Fatalf("终态不该被回退，实际 %q", got.state)
	}
	// 非终态照常更新。
	lat.setStateUnlessClosed(live, lateral.StateOffline, "中继已断开")
	if got, _ := lat.get(live); got.state != lateral.StateOffline {
		t.Fatalf("非终态应当写入，实际 %q", got.state)
	}
}

// TestRelayEndToEnd 端到端：父级拿 relay_key 连上中继端点，链路握手成功，
// 叶子在 stream 0 上跑 XTLP 握手并在本节点注册成主机。
func TestRelayEndToEnd(t *testing.T) {
	led := newLedger()
	lat := newTestLateralLedger(t)

	psk, err := tcpproto.NewPSK()
	if err != nil {
		t.Fatalf("生成 PSK 失败：%v", err)
	}
	biz := &businessConfig{Listen: "127.0.0.1:0", PSK: hex.EncodeToString(psk)}
	ing, err := newIngressServer(led, biz)
	if err != nil {
		t.Fatalf("装配接入服务失败：%v", err)
	}

	relay := newLateralRelay(led, lat, ing, "127.0.0.1")
	if err := relay.start(); err != nil {
		t.Fatalf("启动中继端点失败：%v", err)
	}
	defer func() { _ = relay.close() }()
	// 与生产装配同一份接线：叶子绑定链路 + 出口 IP 取父级。
	svc := &service{led: led, lateral: lat}
	wireLateralHooks(svc, ing)

	// 父级主机已经在台账里（直连登记，出口 IP = 节点看到的对端 IP）。
	// 叶子的 remote_ip 要继承它，而不是写成 lateral:<link_id>。
	const parentExitIP = "203.0.113.9"
	led.upsertHost(tcpproto.HostInfo{
		BeaconID: testEdgeID, ID: testEdgeID, Hostname: "edge-host",
		OsType: "windows", Cpu: "amd64", LocalIP: "10.1.2.3", RemoteIP: parentExitIP, SleepTime: "5",
	}, nil)

	// 落一条链路。
	if err := lat.create(&lateralLink{
		linkID: testLinkID, parentHostID: testEdgeID, transport: "tcp", direction: "bind",
		parentAddr: "127.0.0.1:44500", leafAddr: ":44500", state: lateral.StatePending, depth: 1,
	}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	relayKey, _ := lat.relayKey(testLinkID)
	linkKey, _ := lat.linkKey(testLinkID)

	// 父级：连中继端点 → 握手 → 之后字节透明。
	conn, err := net.Dial("tcp", relay.addr())
	if err != nil {
		t.Fatalf("连接中继端点失败：%v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	hello, err := tcpproto.BuildRelayHello(testLinkID, testEdgeID, testRoute, relayKey)
	if err != nil {
		t.Fatalf("构造中继握手失败：%v", err)
	}
	if _, err := conn.Write([]byte(hello)); err != nil {
		t.Fatalf("发送中继握手失败：%v", err)
	}
	reply := make([]byte, 128)
	n, err := conn.Read(reply)
	if err != nil {
		t.Fatalf("读取中继应答失败：%v", err)
	}
	ready, code, reason, err := tcpproto.ParseRelayReply(string(reply[:n]))
	if err != nil || !ready {
		t.Fatalf("中继应答异常：ready=%v code=%d reason=%q err=%v", ready, code, reason, err)
	}

	// 叶子：在这条字节流上做 xt-lateral/v1 客户端握手（模拟父级把叶子字节搬过来）。
	link, err := lateral.NewClient(conn, lateral.Config{
		LinkID:    testLinkID,
		LinkKey:   linkKey,
		Transport: lateral.TransportTCP,
		Direction: lateral.DirectionBind,
		BeaconID:  "leaf-beacon-1",
		Features:  []string{"lateral_leaf_v1", "lateral_tcp_v1"},
	})
	if err != nil {
		t.Fatalf("链路握手失败：%v", err)
	}
	defer link.Close()

	stream, err := link.OpenStream(lateral.PurposeControl, "")
	if err != nil {
		t.Fatalf("打开控制流失败：%v", err)
	}

	// 叶子在 stream 0 上跑 XTLP 握手。
	infoJSON, err := tcpproto.MarshalHostInfo(tcpproto.HostInfo{
		BeaconID: "leaf-beacon-1", ID: "leaf-beacon-1", Hostname: "leaf-1",
		OsType: "linux", Cpu: "amd64", SleepTime: "5", Caps: "lateral_leaf_v1,lateral_tcp_v1",
	})
	if err != nil {
		t.Fatalf("序列化主机信息失败：%v", err)
	}
	helloFrame, err := tcpproto.NewHello("leaf-beacon-1", "lateral_leaf_v1,lateral_tcp_v1", infoJSON, time.Now())
	if err != nil {
		t.Fatalf("构造 HELLO 失败：%v", err)
	}
	body, err := helloFrame.Encode(psk)
	if err != nil {
		t.Fatalf("编码 HELLO 失败：%v", err)
	}
	if err := tcpproto.WritePlainFrame(stream, tcpproto.FrameHello, body); err != nil {
		t.Fatalf("发送 HELLO 失败：%v", err)
	}
	typ, ackBody, err := tcpproto.ReadPlainFrame(stream)
	if err != nil {
		t.Fatalf("读取 HELLO_ACK 失败：%v", err)
	}
	if typ != tcpproto.FrameHelloAck {
		t.Fatalf("期望 HELLO_ACK，实际 %s", typ)
	}
	if _, err := tcpproto.ParseHelloAck(psk, helloFrame.NonceC, ackBody); err != nil {
		t.Fatalf("解析 HELLO_ACK 失败：%v", err)
	}

	// 叶子主机应当出现在本节点的主机台账里，并带横向元数据。
	deadline := time.Now().Add(5 * time.Second)
	var info *pb.HostInfoMsg
	for time.Now().Before(deadline) {
		if got, ok := led.getHost("leaf-beacon-1"); ok {
			info = got
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if info == nil {
		t.Fatal("叶子主机没有出现在主机台账里")
	}
	// 出口 IP 继承父级主机的出口 IP（平台 lateral/manager.go 口径），
	// 绝不能是 lateral:<link_id> 这种内部标识。
	if info.GetRemoteIp() != parentExitIP {
		t.Fatalf("叶子主机的出口 IP 应当继承父级：want=%q got=%q", parentExitIP, info.GetRemoteIp())
	}
	// 上线即有一次心跳：alive_time 不能是 0（前端把 0 判成离线）。
	if info.GetAliveTime() == 0 {
		t.Fatal("叶子主机上线时应当写入 alive_time")
	}
	// 链路应当绑定到叶子主机。
	link2, ok := lat.get(testLinkID)
	if !ok || link2.childHostID != "leaf-beacon-1" {
		t.Fatalf("链路没有绑定叶子主机：%+v", link2)
	}
}

// TestRelayRejectsBadCredentials 守护：中继端点对错误凭据、错误路由与错误父级
// 一律拒绝，且「不存在」与「密钥错」是同一种表现。
func TestRelayRejectsBadCredentials(t *testing.T) {
	led := newLedger()
	lat := newTestLateralLedger(t)
	psk, _ := tcpproto.NewPSK()
	ing, err := newIngressServer(led, &businessConfig{Listen: "127.0.0.1:0", PSK: hex.EncodeToString(psk)})
	if err != nil {
		t.Fatalf("装配接入服务失败：%v", err)
	}
	relay := newLateralRelay(led, lat, ing, "127.0.0.1")
	if err := relay.start(); err != nil {
		t.Fatalf("启动中继端点失败：%v", err)
	}
	defer func() { _ = relay.close() }()
	if err := lat.create(&lateralLink{
		linkID: testLinkID, parentHostID: testEdgeID, state: lateral.StatePending, depth: 1,
	}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	relayKey, _ := lat.relayKey(testLinkID)

	cases := map[string]struct {
		linkID  string
		edgeID  string
		route   string
		key     string
		wantErr bool
	}{
		"正确凭据":   {testLinkID, testEdgeID, testRoute, relayKey, false},
		"密钥错误":   {testLinkID, testEdgeID, testRoute, strings.Repeat("00", 32), true},
		"路由错误":   {testLinkID, testEdgeID, "wrongroute", relayKey, true},
		"链路不存在":  {"11111111111111111111111111111111", testEdgeID, testRoute, relayKey, true},
		"父级身份不符": {testLinkID, "other-host", testRoute, relayKey, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("tcp", relay.addr())
			if err != nil {
				t.Fatalf("连接失败：%v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			hello, _ := tcpproto.BuildRelayHello(tc.linkID, tc.edgeID, tc.route, tc.key)
			if _, err := conn.Write([]byte(hello)); err != nil {
				t.Fatalf("发送握手失败：%v", err)
			}
			buf := make([]byte, 256)
			n, err := conn.Read(buf)
			if tc.wantErr {
				if err == nil && n > 0 {
					ready, code, _, perr := tcpproto.ParseRelayReply(string(buf[:n]))
					if perr != nil {
						t.Fatalf("中继应答格式非法：%v", perr)
					}
					if ready {
						t.Fatalf("应当被拒绝，却收到就绪应答")
					}
					if code == 0 {
						t.Fatalf("被拒绝时必须给出错误码")
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("读取应答失败：%v", err)
			}
			ready, _, _, err := tcpproto.ParseRelayReply(string(buf[:n]))
			if err != nil || !ready {
				t.Fatalf("正确凭据应当被接受：%v", err)
			}
		})
	}
}

// TestRelayNotFoundLooksSameAsBadKey 守护：链路不存在与密钥错误回同一个码。
func TestRelayNotFoundLooksSameAsBadKey(t *testing.T) {
	led := newLedger()
	lat := newTestLateralLedger(t)
	psk, _ := tcpproto.NewPSK()
	ing, _ := newIngressServer(led, &businessConfig{Listen: "127.0.0.1:0", PSK: hex.EncodeToString(psk)})
	relay := newLateralRelay(led, lat, ing, "127.0.0.1")
	if err := relay.start(); err != nil {
		t.Fatalf("启动中继端点失败：%v", err)
	}
	defer func() { _ = relay.close() }()
	if err := lat.create(&lateralLink{linkID: testLinkID, parentHostID: testEdgeID, state: lateral.StatePending}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	relayKey, _ := lat.relayKey(testLinkID)

	codeOf := func(linkID, route, key string) int {
		conn, err := net.Dial("tcp", relay.addr())
		if err != nil {
			t.Fatalf("连接失败：%v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		hello, _ := tcpproto.BuildRelayHello(linkID, testEdgeID, route, key)
		_, _ = conn.Write([]byte(hello))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			t.Fatalf("读取应答失败：%v", err)
		}
		_, code, _, _ := tcpproto.ParseRelayReply(string(buf[:n]))
		return code
	}
	badKey := codeOf(testLinkID, testRoute, strings.Repeat("00", 32))
	missing := codeOf("11111111111111111111111111111111", testRoute, relayKey)
	if badKey != missing {
		t.Fatalf("密钥错误与链路不存在应当是同一种表现：%d vs %d", badKey, missing)
	}
}

// TestLateralLeafExitIPInheritance 校横向叶子的出口 IP 解析链路：
//
// 叶子主机的 remote_ip 取**父级主机的出口 IP**（平台 lateral/manager.go:325-326
// 的 info.RemoteIp = parent.RemoteIp），解析不到时返回空串让调用方保留后门自报
// 值——任何情况下都不能把 lateral:<link_id> 这类内部标识写进面向操作员的字段。
func TestLateralLeafExitIPInheritance(t *testing.T) {
	led := newLedger()
	lat := newTestLateralLedger(t)
	psk, err := tcpproto.NewPSK()
	if err != nil {
		t.Fatalf("生成 PSK 失败：%v", err)
	}
	ing, err := newIngressServer(led, &businessConfig{Listen: "127.0.0.1:0", PSK: hex.EncodeToString(psk)})
	if err != nil {
		t.Fatalf("装配接入服务失败：%v", err)
	}
	svc := &service{led: led, lateral: lat}
	wireLateralHooks(svc, ing)

	// 直连主机：节点看到的对端 IP 就是出口 IP。
	if got := ing.remoteIPOf("192.0.2.10"); got != "192.0.2.10" {
		t.Fatalf("直连主机的出口 IP 应当是对端 IP：%q", got)
	}

	// 链路父级：台账里必须先有它的出口 IP。
	const parentExitIP = "198.51.100.7"
	led.upsertHost(tcpproto.HostInfo{
		BeaconID: testEdgeID, ID: testEdgeID, Hostname: "edge-host",
		LocalIP: "10.9.8.7", RemoteIP: parentExitIP, SleepTime: "5",
	}, nil)
	if err := lat.create(&lateralLink{
		linkID: testLinkID, parentHostID: testEdgeID, state: lateral.StatePending, depth: 1,
	}); err != nil {
		t.Fatalf("落链路失败：%v", err)
	}
	if got := ing.remoteIPOf(lateralRemotePrefix + testLinkID); got != parentExitIP {
		t.Fatalf("叶子的出口 IP 应当继承父级：want=%q got=%q", parentExitIP, got)
	}
	if got := svc.lateralParentIP(testLinkID); got != parentExitIP {
		t.Fatalf("lateralParentIP 不符：%q", got)
	}

	// 链路不存在 / 父级主机已移除：返回空串（调用方保留后门自报值），
	// 绝不回退成 lateral:<link_id>。
	if got := ing.remoteIPOf(lateralRemotePrefix + "11111111111111111111111111111111"); got != "" {
		t.Fatalf("未知链路不应解析出出口 IP：%q", got)
	}
	led.removeHost(testEdgeID)
	if got := ing.remoteIPOf(lateralRemotePrefix + testLinkID); got != "" {
		t.Fatalf("父级主机移除后不应解析出出口 IP：%q", got)
	}

	// 未启用横向链路（parentIPOf 为 nil）时同样退回空串。
	ing2, _ := newIngressServer(newLedger(), &businessConfig{Listen: "127.0.0.1:0", PSK: hex.EncodeToString(psk)})
	if got := ing2.remoteIPOf(lateralRemotePrefix + testLinkID); got != "" {
		t.Fatalf("未启用横向时不应解析出出口 IP：%q", got)
	}
}
