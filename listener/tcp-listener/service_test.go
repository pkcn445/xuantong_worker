package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	pb "xuantong/sdk/proto"
	"xuantong/tcpproto"
)

// newTestService 返回一个台账里有一台在线主机的 service。
func newTestService(t *testing.T) (*service, *ledger, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "listener_sdk.json")
	led := newLedger()
	onlineHost(t, led, "h1")
	return &service{led: led, sdkConfigPath: cfgPath}, led, cfgPath
}

// TestServiceHostCRUD 覆盖主机列表/详情/备注/移除的业务语义与错误码纪律。
func TestServiceHostCRUD(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	list, err := svc.ListHosts(ctx, &pb.Empty{})
	if err != nil || len(list.GetHosts()) != 1 || list.GetHosts()[0].GetId() != "h1" {
		t.Fatalf("ListHosts 不符：%+v %v", list, err)
	}

	info, err := svc.GetHostInfo(ctx, &pb.HostIdReq{HostId: "h1"})
	if err != nil || info.GetHostname() != "win7-h1" {
		t.Fatalf("GetHostInfo 不符：%+v %v", info, err)
	}
	// 不存在的���机返回空消息 + nil error（不是节点故障）。
	missing, err := svc.GetHostInfo(ctx, &pb.HostIdReq{HostId: "ghost"})
	if err != nil || missing != nil {
		t.Fatalf("未知主机应当返回 nil,nil：%+v %v", missing, err)
	}

	ack, err := svc.SetHostRemark(ctx, &pb.SetHostRemarkReq{HostId: "h1", Remark: "  财务部  "})
	if err != nil || !ack.GetOk() {
		t.Fatalf("SetHostRemark 失败：%+v %v", ack, err)
	}
	info, _ = svc.GetHostInfo(ctx, &pb.HostIdReq{HostId: "h1"})
	if info.GetRemark() != "财务部" {
		t.Fatalf("备注未去除首尾空白：%q", info.GetRemark())
	}
	if ack, _ := svc.SetHostRemark(ctx, &pb.SetHostRemarkReq{HostId: "ghost", Remark: "x"}); ack.GetOk() {
		t.Fatal("未知主机设置备注应当 ok=false")
	}

	// 移除：不存在时幂等 ok=true。
	if ack, _ := svc.RemoveHost(ctx, &pb.HostIdReq{HostId: "ghost"}); !ack.GetOk() {
		t.Fatal("移除不存在的主机应当幂等成功")
	}
	if ack, _ := svc.RemoveHost(ctx, &pb.HostIdReq{HostId: "h1"}); !ack.GetOk() {
		t.Fatal("移除主机失败")
	}
	if ack, _ := svc.RemoveHost(ctx, &pb.HostIdReq{}); ack.GetOk() {
		t.Fatal("空主机标识应当 ok=false")
	}
}

// TestServiceSendCommandAndResults 覆盖入队 → 结果 → 清空的完整链路。
func TestServiceSendCommandAndResults(t *testing.T) {
	svc, led, _ := newTestService(t)
	ctx := context.Background()

	ack, err := svc.SendCommand(ctx, &pb.SendCommandReq{
		HostId: "h1", Type: "0xA1", Content: "whoami", Operator: "admin",
	})
	if err != nil || !ack.GetOk() || ack.GetTaskId() == "" {
		t.Fatalf("SendCommand 失败：%+v %v", ack, err)
	}
	taskID := ack.GetTaskId()
	if ack.GetMessage() != "" {
		t.Fatalf("成功入队不应带失败信息：%q", ack.GetMessage())
	}
	// task_id 必须稳定：再查一次仍是同一个。
	again, _ := svc.SendCommand(ctx, &pb.SendCommandReq{HostId: "h1", Type: "0xA1", Content: "id"})
	if again.GetTaskId() == taskID {
		t.Fatal("两条任务的 task_id 不应相同")
	}

	task := led.takeTask("h1")
	if task == nil || task.ID != taskID {
		t.Fatalf("派发的任务不符：%+v", task)
	}
	if code := led.writeResult("h1", tcpproto.Result{
		TaskID: taskID, Token: task.Token, Status: tcpproto.StatusOK, Output: []byte("nt authority\\system\n"),
	}); code != resultAccepted {
		t.Fatalf("结果回写失败：%d", code)
	}

	got, err := svc.GetTaskResults(ctx, &pb.TaskQueryReq{HostId: "h1", TaskId: taskID})
	if err != nil || len(got.GetResults()) != 1 {
		t.Fatalf("GetTaskResults 不符：%+v %v", got, err)
	}
	if got.GetResults()[0].GetResult() != "nt authority\\system\n" {
		t.Fatalf("结果正文不符：%q", got.GetResults()[0].GetResult())
	}

	// 空主机标识 / 未知主机返回空列表，不报错。
	if empty, err := svc.GetTaskResults(ctx, &pb.TaskQueryReq{}); err != nil || len(empty.GetResults()) != 0 {
		t.Fatalf("空查询应返回空列表：%+v %v", empty, err)
	}
	if empty, err := svc.GetTaskResults(ctx, &pb.TaskQueryReq{HostId: "ghost"}); err != nil || len(empty.GetResults()) != 0 {
		t.Fatalf("未知主机应返回空列表：%+v %v", empty, err)
	}

	if ack, _ := svc.ClearTaskResults(ctx, &pb.HostIdReq{HostId: "h1"}); !ack.GetOk() {
		t.Fatal("清空任务失败")
	}
	if got, _ := svc.GetTaskResults(ctx, &pb.TaskQueryReq{HostId: "h1"}); len(got.GetResults()) != 0 {
		t.Fatal("清空后不应再有任务")
	}
	if ack, _ := svc.ClearTaskResults(ctx, &pb.HostIdReq{HostId: "ghost"}); ack.GetOk() {
		t.Fatal("清空未知主机应当 ok=false")
	}
}

// TestServiceSendCommandBusinessFailures 校业务失败一律 ok=false + 可读 message。
func TestServiceSendCommandBusinessFailures(t *testing.T) {
	svc, led, _ := newTestService(t)
	ctx := context.Background()
	led.upsertHost(tcpproto.HostInfo{BeaconID: "off", ID: "off"}, nil)

	cases := []struct {
		name string
		req  *pb.SendCommandReq
	}{
		{"空主机标识", &pb.SendCommandReq{Type: "0xA1", Content: "x"}},
		{"空任务类型", &pb.SendCommandReq{HostId: "h1", Content: "x"}},
		{"主机不存在", &pb.SendCommandReq{HostId: "ghost", Type: "0xA1", Content: "x"}},
		{"主机离线", &pb.SendCommandReq{HostId: "off", Type: "0xA1", Content: "x"}},
	}
	for _, c := range cases {
		ack, err := svc.SendCommand(ctx, c.req)
		if err != nil {
			t.Fatalf("%s：业务失败不得返回 gRPC 错误：%v", c.name, err)
		}
		if ack.GetOk() || ack.GetMessage() == "" {
			t.Fatalf("%s：应当 ok=false 且带可读原因：%+v", c.name, ack)
		}
	}
}

// TestServiceKeepsUnknownTaskType 校未知任务类型原样入队（不维护拒收白名单）。
func TestServiceKeepsUnknownTaskType(t *testing.T) {
	svc, led, _ := newTestService(t)
	ack, err := svc.SendCommand(context.Background(), &pb.SendCommandReq{
		HostId: "h1", Type: "0xB9", Content: "steal|4",
	})
	if err != nil || !ack.GetOk() {
		t.Fatalf("未知类型应当放行：%+v %v", ack, err)
	}
	task := led.takeTask("h1")
	if task == nil || task.Type != "0xB9" || string(task.Content) != "steal|4" {
		t.Fatalf("未知类型的任务未原样送达：%+v", task)
	}
}

// TestServiceGetFileDir 校验目录缓存的成功与失败路径。
func TestServiceGetFileDir(t *testing.T) {
	svc, led, _ := newTestService(t)
	ctx := context.Background()

	if rsp, err := svc.GetFileDir(ctx, &pb.HostDirReq{HostId: "h1", Path: "/tmp"}); err != nil || rsp.GetOk() {
		t.Fatalf("无缓存应当 ok=false：%+v %v", rsp, err)
	}
	payload, _ := tcpproto.EncodeDir(tcpproto.DirListing{Path: "/tmp", Entries: [][]string{{"a", "1", "file", "0"}}})
	led.cacheDir("h1", payload)
	rsp, err := svc.GetFileDir(ctx, &pb.HostDirReq{HostId: "h1", Path: "/tmp"})
	if err != nil || !rsp.GetOk() || rsp.GetContent() == "" {
		t.Fatalf("目录缓存读取失败：%+v %v", rsp, err)
	}
	// master 的目录视图契约：content = [目录项..., 文件项...]，每项 "名称*大小*权限"。
	var content [][]string
	if err := json.Unmarshal([]byte(rsp.GetContent()), &content); err != nil {
		t.Fatalf("content 必须是 [][]string 的 JSON：%v", err)
	}
	if len(content) != 2 {
		t.Fatalf("content 必须是两段（目录 / 文件）：%+v", content)
	}
	if len(content[0]) != 0 || len(content[1]) != 1 || !strings.HasPrefix(content[1][0], "a*1 B*") {
		t.Fatalf("目录内容不符：%+v", content)
	}
	if rsp, _ := svc.GetFileDir(ctx, &pb.HostDirReq{HostId: "h1"}); rsp.GetOk() {
		t.Fatal("空路径应当 ok=false")
	}
}

// TestServiceModConfig 校验回连地址的形状校验与持久化（只改一个键）。
func TestServiceModConfig(t *testing.T) {
	svc, _, cfgPath := newTestService(t)
	ctx := context.Background()

	original := map[string]any{
		"name": "xt-tcp-listener", "rpc_listen": "0.0.0.0:7970",
		"listen": "0.0.0.0:27901", "public_addr": "127.0.0.1:27901",
		"keys": map[string]any{"access_key": "abcdefghijklmnop"},
	}
	raw, _ := json.MarshalIndent(original, "", "  ")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", "1.2.3.4", "1.2.3.4:0", "1.2.3.4:70000", ":27901"} {
		if ack, err := svc.ModConfig(ctx, &pb.ModConfigReq{PublicAddr: bad}); err != nil || ack.GetOk() {
			t.Fatalf("非法地址 %q 应当业务失败：%+v %v", bad, ack, err)
		}
	}

	ack, err := svc.ModConfig(ctx, &pb.ModConfigReq{PublicAddr: "203.0.113.10:27901"})
	if err != nil || !ack.GetOk() {
		t.Fatalf("合法地址应当成功：%+v %v", ack, err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(after, &doc); err != nil {
		t.Fatalf("回写后的配置不是合法 JSON：%v", err)
	}
	var addr string
	if err := json.Unmarshal(doc["public_addr"], &addr); err != nil || addr != "203.0.113.10:27901" {
		t.Fatalf("public_addr 未写回：%q %v", addr, err)
	}
	// 其它字段必须原样保留（否则 SDK 重启会丢配置）。
	if string(doc["listen"]) != `"0.0.0.0:27901"` || string(doc["rpc_listen"]) != `"0.0.0.0:7970"` {
		t.Fatalf("其它配置项被改动：%s", after)
	}
	// 权限检查只在 POSIX 上有意义：Windows 的 os.FileMode 权限位是合成的，
	// 不反映 ACL。NTFS 上无论怎么设都读回 0666，断言 0600 必然失败。
	// 产品代码仍然按 0600 建文件（config.go 的 os.OpenFile 用 0o600），
	// 这里只是在 Windows 上跳过无法验证的那一条。
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("配置文件权限应当是 0600：%v", info.Mode().Perm())
		}
	}
}

// TestListHostsPaged 校验分页口径：limit/offset 夹取、关键字、状态、统计与排序。
func TestListHostsPaged(t *testing.T) {
	led := newLedger()
	now := time.Now()
	// add 先模拟一次上线再按需断开，保证离线主机的 lastSeen 也是「最后一次活跃」。
	add := func(id, hostname, ip, remark string, online bool, lastSeen time.Time) {
		st := &session{id: "s-" + id, remote: ip, since: lastSeen, lastSeen: lastSeen, sleepSeconds: 300}
		led.upsertHost(tcpproto.HostInfo{
			BeaconID: id, ID: id, Hostname: hostname, Username: "u-" + id,
			OsType: "windows", Cpu: "amd64", LocalIP: ip, Remark: remark, SleepTime: "300",
		}, st)
		if !online {
			led.clearSession(id, st.id)
			led.markOffline(id)
		}
	}
	add("h1", "finance-pc", "10.0.0.1", "财务部", true, now)
	add("h2", "hr-pc", "10.0.0.2", "", true, now.Add(-2*time.Minute))
	add("h3", "ops-pc", "10.0.0.3", "运维 100%_done", false, now.Add(-3*time.Minute))
	svc := &service{led: led}

	// 缺省 limit=20；排序为最近心跳倒序（h1 → h2 → h3）。
	rsp, err := svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rsp.GetHosts()) != 3 || rsp.GetTotal() != 3 || rsp.GetAll() != 3 || rsp.GetOnline() != 2 || rsp.GetOffline() != 1 {
		t.Fatalf("缺省分页统计不符：%+v", rsp)
	}
	if rsp.GetHosts()[0].GetId() != "h1" || rsp.GetHosts()[2].GetId() != "h3" {
		t.Fatalf("排序不符：%s..%s", rsp.GetHosts()[0].GetId(), rsp.GetHosts()[2].GetId())
	}

	// 关键字大小写不敏感，命中主机名。
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Keyword: "FINANCE"})
	if rsp.GetTotal() != 1 || rsp.GetHosts()[0].GetId() != "h1" {
		t.Fatalf("关键字过滤不符：%+v", rsp)
	}
	// % 与 _ 按字面匹配：当 SQL 通配时会命中「运维 100%_done」，字面匹配同样命中；
	// 用只可能是通配的写法验证「不做通配」。
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Keyword: "100%_done"})
	if rsp.GetTotal() != 1 || rsp.GetHosts()[0].GetId() != "h3" {
		t.Fatalf("字面匹配不符：%+v", rsp)
	}
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Keyword: "%"})
	if rsp.GetTotal() != 1 {
		t.Fatalf("%% 只应字面命中含 %% 的主机：%+v", rsp)
	}
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Keyword: "finance%"})
	if rsp.GetTotal() != 0 {
		t.Fatalf("尾随 %% 不应被当通配符：%+v", rsp)
	}

	// 状态过滤：total 是关键字+状态命中数，all 仍是关键字命中数。
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Status: "online"})
	if rsp.GetTotal() != 2 || rsp.GetAll() != 3 || rsp.GetOnline() != 2 || rsp.GetOffline() != 1 {
		t.Fatalf("状态过滤统计不符：total=%d all=%d online=%d offline=%d",
			rsp.GetTotal(), rsp.GetAll(), rsp.GetOnline(), rsp.GetOffline())
	}
	if len(rsp.GetHosts()) != 2 {
		t.Fatalf("状态过滤返回条数不符：%d", len(rsp.GetHosts()))
	}
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Status: "unknown"})
	if rsp.GetTotal() != 3 {
		t.Fatalf("未知状态不应过滤：%d", rsp.GetTotal())
	}

	// limit/offset 夹取：limit>200 按 200，offset<0 按 0，offset 越界返回空页。
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Limit: 1, Offset: 1})
	if len(rsp.GetHosts()) != 1 || rsp.GetHosts()[0].GetId() != "h2" {
		t.Fatalf("分页切片不符：%+v", rsp.GetHosts())
	}
	rsp, _ = svc.ListHostsPaged(context.Background(), &pb.ListHostsReq{Limit: 500, Offset: -3})
	if len(rsp.GetHosts()) != 3 {
		t.Fatalf("越界 limit/offset 应当夹取：%d", len(rsp.GetHosts()))
	}
}

// TestTaskResultContentIsRawContent 是「目录回显超时」的回归测试。
//
// master 把 TaskResult.content 存成任务摘要，前端按「content 等于用户请求的路径」
// 判断本次列目录任务是否已回显。content 一旦带上类型码前缀（"0xA4 C:\Windows"），
// 前端就永远匹配不上，只能一直等到自己的等待预算用尽，界面显示
// 「目录回显超时（休眠间隔 Ns，已等待约 Ms）」。因此 content 必须是**脱敏后的
// 内容原文**，类型码只走 TaskResult.type。
func TestTaskResultContentIsRawContent(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	path := `C:\Windows\System32`
	ack, err := svc.SendCommand(ctx, &pb.SendCommandReq{
		HostId: "h1", Type: "0xA4", Content: path, Operator: "admin",
	})
	if err != nil || !ack.GetOk() {
		t.Fatalf("入队失败：%+v %v", ack, err)
	}
	items, err := svc.GetTaskResults(ctx, &pb.TaskQueryReq{HostId: "h1", TaskId: ack.GetTaskId()})
	if err != nil || len(items.GetResults()) != 1 {
		t.Fatalf("查询失败：%+v %v", items, err)
	}
	got := items.GetResults()[0]
	if got.GetType() != "0xA4" {
		t.Fatalf("type 不符：%q", got.GetType())
	}
	if got.GetContent() != path {
		t.Fatalf("content 必须是内容原文（供 master 与请求路径比对），实际 %q", got.GetContent())
	}
	if strings.HasPrefix(got.GetContent(), got.GetType()) {
		t.Fatalf("content 不得带类型码前缀：%q", got.GetContent())
	}

	// 脱敏任务同样不带前缀，但凭据段被替换。
	const cred = "0123456789abcdef0123456789abcdef"
	ack2, _ := svc.SendCommand(ctx, &pb.SendCommandReq{
		HostId: "h1", Type: "0xA8", Content: "1.2.3.4:27003|" + cred + "|bof|go|QUJD",
	})
	items2, _ := svc.GetTaskResults(ctx, &pb.TaskQueryReq{HostId: "h1", TaskId: ack2.GetTaskId()})
	content2 := items2.GetResults()[0].GetContent()
	if strings.Contains(content2, cred) || !strings.Contains(content2, "***") {
		t.Fatalf("0xA8 content 脱敏不符：%q", content2)
	}
	if strings.HasPrefix(content2, "0xA8") {
		t.Fatalf("0xA8 content 不得带类型码前缀：%q", content2)
	}
}
