package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"xuantong/tcpproto"
)

// onlineHost 在台账里放一台「在线」主机（会话刚活跃过），返回其 id。
func onlineHost(t *testing.T, led *ledger, id string) *session {
	t.Helper()
	now := time.Now()
	st := &session{id: "sess-" + id, remote: "10.0.0.9", since: now, lastSeen: now, sleepSeconds: 5}
	led.upsertHost(tcpproto.HostInfo{
		BeaconID: id, ID: id, Hostname: "win7-" + id, Username: "admin",
		OsType: "windows", Cpu: "amd64", LocalIP: "10.0.0.9", SleepTime: "5",
		Caps: "proc_list_v2",
	}, st)
	// 与接入循环同序：登记主机 → 绑定会话（并把未回结果的任务重置为未送达）。
	led.bindSession(id, st)
	return st
}

// TestEnqueueTokensStrictlyIncreasing 守护 (host_id, token) 结果回写的前提：
// 令牌必须严格递增且互不相同（Windows 时钟粒度粗时纳秒会撞车）。
func TestEnqueueTokensStrictlyIncreasing(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	const n = 16
	for i := 0; i < n; i++ {
		if _, err := led.enqueue("h1", "0xA1", []byte("id"), "tester"); err != nil {
			t.Fatalf("第 %d 条入队失败：%v", i, err)
		}
	}
	led.mu.Lock()
	tasks := led.hosts["h1"].tasks
	led.mu.Unlock()
	if len(tasks) != n {
		t.Fatalf("任务条数不符：期望 %d，实际 %d", n, len(tasks))
	}
	seen := make(map[int64]bool, n)
	for i, task := range tasks {
		if task.token == 0 {
			t.Fatalf("第 %d 条令牌为 0", i)
		}
		if seen[task.token] {
			t.Fatalf("第 %d 条令牌重复：%d", i, task.token)
		}
		seen[task.token] = true
		if i > 0 && task.token <= tasks[i-1].token {
			t.Fatalf("令牌未严格递增：第 %d 条 %d <= 第 %d 条 %d", i, task.token, i-1, tasks[i-1].token)
		}
	}
}

// TestEnqueueRejectsOfflineHost 校验「主机离线 → 业务失败」而不是假装入队。
func TestEnqueueRejectsOfflineHost(t *testing.T) {
	led := newLedger()
	led.upsertHost(tcpproto.HostInfo{BeaconID: "h-off", ID: "h-off"}, nil)
	if _, err := led.enqueue("h-off", "0xA1", []byte("id"), "t"); err == nil || !strings.Contains(err.Error(), "离线") {
		t.Fatalf("离线主机入队应当失败，实际：%v", err)
	}
	if _, err := led.enqueue("nope", "0xA1", nil, "t"); err == nil {
		t.Fatal("不存在的主机入队应当失败")
	}
}

// TestEnqueueQueueLimit 校验单主机队列上限。
func TestEnqueueQueueLimit(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	for i := 0; i < maxQueuePerHost; i++ {
		if _, err := led.enqueue("h1", "0xA1", []byte("x"), "t"); err != nil {
			t.Fatalf("第 %d 条应当入队成功：%v", i, err)
		}
	}
	if _, err := led.enqueue("h1", "0xA1", []byte("x"), "t"); err == nil || !strings.Contains(err.Error(), "队列已满") {
		t.Fatalf("队列满应当返回可读失败，实际：%v", err)
	}
	// 取走一条但未回结果，仍算占用队列。
	if task := led.takeTask("h1"); task == nil {
		t.Fatal("应当取到一条任务")
	}
	if _, err := led.enqueue("h1", "0xA1", []byte("x"), "t"); err == nil {
		t.Fatal("未回结果的任务仍应占用队列名额")
	}
}

// TestTaskDeliveryIsAtLeastOnce 校验连接断开后未回结果的任务会被重新派发。
func TestTaskDeliveryIsAtLeastOnce(t *testing.T) {
	led := newLedger()
	st := onlineHost(t, led, "h1")
	id, err := led.enqueue("h1", "0xA1", []byte("whoami"), "tester")
	if err != nil {
		t.Fatal(err)
	}
	task := led.takeTask("h1")
	if task == nil || task.ID != id {
		t.Fatalf("首次派发失败：%+v", task)
	}
	if again := led.takeTask("h1"); again != nil {
		t.Fatal("同一任务不应在同一条连接上重复派发")
	}
	// 新会话顶掉旧会话：未回结果的任务重新可派发。
	newSess := &session{id: "sess2", remote: "10.0.0.9", since: time.Now(), lastSeen: time.Now(), sleepSeconds: 5}
	led.bindSession("h1", newSess)
	_ = st
	again := led.takeTask("h1")
	if again == nil || again.ID != id {
		t.Fatalf("重连后应当重新派发未回结果的任务：%+v", again)
	}
	// 回写结果后不再派发。
	code := led.writeResult("h1", tcpproto.Result{TaskID: id, Token: task.Token, Status: tcpproto.StatusOK, Output: []byte("admin\n")})
	if code != resultAccepted {
		t.Fatalf("结果回写失败：code=%d", code)
	}
	if again := led.takeTask("h1"); again != nil {
		t.Fatal("已回结果的任务不应再次派发")
	}
}

// TestWriteResultRejectsWrongToken 校令牌不匹配的结果不会串写到别的任务上。
func TestWriteResultRejectsWrongToken(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	id1, _ := led.enqueue("h1", "0xA1", []byte("a"), "t")
	if _, err := led.enqueue("h1", "0xA1", []byte("b"), "t"); err != nil {
		t.Fatal(err)
	}
	t1 := led.takeTask("h1")
	if code := led.writeResult("h1", tcpproto.Result{TaskID: id1, Token: t1.Token + 12345, Output: []byte("x")}); code != resultTokenMismatch {
		t.Fatalf("错令牌应当被拒绝：code=%d", code)
	}
	items, _ := led.results(taskQuery{hostID: "h1", taskID: id1})
	if len(items) != 1 || items[0].Result != "执行中：后门已取走任务，等待结果回写" {
		t.Fatalf("错令牌不应写入结果：%+v", items)
	}
	if code := led.writeResult("ghost", tcpproto.Result{Token: 1}); code != resultHostUnknown {
		t.Fatalf("未知主机应当返回对应码：code=%d", code)
	}
}

// TestTaskSummaryRedactsCredentials 校验摘要脱敏且原文不落摘要。
func TestTaskSummaryRedactsCredentials(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	const cred = "0123456789abcdef0123456789abcdef"
	content := "10.0.0.1:8000|" + cred + "|bof|go|QUJD"
	id, err := led.enqueue("h1", "0xA8", []byte(content), "tester")
	if err != nil {
		t.Fatal(err)
	}
	led.mu.Lock()
	task := led.hosts["h1"].tasks[0]
	led.mu.Unlock()
	if string(task.content) != content {
		t.Fatalf("存储的任务内容必须逐字节保持：%q", task.content)
	}
	if strings.Contains(task.summary, cred) {
		t.Fatalf("摘要里出现了凭据：%q", task.summary)
	}
	if !strings.Contains(task.summary, "***") {
		t.Fatalf("摘要应当标记脱敏段：%q", task.summary)
	}
	items, _ := led.results(taskQuery{hostID: "h1", taskID: id})
	if len(items) != 1 || strings.Contains(items[0].Content, cred) {
		t.Fatalf("GetTaskResults 的 content 必须是脱敏摘要：%+v", items)
	}
}

// TestResultsFilterAndOrder 校验过滤与排序（时间倒序、同秒按 id 倒序）。
func TestResultsFilterAndOrder(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	for i := 0; i < 5; i++ {
		if _, err := led.enqueue("h1", "0xA1", []byte("x"), "t"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := led.enqueue("h1", "0xA2", nil, "t"); err != nil {
		t.Fatal(err)
	}
	all, _ := led.results(taskQuery{hostID: "h1"})
	if len(all) != 6 {
		t.Fatalf("应返回 6 条：%d", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].Time < all[i].Time {
			t.Fatal("结果未按时间倒序")
		}
		if all[i-1].Time == all[i].Time && all[i-1].Id < all[i].Id {
			t.Fatal("同秒未按 id 倒序")
		}
	}
	onlyA2, _ := led.results(taskQuery{hostID: "h1", typ: "0xA2"})
	if len(onlyA2) != 1 || onlyA2[0].Type != "0xA2" {
		t.Fatalf("按类型过滤不符：%+v", onlyA2)
	}
	byID, _ := led.results(taskQuery{hostID: "h1", taskID: all[2].Id})
	if len(byID) != 1 || byID[0].Id != all[2].Id {
		t.Fatalf("按任务 id 过滤不符：%+v", byID)
	}
	now := time.Now().Unix()
	future, _ := led.results(taskQuery{hostID: "h1", timeFrom: now + 60})
	if len(future) != 0 {
		t.Fatalf("时间下界应当过滤掉全部：%d", len(future))
	}
	if _, ok := led.results(taskQuery{hostID: "ghost"}); ok {
		t.Fatal("未知主机应返回 found=false")
	}
}

// TestOnlineWindow 校验在线判定窗口 max(3×sleep, 60s) 与会话断开后的离线。
func TestOnlineWindow(t *testing.T) {
	led := newLedger()
	st := onlineHost(t, led, "h1")
	now := time.Now()
	if !st.online(now) {
		t.Fatal("刚活跃的会话应当在线")
	}
	st.lastSeen = now.Add(-59 * time.Second)
	if !st.online(now) {
		t.Fatal("sleep=5 时 59 秒仍在 60 秒窗口内")
	}
	st.lastSeen = now.Add(-61 * time.Second)
	if st.online(now) {
		t.Fatal("超过窗口应当判离线")
	}
	// sleep=300 → 窗口 900 秒。
	st.sleepSeconds = 300
	st.lastSeen = now.Add(-700 * time.Second)
	if !st.online(now) {
		t.Fatal("sleep=300 时 700 秒仍在窗口内")
	}
	st.lastSeen = now.Add(-901 * time.Second)
	if st.online(now) {
		t.Fatal("超过 3×sleep 应当判离线")
	}

	// 断开连接后 GetHostInfo 立刻反映 offline。
	onlineHost(t, led, "h2")
	led.clearSession("h2", "sess-h2")
	led.markOffline("h2")
	info, ok := led.getHost("h2")
	if !ok || info.GetOnline() {
		t.Fatalf("会话断开后应当离线：%+v", info)
	}
}

// TestHostInfoMergeKeepsRemark 校验后门重复上线不会冲掉操作员备注。
func TestHostInfoMergeKeepsRemark(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	if !led.setRemark("h1", "财务部-测试机") {
		t.Fatal("设置备失败")
	}
	// 后门重连并上报空备注。
	onlineHost(t, led, "h1")
	info, _ := led.getHost("h1")
	if info.GetRemark() != "财务部-测试机" {
		t.Fatalf("备注被后门上报覆盖：%q", info.GetRemark())
	}
	if info.GetId() != "h1" || info.GetHostname() != "win7-h1" {
		t.Fatalf("主机字段未更新：%+v", info)
	}
}

// TestDirCache 校验 0xA4 目录清单缓存与「无缓存不伪造空目录」。
func TestDirCache(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	if _, ok := led.getDir("h1", "/tmp"); ok {
		t.Fatal("没有缓存时不应返回成功")
	}
	payload, err := tcpproto.EncodeDir(tcpproto.DirListing{
		Path:    "/tmp",
		Entries: [][]string{{"a.txt", "12", "file", "1730000000"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	led.cacheDir("h1", payload)
	content, ok := led.getDir("h1", "/tmp")
	if !ok || !strings.Contains(content, "a.txt") || !strings.HasPrefix(content, "[[") {
		t.Fatalf("目录缓存内容不符：%q ok=%v", content, ok)
	}
}

// TestProcessCache 校验 0xA2 快照落到 HostInfoMsg。
func TestProcessCache(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	snapshot := []byte(`{"version":2,"entries":[]}`)
	led.cacheProcess("h1", snapshot)
	info, _ := led.getHost("h1")
	if info.GetProcessJson() != string(snapshot) {
		t.Fatalf("进程快照未缓存：%q", info.GetProcessJson())
	}
	if info.GetProcessAt() == 0 {
		t.Fatal("process_at 应当被写入")
	}
}

// TestStats 校验计数口径（在线主机、待执行任务、会话数）。
func TestStats(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	onlineHost(t, led, "h2")
	led.clearSession("h2", "sess-h2")
	if _, err := led.enqueue("h1", "0xA1", []byte("x"), "t"); err != nil {
		t.Fatal(err)
	}
	hosts, tasks := led.stats()
	if hosts != 1 || tasks != 1 {
		t.Fatalf("计数不符：hosts=%d tasks=%d", hosts, tasks)
	}
}

// TestKickUnknownHost 校验 kick 的错误语义。
func TestKickUnknownHost(t *testing.T) {
	led := newLedger()
	if _, err := led.kick("ghost"); err == nil {
		t.Fatal("对不存在的主机 kick 应当报错")
	}
}

// TestProcessSnapshotIsCapped 守住进程快照的内存上限。
//
// 回归背景：这台节点的 0xA2 v2 快照此前不设上限，每次结果回写整份覆盖。
// 一台进程多的大主机就能让节点内存随心跳单调增长（平台内置实现因此写出过
// 300 MB 量级的日志）。这条测试用一份超限快照确认：缓存被裁到上限以内、
// 仍然**是合法 JSON**、且裁掉的条数被如实标注。
func TestProcessSnapshotIsCapped(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")

	// 造一份远超上限的快照：每条 64 字节 × 条目数，确保超过 1 MiB。
	const entries = 40000
	var b strings.Builder
	b.WriteString(`{"version":2,"generated_at":1,"total":`)
	b.WriteString(strconv.Itoa(entries))
	b.WriteString(`,"entries":[`)
	for i := 0; i < entries; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"pid":`)
		b.WriteString(strconv.Itoa(i))
		b.WriteString(`,"ppid":0,"name":"proc-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx","user":"","arch":"","session":0,"path":""}`)
	}
	b.WriteString(`]}`)
	snapshot := []byte(b.String())
	if len(snapshot) <= maxProcessSnapshotBytes {
		t.Fatalf("测试样本应超过上限：%d <= %d", len(snapshot), maxProcessSnapshotBytes)
	}

	led.cacheProcess("h1", snapshot)
	info, _ := led.getHost("h1")
	got := info.GetProcessJson()

	if len(got) > maxProcessSnapshotBytes+1024 {
		t.Fatalf("快照仍超限：%d > %d", len(got), maxProcessSnapshotBytes)
	}
	var doc struct {
		Total     int               `json:"total"`
		Entries   []json.RawMessage `json:"entries"`
		Truncated int               `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatalf("裁剪后的快照必须是合法 JSON（否则 master 解析会报错）：%v", err)
	}
	if len(doc.Entries) == 0 {
		t.Fatal("裁剪后不应一条都不剩")
	}
	if doc.Total != entries {
		t.Fatalf("total 应保留原始值 %d，实得 %d", entries, doc.Total)
	}
	if doc.Truncated == 0 {
		t.Fatal("被裁掉的条数应如实标注")
	}
	if len(doc.Entries)+doc.Truncated != entries {
		t.Fatalf("保留 %d + 裁掉 %d 应等于总数 %d", len(doc.Entries), doc.Truncated, entries)
	}
}

// TestProcessSnapshotUnderLimitUntouched 校验未超限的快照原样保留。
//
// 上限是兜底，不是常态：正常大小的快照必须逐字节不变，否则每条进程列表
// 都会被重新序列化一遍（形状漂移的风险远大于收益）。
func TestProcessSnapshotUnderLimitUntouched(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	snapshot := []byte(`{"version":2,"generated_at":7,"total":2,"entries":[{"pid":1},{"pid":2}]}`)
	led.cacheProcess("h1", snapshot)
	info, _ := led.getHost("h1")
	if info.GetProcessJson() != string(snapshot) {
		t.Fatalf("未超限的快照不应被改写：%q", info.GetProcessJson())
	}
}

// TestDirCacheIsCapped 守住每台主机目录缓存的总量上限。
//
// 目录缓存按路径累积（每访问一个目录存一条），只有单条大小限制挡不住
// 「浏览了几千个目录」这种用法。上限触发时必须淘汰而不是无限增长。
func TestDirCacheIsCapped(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")

	// 每条目 200 字节左右；制造足够多的路径撑爆每主机上限。
	big := strings.Repeat("x", 200)
	for i := 0; i < 30000; i++ {
		payload, err := tcpproto.EncodeDir(tcpproto.DirListing{
			Path:    "/p" + strconv.Itoa(i),
			Entries: [][]string{{big, "1", "file", "0"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		led.cacheDir("h1", payload)
	}
	led.mu.Lock()
	hs := led.hosts["h1"]
	bytes, n := hs.dirCacheBytes, len(hs.dirCache)
	led.mu.Unlock()

	if bytes > maxDirCacheBytes {
		t.Fatalf("目录缓存仍超限：%d > %d", bytes, maxDirCacheBytes)
	}
	if n == 0 {
		t.Fatal("不应把目录缓存清空到一条不剩")
	}
	// 记账必须与实际内容一致，否则淘汰循环会算错。
	led.mu.Lock()
	actual := 0
	for _, v := range hs.dirCache {
		actual += len(v)
	}
	led.mu.Unlock()
	if actual != bytes {
		t.Fatalf("dirCacheBytes 记账不准：记录 %d，实际 %d", bytes, actual)
	}
}

// TestDirCacheOversizeEntryRejected 校验单条超限的清单不进缓存。
//
// 存一份被截断的清单会让前端渲染出**少列文件**的错误目录——比「缓存未命中、
// 让前端重新拉」危险得多。因此超限的单条必须整体拒绝。
func TestDirCacheOversizeEntryRejected(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	huge := strings.Repeat("y", maxDirCacheBytes+1024)
	payload, err := tcpproto.EncodeDir(tcpproto.DirListing{
		Path:    "/huge",
		Entries: [][]string{{huge, "1", "file", "0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	led.cacheDir("h1", payload)
	if _, ok := led.getDir("h1", "/huge"); ok {
		t.Fatal("超限的单条目录清单不应进入缓存")
	}
	led.mu.Lock()
	bytes := led.hosts["h1"].dirCacheBytes
	led.mu.Unlock()
	if bytes != 0 {
		t.Fatalf("被拒绝的清单不应计入缓存字节：%d", bytes)
	}
}

// TestAliveTimeRefreshesOnHeartbeat 守护主机台账的 alive_time 口径。
//
// 平台内置监听器每次 alive 都把它刷成当前 Unix 秒（httplisten/v2.go:330），
// 控制台主机列表的「最后心跳」与排序都直接读它。此前的实现只在首次上线写一次
// firstSeen，结果是：主机跑得越久，「最后心跳」越旧；离线后也无法反映真实的
// 下线时刻。
func TestAliveTimeRefreshesOnHeartbeat(t *testing.T) {
	led := newLedger()
	st := onlineHost(t, led, "h1")

	first, ok := led.getHost("h1")
	if !ok {
		t.Fatal("主机未登记")
	}
	if first.GetAliveTime() == 0 {
		t.Fatal("上线时必须写入 alive_time（0 会被前端判成离线）")
	}
	if d := time.Now().Unix() - first.GetAliveTime(); d < 0 || d > 5 {
		t.Fatalf("alive_time 应当是当前时间：alive=%d now=%d", first.GetAliveTime(), time.Now().Unix())
	}

	// Unix 秒级的刷新，跨一秒才能稳定观察到。
	time.Sleep(1100 * time.Millisecond)
	if !led.touch("h1", st.id, 30) {
		t.Fatal("在线会话的 touch 应当成功")
	}
	second, _ := led.getHost("h1")
	if second.GetAliveTime() <= first.GetAliveTime() {
		t.Fatalf("心跳后 alive_time 必须刷新：old=%d new=%d", first.GetAliveTime(), second.GetAliveTime())
	}
	if second.GetSleepTime() != "30" {
		t.Fatalf("sleep_time 应当跟着心跳上报的间隔更新：%q", second.GetSleepTime())
	}

	// 离线后保留「最后一次心跳」，不清零、不回退到首次上线时间。
	led.clearSession("h1", st.id)
	led.markOffline("h1")
	offline, _ := led.getHost("h1")
	if offline.GetAliveTime() != second.GetAliveTime() {
		t.Fatalf("离线后应当保留最后一次心跳：want=%d got=%d", second.GetAliveTime(), offline.GetAliveTime())
	}
	if offline.GetOnline() {
		t.Fatal("会话断开后主机应判为离线")
	}

	// 重新上线（新的会话）要再刷新 alive_time。
	time.Sleep(1100 * time.Millisecond)
	st2 := &session{id: "sess-h1-2", remote: "10.0.0.9", since: time.Now(), lastSeen: time.Now(), sleepSeconds: 5}
	led.upsertHost(tcpproto.HostInfo{BeaconID: "h1", ID: "h1", Hostname: "win7-h1", SleepTime: "5"}, st2)
	led.bindSession("h1", st2)
	again, _ := led.getHost("h1")
	if again.GetAliveTime() <= offline.GetAliveTime() {
		t.Fatalf("重新上线应当刷新 alive_time：old=%d new=%d", offline.GetAliveTime(), again.GetAliveTime())
	}
	// 首次上线时间不被重新上线覆盖（内部字段仍然保留最早的记录）。
	led.mu.Lock()
	firstSeen := led.hosts["h1"].firstSeen
	led.mu.Unlock()
	if firstSeen.After(time.Now()) || firstSeen.IsZero() {
		t.Fatalf("firstSeen 应当保留首次上线时间：%v", firstSeen)
	}
}
