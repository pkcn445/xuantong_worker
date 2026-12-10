package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	pb "xuantong/sdk/proto"
)

// service 实现 listenerworker.Service（9 个必需方法），并额外实现三个可选接口
// （PagedLister / ConsoleProvider / HostCommandProvider，见 extras.go）。
//
// 一条纪律贯穿本文件：**业务失败一律 ok=false + message，gRPC error 恒为 nil**。
// 用 codes.Unavailable / Internal 表达「主机不存在」会被 master 判为节点故障并写
// 台账离线原因，把活节点标成死的。
type service struct {
	led *ledger
	// sdkConfigPath 是 listener_sdk.json 的路径（ModConfig 回写 public_addr 用）。
	sdkConfigPath string
	// ingress 是数据面接入服务（控制台 sessions/kick 会用到）。
	ingress *ingressServer
	// lateral 是横向链路台账与 per-link 密钥派生（未启用横向时为 nil）。
	lateral *lateralLedger
	// relay 是横向中继端点（未启用横向时为 nil）。
	relay *lateralRelay
	// builder 是载荷编译器：横向叶子载荷与 payload 下载服务共用同一套编译配置。
	builder *payloadBuilder
	// stager 是控制台命令 payload 的下载服务（CS Scripted Web Delivery 风格）。
	stager *stagerService
	// publicHost 是节点对外可达地址的主机部分（0xB6 的中继地址用）。
	publicHost string
}

// ListHosts 返回本节点全部主机（在线 + 离线历史）。
func (s *service) ListHosts(context.Context, *pb.Empty) (*pb.HostList, error) {
	hosts := s.led.listHosts()
	s.fillLateral(hosts)
	return &pb.HostList{Hosts: hosts}, nil
}

// fillLateral 给主机补上横向链路元数据。
//
// parent / root / depth 由本节点按本地台账算出——**绝不采信后门自报**（规范
// §15.2 第 3 条）。直连主机没有横向元数据，字段留空。
func (s *service) fillLateral(hosts []*pb.HostInfoMsg) {
	if s.lateral == nil {
		return
	}
	for _, h := range hosts {
		h.Lateral = s.lateral.hostLateral(h.GetId())
	}
}

// GetHostInfo 返回单主机详情；不存在时返回空消息（由调用方判空），
// 不用节点故障表达业务上的「没有这台主机」。
func (s *service) GetHostInfo(_ context.Context, req *pb.HostIdReq) (*pb.HostInfoMsg, error) {
	info, ok := s.led.getHost(strings.TrimSpace(req.GetHostId()))
	if !ok {
		return nil, nil
	}
	s.fillLateral([]*pb.HostInfoMsg{info})
	return info, nil
}

// RemoveHost 移除主机记录。不存在时幂等返回成功（规范允许两种表达，这里选幂等，
// 让重复点击删除不产生噪音）。
func (s *service) RemoveHost(_ context.Context, req *pb.HostIdReq) (*pb.Ack, error) {
	hostID := strings.TrimSpace(req.GetHostId())
	if hostID == "" {
		return &pb.Ack{Ok: false, Message: "主机标识不能为空"}, nil
	}
	if s.led.removeHost(hostID) {
		return &pb.Ack{Ok: true}, nil
	}
	return &pb.Ack{Ok: true, Message: "主机不存在（已幂等处理）"}, nil
}

// SetHostRemark 修改备注；空串表示清空。
func (s *service) SetHostRemark(_ context.Context, req *pb.SetHostRemarkReq) (*pb.Ack, error) {
	hostID := strings.TrimSpace(req.GetHostId())
	if hostID == "" {
		return &pb.Ack{Ok: false, Message: "主机标识不能为空"}, nil
	}
	remark := strings.TrimSpace(req.GetRemark())
	if !s.led.setRemark(hostID, remark) {
		return &pb.Ack{Ok: false, Message: "主机不存在"}, nil
	}
	return &pb.Ack{Ok: true}, nil
}

// SendCommand 是核心：校验主机存在 → 把 content **原样**入队 → 返回稳定 task_id。
//
// 不解析 content、不按类型白名单拒收（0xA8 的凭据段由后门消费，监听器只搬运）、
// 不把 ok=true 解释成「后门已执行」。摘要走脱敏，凭据段不回显。
func (s *service) SendCommand(_ context.Context, req *pb.SendCommandReq) (*pb.Ack, error) {
	hostID := strings.TrimSpace(req.GetHostId())
	if hostID == "" {
		return &pb.Ack{Ok: false, Message: "主机标识不能为空"}, nil
	}
	typ := strings.TrimSpace(req.GetType())
	if typ == "" {
		return &pb.Ack{Ok: false, Message: "任务类型不能为空"}, nil
	}
	taskID, err := s.led.enqueue(hostID, typ, []byte(req.GetContent()), req.GetOperator())
	if err != nil {
		return &pb.Ack{Ok: false, Message: err.Error()}, nil
	}
	return &pb.Ack{Ok: true, TaskId: taskID}, nil
}

// GetTaskResults 按条件返回任务结果：时间倒序、同秒按 id 倒序。
func (s *service) GetTaskResults(_ context.Context, req *pb.TaskQueryReq) (*pb.TaskResultList, error) {
	hostID := strings.TrimSpace(req.GetHostId())
	if hostID == "" {
		return &pb.TaskResultList{}, nil
	}
	items, ok := s.led.results(taskQuery{
		hostID:   hostID,
		taskID:   strings.TrimSpace(req.GetTaskId()),
		typ:      strings.TrimSpace(req.GetType()),
		timeFrom: req.GetTimeFrom(),
		timeTo:   req.GetTimeTo(),
	})
	if !ok {
		return &pb.TaskResultList{}, nil
	}
	offset := req.GetOffset()
	if offset < 0 {
		offset = 0
	}
	if offset > 0 {
		if int(offset) >= len(items) {
			items = nil
		} else {
			items = items[offset:]
		}
	}
	if limit := req.GetLimit(); limit > 0 && int(limit) < len(items) {
		items = items[:limit]
	}
	return &pb.TaskResultList{Results: items}, nil
}

// ClearTaskResults 清空某台主机的任务记录。
func (s *service) ClearTaskResults(_ context.Context, req *pb.HostIdReq) (*pb.Ack, error) {
	hostID := strings.TrimSpace(req.GetHostId())
	if hostID == "" {
		return &pb.Ack{Ok: false, Message: "主机标识不能为空"}, nil
	}
	if !s.led.clearResults(hostID) {
		return &pb.Ack{Ok: false, Message: "主机不存在"}, nil
	}
	return &pb.Ack{Ok: true}, nil
}

// GetFileDir 读取目录缓存（0xA4 结果）。缓存不存在返回业务失败，不伪造空目录。
func (s *service) GetFileDir(_ context.Context, req *pb.HostDirReq) (*pb.HostDirRsp, error) {
	hostID := strings.TrimSpace(req.GetHostId())
	path := strings.TrimSpace(req.GetPath())
	if hostID == "" {
		return &pb.HostDirRsp{Ok: false, Path: path}, nil
	}
	if path == "" {
		return &pb.HostDirRsp{Ok: false, Path: path}, nil
	}
	content, ok := s.led.getDir(hostID, path)
	if !ok {
		return &pb.HostDirRsp{
			Ok: false, Path: path,
			Content: "",
		}, nil
	}
	return &pb.HostDirRsp{Ok: true, Path: path, Content: content}, nil
}

// ModConfig 修改后门回连地址：校验 host:port → 回写 listener_sdk.json → 生效。
//
// 只改 public_addr 一个键。生效方式：写盘后本进程内也更新（新生成的载荷立刻用新值），
// GetStatus 里的 meta_json 由 SDK 在启动时组装，因此 master 节点列表要看到新值需要
// 重启节点或重新探活——这一点在交付说明里注明。
func (s *service) ModConfig(_ context.Context, req *pb.ModConfigReq) (*pb.Ack, error) {
	addr := strings.TrimSpace(req.GetPublicAddr())
	if err := validateHostPort(addr); err != nil {
		return &pb.Ack{Ok: false, Message: err.Error()}, nil
	}
	if err := savePublicAddr(s.sdkConfigPath, addr); err != nil {
		return &pb.Ack{Ok: false, Message: err.Error()}, nil
	}
	return &pb.Ack{Ok: true}, nil
}

// validateHostPort 校验「host:port」形状（端口必须是 1-65535 的十进制数）。
func validateHostPort(addr string) error {
	if addr == "" {
		return fmt.Errorf("public_addr 不能为空")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("public_addr 必须是 host:port 形式：%v", err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("public_addr 的主机部分不能为空")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("public_addr 的端口非法：%q", port)
	}
	return nil
}

// ListHostsPaged 实现 PagedLister：节点侧完成关键字/状态过滤、统计与分页。
//
// 口径（spec/rpc/listenerworker.md §4.1）：
//   - limit<=0 取 20，上限 200 截断；offset<0 取 0；
//   - keyword 对 local_ip / remote_ip / hostname / username / remark 做大小写
//     不敏感的子串匹配（% 与 _ 按字面，不做通配）；
//   - status 取 online / offline，空或未知值不过滤；
//   - all / online / offline 是关键字过滤后的计数，total 是关键字 + 状态共同命中数；
//   - 排序与 ListHosts 一致（最近心跳倒序）。
func (s *service) ListHostsPaged(_ context.Context, req *pb.ListHostsReq) (*pb.ListHostsRsp, error) {
	limit := req.GetLimit()
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	offset := req.GetOffset()
	if offset < 0 {
		offset = 0
	}
	keyword := strings.ToLower(strings.TrimSpace(req.GetKeyword()))
	status := strings.ToLower(strings.TrimSpace(req.GetStatus()))

	all := s.led.listHosts()
	matched := make([]*pb.HostInfoMsg, 0, len(all))
	var online, offline int64
	for _, h := range all {
		if !hostMatchesKeyword(h, keyword) {
			continue
		}
		matched = append(matched, h)
		if h.GetOnline() {
			online++
		} else {
			offline++
		}
	}
	filtered := matched
	switch status {
	case "online":
		filtered = filterByOnline(matched, true)
	case "offline":
		filtered = filterByOnline(matched, false)
	}
	total := int64(len(filtered))
	if offset >= int64(len(filtered)) {
		filtered = nil
	} else {
		filtered = filtered[offset:]
	}
	if int64(len(filtered)) > limit {
		filtered = filtered[:limit]
	}
	s.fillLateral(filtered)
	return &pb.ListHostsRsp{
		Hosts:   filtered,
		Total:   total,
		All:     int64(len(matched)),
		Online:  online,
		Offline: offline,
	}, nil
}

// hostMatchesKeyword 对主机做大小写不敏感的子串匹配。
func hostMatchesKeyword(h *pb.HostInfoMsg, keyword string) bool {
	if keyword == "" {
		return true
	}
	fields := []string{
		h.GetLocalIp(), h.GetRemoteIp(), h.GetHostname(), h.GetUsername(), h.GetRemark(),
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), keyword) {
			return true
		}
	}
	return false
}

// filterByOnline 按在线状态过滤。
func filterByOnline(in []*pb.HostInfoMsg, online bool) []*pb.HostInfoMsg {
	out := make([]*pb.HostInfoMsg, 0, len(in))
	for _, h := range in {
		if h.GetOnline() == online {
			out = append(out, h)
		}
	}
	return out
}

// lateralService 在基础服务之上追加横向链路能力（4 个可选 RPC）与载荷生成
// （2 个可选 RPC）。
//
// 横向能力**按配置开关**：没启用时节点不实现这两个可选接口，master 侧按未实现
// 降级（回 UNIMPLEMENTED、不写离线原因），不会给操作员一个点了必然失败的入口。
// 启用了才把特征（lateral_v1 / builder_v1）与能力清单一起报上去。
type lateralService struct {
	*service
}

// stats 供 Options.Stats 使用：在线主机数与待执行任务数。
func (s *service) stats() (hosts int64, tasks int64) { return s.led.stats() }
