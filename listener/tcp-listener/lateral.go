package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"xuantong/sdk/lateral"
	pb "xuantong/sdk/proto"
	"xuantong/tcpproto"
)

// 横向链路（xt-lateral/v1）在监听器节点侧有四件事：
//
//  1. **台账**：每条链路一行（link_id / 父级 / 传输 / 方向 / 状态 / 深度…），
//     状态词表取 xuantong/sdk/lateral 的常量，不自造同义词——词表不一致会让
//     master 的拓扑视图无法归类。
//  2. **密钥**：link_key 与 relay_key 都由节点本地 node_secret 派生，
//     per-link、256 位，不跨链路共享、不落盘（每次按 link_id 现算）。
//  3. **中继端点**：一个独立 TCP 端口，父级后门拿 relay_key 连上来，节点
//     终止 xt-lateral/v1，把 stream 还原成连接交给既有 XTLP 会话处理
//     （见 lateralrelay.go）。
//  4. **主机归属**：叶子主机上线时按本地台账算出 lateral 元数据
//     （parent / root / depth / state），绝不采信后门自报。
//
// 台账只在本节点内存里，与本节点其它台账（主机、任务）一致：节点重启后由
// master 重新下发 0xB6 恢复。

// 横向链路的缺省值（规范 §8.4）。
const (
	// defaultLateralListen 是中继端点的缺省监听地址。
	defaultLateralListen = "0.0.0.0:27902"
	// defaultLateralMaxLinks 是链路数上限。
	defaultLateralMaxLinks = 64
	// defaultLateralMaxDepth 是链路树深度上限。
	defaultLateralMaxDepth = 4
	// defaultLateralMaxStreams 是单链路并发 stream 上限。
	defaultLateralMaxStreams = 32
	// defaultLateralPendingTTL 是 pending 链路的存活时限（秒）。
	defaultLateralPendingTTL = 3600
	// defaultLateralOfflineTTL 是 offline 链路的存活时限（秒）。
	defaultLateralOfflineTTL = 86400
	// defaultLateralRelayMaxStreams 是单链路并发代拨 stream 上限。
	defaultLateralRelayMaxStreams = 16
	// defaultLateralRelayMaxBytes 是单个代拨 stream 的双向累计字节上限。
	defaultLateralRelayMaxBytes = 1 << 30
)

// 派生密钥的域分离标签（规范 §8.3）。
const (
	// linkKeyLabel 用于派生 link_key（叶子与节点持有）。
	linkKeyLabel = "xt-lateral/v1/link-key"
	// relayKeyLabel 用于派生 relay_key（父级与节点持有）。
	relayKeyLabel = "xt-lateral/v1/relay-key"
)

// lateralLink 是一条横向链路的台账行。
//
// 任何字段都不含密钥：link_key 与 relay_key 按 link_id 现算，不进表。
type lateralLink struct {
	// linkID 是链路标识（32 位十六进制）。
	linkID string
	// parentHostID 是父级主机标识（直连主机，通常是出口后门）。
	parentHostID string
	// childHostID 是叶子主机标识（叶子接入后才有）。
	childHostID string
	// transport 是 tcp / smb。
	transport string
	// direction 是 bind / reverse。
	direction string
	// parentAddr 是父级侧地址（展示用，不含密钥）。
	parentAddr string
	// leafAddr 是叶子侧地址（展示用，不含密钥）。
	leafAddr string
	// technique 是投递技术（manual / psexec / ssh）。
	technique string
	// state 是链路状态，取 lateral 包的状态词表。
	state string
	// depth 是链路深度（根为 0，直接子级为 1）。
	depth int
	// remark 是操作员备注。
	remark string
	// lastError 是最近一次失败原因。
	lastError string
	// createdAt / updatedAt 是 Unix 毫秒时间戳。
	createdAt int64
	updatedAt int64
	// objectKey / filename / sha256 / sizeBytes 是叶子产物的元数据。
	objectKey string
	filename  string
	sha256    string
	sizeBytes int64
}

// lateralLedger 是链路台账与 per-link 密钥派生。
type lateralLedger struct {
	mu    sync.Mutex
	links map[string]*lateralLink
	// secret 是节点本地秘密（32 字节）：link_key / relay_key 的唯一来源。
	secret []byte
	// cfg 是横向链路的配置快照。
	cfg lateralConfig
}

// newLateralLedger 构造链路台账。
//
// secret 解析失败即启动失败：没有它就派生不出密钥，链路能力等于没有。
func newLateralLedger(cfg lateralConfig) (*lateralLedger, error) {
	secret, err := hex.DecodeString(strings.TrimSpace(cfg.NodeSecret))
	if err != nil || len(secret) != 32 {
		return nil, errors.New("横向链路的 node_secret 必须是 32 字节的十六进制")
	}
	return &lateralLedger{
		links:  make(map[string]*lateralLink),
		secret: secret,
		cfg:    cfg,
	}, nil
}

// deriveKey 按域分离标签派生 per-link 密钥。
//
// link_key  = HMAC-SHA256(node_secret, "xt-lateral/v1/link-key"  || link_id)
// relay_key = HMAC-SHA256(node_secret, "xt-lateral/v1/relay-key" || link_id)
func (l *lateralLedger) deriveKey(label, linkID string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(linkID))
	if err != nil || len(raw) != 16 {
		return "", errors.New("link_id 必须是 32 位十六进制")
	}
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(label))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// linkKey 派生链路的 link_key（叶子与节点持有）。
func (l *lateralLedger) linkKey(linkID string) (string, error) {
	return l.deriveKey(linkKeyLabel, linkID)
}

// relayKey 派生链路的 relay_key（父级与节点持有）。
//
// relay_key 会随 0xB6 下发给父级，因此**不能**落库、不能写日志、不能出现在
// 任何列表应答里。
func (l *lateralLedger) relayKey(linkID string) (string, error) {
	return l.deriveKey(relayKeyLabel, linkID)
}

// create 落一条新链路（pending）。
//
// 链路数超限时以业务失败拒绝，不驱逐已有链路。
func (l *lateralLedger) create(link *lateralLink) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.links[link.linkID]; ok {
		return fmt.Errorf("链路 %s 已存在", link.linkID)
	}
	if l.cfg.MaxLinks > 0 && len(l.links) >= l.cfg.MaxLinks {
		return fmt.Errorf("链路数已达上限（%d 条）", l.cfg.MaxLinks)
	}
	now := time.Now().UnixMilli()
	link.createdAt = now
	link.updatedAt = now
	if link.state == "" {
		link.state = lateral.StatePending
	}
	l.links[link.linkID] = link
	return nil
}

// get 取一条链路。
func (l *lateralLedger) get(linkID string) (*lateralLink, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	link, ok := l.links[linkID]
	return link, ok
}

// list 按父级与状态列举链路（创建时间倒序）。
//
// 返回的是**副本**：调用方拿到的结构里没有密钥，也不该能改台账。
func (l *lateralLedger) list(parentHostID, state string) []*lateralLink {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*lateralLink, 0, len(l.links))
	for _, link := range l.links {
		if parentHostID != "" && link.parentHostID != parentHostID {
			continue
		}
		if state != "" && link.state != state {
			continue
		}
		out = append(out, link.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].createdAt != out[j].createdAt {
			return out[i].createdAt > out[j].createdAt
		}
		return out[i].linkID < out[j].linkID
	})
	return out
}

// clone 复制一条链路记录（不含任何密钥）。
func (k *lateralLink) clone() *lateralLink {
	c := *k
	return &c
}

// setState 更新链路状态与最近错误。
func (l *lateralLedger) setState(linkID, state, lastError string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	link, ok := l.links[linkID]
	if !ok {
		return
	}
	link.state = state
	link.lastError = lastError
	link.updatedAt = time.Now().UnixMilli()
}

// setStateUnlessClosed 更新链路状态，但**不覆盖终态**。
//
// 撤销（closed）与断链（offline）会并发：撤销方把状态置成 closed 之后，
// 中继协程的收尾还可能写一次 offline。没有这道闸，被撤销的链路会因为状态
// 回退重新变成「可接入」——父级能重新接上，master 也能重新取到 0xB6。
func (l *lateralLedger) setStateUnlessClosed(linkID, state, lastError string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	link, ok := l.links[linkID]
	if !ok {
		return
	}
	switch link.state {
	case lateral.StateClosed, lateral.StateExpired, lateral.StateOrphaned:
		return
	}
	link.state = state
	link.lastError = lastError
	link.updatedAt = time.Now().UnixMilli()
}

// bindHost 把叶子主机绑定到链路。
//
// 绑定不一致（同一 beacon_id 出现在另一条链路上）时拒绝并留痕：一条主机只能
// 属于一条链路，否则拓扑会出现分叉。
func (l *lateralLedger) bindHost(linkID, beaconID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	link, ok := l.links[linkID]
	if !ok {
		return fmt.Errorf("链路 %s 不存在", linkID)
	}
	if link.childHostID != "" && link.childHostID != beaconID {
		return fmt.Errorf("链路 %s 已绑定主机 %s，不能改绑 %s", linkID, link.childHostID, beaconID)
	}
	for id, other := range l.links {
		if id != linkID && other.childHostID == beaconID {
			return fmt.Errorf("主机 %s 已绑定链路 %s", beaconID, id)
		}
	}
	link.childHostID = beaconID
	link.updatedAt = time.Now().UnixMilli()
	return nil
}

// count 返回链路条数。
func (l *lateralLedger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.links)
}

// remove 删除一条链路记录。
func (l *lateralLedger) remove(linkID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.links[linkID]; !ok {
		return false
	}
	delete(l.links, linkID)
	return true
}

// hostLateral 返回某台主机的横向元数据。
//
// parent / root / depth 全部由本节点按台账算出——**绝不采信后门自报**（规范
// §15.2 第 3 条）。直连主机返回 nil。
func (l *lateralLedger) hostLateral(beaconID string) *pb.LateralInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, link := range l.links {
		if link.childHostID == "" || link.childHostID != beaconID {
			continue
		}
		// 根是树根（出口后门）主机；父级自己也在链路里时，根往上再找一层。
		//
		// 台账按 link_id 索引，父级是**主机 id**——只能按 child_host_id 反查，
		// 拿 link_id 去查永远查不到（那样算出来的深度恒为 1）。
		root := link.parentHostID
		depth := 1
		for _, parent := range l.links {
			if parent.childHostID != "" && parent.childHostID == link.parentHostID && parent.parentHostID != "" {
				root = parent.parentHostID
				depth = parent.depth + 1
				break
			}
		}
		return &pb.LateralInfo{
			LinkId:       link.linkID,
			ParentHostId: link.parentHostID,
			RootHostId:   root,
			Depth:        int32(depth),
			Transport:    link.transport,
			Direction:    link.direction,
			ParentAddr:   link.parentAddr,
			State:        link.state,
		}
	}
	return nil
}

// orphanChildrenOf 把某条链路的后代标记为 orphaned。
//
// 父级被移除或链路被撤销时调用：后代主机**保留**（不静默删除主机行），但状态
// 变成 orphaned，让操作员看得出「这条主机挂在一条已经断掉的链路上」。
func (l *lateralLedger) orphanChildrenOf(linkID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, link := range l.links {
		if link.parentHostID == linkID && link.state != lateral.StateClosed && link.state != lateral.StateExpired {
			link.state = lateral.StateOrphaned
			link.lastError = "父级链路已结束"
			link.updatedAt = time.Now().UnixMilli()
		}
	}
}

// expireStale 按存活时限把超时链路置为 expired。
//
// pending 超时是「叶子一直没上线」；offline 超时是「叶子掉线太久」。两者都只
// 改状态，不删记录——记录是审计线索。
func (l *lateralLedger) expireStale() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().Unix()
	for _, link := range l.links {
		switch link.state {
		case lateral.StatePending:
			if l.cfg.PendingTTLSeconds > 0 && now-link.updatedAt/1000 > int64(l.cfg.PendingTTLSeconds) {
				link.state = lateral.StateExpired
				link.lastError = "超过待接入时限"
				link.updatedAt = time.Now().UnixMilli()
			}
		case lateral.StateOffline:
			if l.cfg.OfflineTTLSeconds > 0 && now-link.updatedAt/1000 > int64(l.cfg.OfflineTTLSeconds) {
				link.state = lateral.StateExpired
				link.lastError = "超过离线存活时限"
				link.updatedAt = time.Now().UnixMilli()
			}
		}
	}
}

// CreateLateralLink 创建一条横向链路并编译叶子载荷。
//
// 校验父级/参数 → 接收 master 生成的 link_id 并派生 per-link 密钥 → 编译叶子
// 载荷 → 经 push_grants 推文件节点 → 落 link（pending）→ 返回产物元数据与地址。
func (s *lateralService) CreateLateralLink(ctx context.Context, req *pb.CreateLateralLinkReq) (*pb.CreateLateralLinkRsp, error) {
	rsp := &pb.CreateLateralLinkRsp{}
	if !s.lateralEnabled() {
		rsp.Message = "本节点未启用横向链路"
		return rsp, nil
	}
	parentID := strings.TrimSpace(req.GetParentHostId())
	if parentID == "" {
		rsp.Message = "父级主机不能为空"
		return rsp, nil
	}
	parent, ok := s.led.getHost(parentID)
	if !ok {
		rsp.Message = "父级主机不存在：" + parentID
		return rsp, nil
	}
	if !parent.GetOnline() {
		rsp.Message = "父级主机当前离线：" + parentID
		return rsp, nil
	}
	if !hasCap(parent.GetCaps(), "lateral_parent_v1") {
		rsp.Message = "父级主机未声明 lateral_parent_v1，不能作为链路父级"
		return rsp, nil
	}
	// 深度限制：父级自己就是内网叶子时，它下面再挂一层就超深了。
	depth := 1
	if parentLateral := s.lateral.hostLateral(parentID); parentLateral != nil {
		depth = int(parentLateral.GetDepth()) + 1
		if s.lateral.cfg.MaxDepth > 0 && int(parentLateral.GetDepth()) >= s.lateral.cfg.MaxDepth {
			rsp.Message = fmt.Sprintf("父级已在链路深度 %d 上，超过深度上限 %d", parentLateral.GetDepth(), s.lateral.cfg.MaxDepth)
			return rsp, nil
		}
	}
	// 链路数上限：先查再编译——编译并推送之后才发现超限，产物已经落到文件节点了。
	if s.lateral.count() >= s.lateral.cfg.MaxLinks && s.lateral.cfg.MaxLinks > 0 {
		rsp.Message = fmt.Sprintf("链路数已达上限（%d 条）", s.lateral.cfg.MaxLinks)
		return rsp, nil
	}

	transport := strings.TrimSpace(req.GetTransport())
	direction := strings.TrimSpace(req.GetDirection())
	if transport != tcpproto.RelayTransportTCP {
		rsp.Message = "本节点只编译 TCP 叶子载荷，不支持传输：" + transport
		return rsp, nil
	}
	if direction != tcpproto.RelayDirectionBind && direction != tcpproto.RelayDirectionReverse {
		rsp.Message = "不支持的横向方向：" + direction
		return rsp, nil
	}
	port := int(req.GetPort())
	if port < 1 || port > 65535 {
		rsp.Message = "横向端口非法"
		return rsp, nil
	}
	target := strings.TrimSpace(req.GetTargetHost())
	if target == "" {
		rsp.Message = "目标主机不能为空"
		return rsp, nil
	}
	if strings.ContainsAny(target, "| \t\r\n") {
		rsp.Message = "目标主机含非法字符"
		return rsp, nil
	}
	// 投递技术：只支持 manual（操作员自行投放）。
	//
	// psexec / ssh 属自动投递（0xB8），本节点未实现——按 fail-closed 明确拒绝，
	// 不接受一个"看起来成功、实际没人投递"的链路。
	technique := strings.TrimSpace(req.GetTechnique())
	if technique != "" && technique != "manual" {
		rsp.Message = "本节点只支持 manual 投递，不支持：" + technique
		return rsp, nil
	}

	linkID := strings.TrimSpace(req.GetLinkId())
	if linkID == "" {
		// master 应当生成 link_id；它没给时本节点补一个（同一 link_id 重试
		// 不会产生第二把密钥的前提是 master 复用同一个 id）。
		generated, err := tcpproto.RandomHex(16)
		if err != nil {
			rsp.Message = "生成链路标识失败：" + err.Error()
			return rsp, nil
		}
		linkID = generated
	}
	if !isHexOfLength(linkID, 32) {
		rsp.Message = "link_id 必须是 32 位十六进制"
		return rsp, nil
	}
	// 同一 link_id 只能有一条链路：先查再编译——编译并推送之后才发现重复，
	// 文件节点上会多出一个没人用的产物。
	if _, exists := s.lateral.get(linkID); exists {
		rsp.Message = "链路已存在：" + linkID
		return rsp, nil
	}

	parentAddr, leafAddr, err := s.lateralAddresses(direction, target, port, parent)
	if err != nil {
		rsp.Message = err.Error()
		return rsp, nil
	}

	// 编译叶子载荷：内嵌 per-link link_key，经 push_grants 推文件节点。
	linkKey, err := s.lateral.linkKey(linkID)
	if err != nil {
		rsp.Message = "派生链路密钥失败：" + err.Error()
		return rsp, nil
	}
	artifact, err := s.builder.buildLeaf(ctx, req, linkID, linkKey, leafAddr)
	if err != nil {
		rsp.Message = "编译叶子载荷失败：" + err.Error()
		return rsp, nil
	}

	link := &lateralLink{
		linkID:       linkID,
		parentHostID: parentID,
		transport:    transport,
		direction:    direction,
		parentAddr:   parentAddr,
		leafAddr:     leafAddr,
		technique:    technique,
		state:        lateral.StatePending,
		depth:        depth,
		remark:       strings.TrimSpace(req.GetRemark()),
		objectKey:    artifact.objectKey,
		filename:     artifact.filename,
		sha256:       artifact.sha256,
		sizeBytes:    artifact.sizeBytes,
	}
	if err := s.lateral.create(link); err != nil {
		rsp.Message = err.Error()
		return rsp, nil
	}

	rsp.Ok = true
	rsp.LinkId = linkID
	rsp.ObjectKey = artifact.objectKey
	rsp.Filename = artifact.filename
	rsp.SizeBytes = artifact.sizeBytes
	rsp.Sha256 = artifact.sha256
	rsp.ParentAddr = parentAddr
	rsp.LeafAddr = leafAddr
	rsp.Transport = transport
	rsp.Direction = direction
	rsp.State = link.state
	return rsp, nil
}

// lateralAddresses 按方向算出父级侧与叶子侧的地址。
//
//   - bind：叶子监听（leaf_addr = ":port"），父级拨叶子（parent_addr =
//     "<目标主机>:port"）。
//   - reverse：父级监听（parent_addr = ":port"），叶子拨父级（leaf_addr =
//     "<父级可达地址>:port"）。
//
// 父级可达地址取父级主机记录里的出口 IP：那是父级回连本节点时用的地址，也是
// 内网叶子能拨到的地址。
func (s *service) lateralAddresses(direction, target string, port int, parent *pb.HostInfoMsg) (string, string, error) {
	switch direction {
	case tcpproto.RelayDirectionBind:
		return fmt.Sprintf("%s:%d", target, port), fmt.Sprintf(":%d", port), nil
	case tcpproto.RelayDirectionReverse:
		host := strings.TrimSpace(parent.GetRemoteIp())
		if host == "" {
			host = strings.TrimSpace(parent.GetLocalIp())
		}
		if host == "" {
			return "", "", errors.New("父级主机没有可达地址，无法推导叶子拨号地址")
		}
		return fmt.Sprintf(":%d", port), fmt.Sprintf("%s:%d", host, port), nil
	default:
		return "", "", fmt.Errorf("不支持的横向方向：%q", direction)
	}
}

// RevokeLateralLink 关闭中继与链路会话并置 closed；幂等。
//
// purge=true 且已 closed/expired 时删除记录；对 active/pending 拒绝 purge。
func (s *lateralService) RevokeLateralLink(ctx context.Context, req *pb.LateralLinkReq) (*pb.Ack, error) {
	linkID := strings.TrimSpace(req.GetLinkId())
	if linkID == "" {
		return &pb.Ack{Ok: false, Message: "链路标识不能为空"}, nil
	}
	link, ok := s.lateral.get(linkID)
	if !ok {
		// 幂等：链路不存在也算成功（重复点击撤销不产生噪音）。
		return &pb.Ack{Ok: true, Message: "链路不存在（已幂等处理）"}, nil
	}
	if req.GetPurge() {
		switch link.state {
		case lateral.StateClosed, lateral.StateExpired, lateral.StateOrphaned:
			s.lateral.remove(linkID)
			return &pb.Ack{Ok: true, Message: "链路记录已删除"}, nil
		default:
			return &pb.Ack{Ok: false, Message: "链路仍在使用（" + link.state + "），不能删除；请先撤销"}, nil
		}
	}
	s.closeLateralLink(linkID, "操作员撤销")
	return &pb.Ack{Ok: true}, nil
}

// ListLateralLinks 按父级/状态列举链路。
//
// **不得返回任何密钥**：link_key / relay_key / 凭据都不在应答里。
func (s *lateralService) ListLateralLinks(ctx context.Context, req *pb.ListLateralLinksReq) (*pb.LateralLinkList, error) {
	s.lateral.expireStale()
	links := s.lateral.list(strings.TrimSpace(req.GetParentHostId()), strings.TrimSpace(req.GetState()))
	out := make([]*pb.LateralLinkMsg, 0, len(links))
	for _, link := range links {
		out = append(out, &pb.LateralLinkMsg{
			LinkId:       link.linkID,
			ParentHostId: link.parentHostID,
			ChildHostId:  link.childHostID,
			Transport:    link.transport,
			Direction:    link.direction,
			ParentAddr:   link.parentAddr,
			LeafAddr:     link.leafAddr,
			Technique:    link.technique,
			State:        link.state,
			Depth:        int32(link.depth),
			Remark:       link.remark,
			LastError:    link.lastError,
			CreatedAt:    link.createdAt,
			UpdatedAt:    link.updatedAt,
			ObjectKey:    link.objectKey,
			Filename:     link.filename,
			Sha256:       link.sha256,
			SizeBytes:    link.sizeBytes,
		})
	}
	return &pb.LateralLinkList{Links: out}, nil
}

// GetLateralTask 取 0xB6 的中继任务内容。
//
// 只对 pending/offline 的链路返回内容；已连接/closed/expired 返回业务失败。
// 返回的内容含 relay_key——它只经过 master 的内存，不落盘、不回显。
func (s *lateralService) GetLateralTask(ctx context.Context, req *pb.LateralLinkReq) (*pb.LateralTaskRsp, error) {
	rsp := &pb.LateralTaskRsp{}
	linkID := strings.TrimSpace(req.GetLinkId())
	if linkID == "" {
		rsp.Message = "链路标识不能为空"
		return rsp, nil
	}
	link, ok := s.lateral.get(linkID)
	if !ok {
		rsp.Message = "链路不存在：" + linkID
		return rsp, nil
	}
	switch link.state {
	case lateral.StatePending, lateral.StateOffline:
	default:
		rsp.Message = "链路当前状态不允许取任务（" + link.state + "）"
		return rsp, nil
	}
	content, err := s.buildRelayTask(link)
	if err != nil {
		rsp.Message = err.Error()
		return rsp, nil
	}
	rsp.Ok = true
	rsp.LinkId = linkID
	rsp.Content = content
	return rsp, nil
}

// buildRelayTask 生成 0xB6 的任务内容。
//
// 段位与规范一致（十段）：xtl1|ws|<中继地址>|<relay_key>|<link_id>|<传输>|
// <方向>|<父级地址>|<连接超时>|<重试间隔>。中继地址的 scheme 是 tcp——本节点
// 没有 HTTP 服务面，中继端点是独立 TCP 端口（与规范 §8.1 的唯一形态偏差）。
func (s *service) buildRelayTask(link *lateralLink) (string, error) {
	relayKey, err := s.lateral.relayKey(link.linkID)
	if err != nil {
		return "", err
	}
	content, err := tcpproto.BuildRelay(
		s.relayURL(),
		relayKey,
		link.linkID,
		link.transport,
		link.direction,
		link.parentAddr,
		defaultRelayConnectTimeout,
		defaultRelayRetryInterval,
	)
	if err != nil {
		return "", err
	}
	return content, nil
}

// 0xB6 任务的缺省超时与重试间隔（秒）。
const (
	// defaultRelayConnectTimeout 是父级建立中继的连接时限。
	defaultRelayConnectTimeout = 600
	// defaultRelayRetryInterval 是父级断线后的重拨间隔。
	defaultRelayRetryInterval = 5
)

// relayURL 返回中继端点地址（0xB6 第 3 段）。
func (s *service) relayURL() string {
	host := strings.TrimSpace(s.lateral.cfg.PublicHost)
	if host == "" {
		host = s.publicHost
	}
	port := s.relayPort()
	if port == "" {
		port = portOf(s.lateral.cfg.Listen)
	}
	return fmt.Sprintf("tcp://%s:%s/%s", host, port, s.lateral.cfg.Route)
}

// lateralEnabled 判断横向链路能力是否启用。
func (s *service) lateralEnabled() bool {
	return s.lateral != nil && s.lateral.cfg.Enabled
}

// closeLateralLink 关闭链路会话并把状态置为 closed。
func (s *service) closeLateralLink(linkID, reason string) {
	if s.relay != nil {
		s.relay.closeLink(linkID)
	}
	s.lateral.setState(linkID, lateral.StateClosed, reason)
	s.lateral.orphanChildrenOf(linkID)
}

// hasCap 判断 caps 里是否声明了某个能力。
//
// caps 是逗号分隔的 token 列表：按**完整 token** 比对，不能用子串匹配——
// "not_lateral_parent_v1" 里含有 "lateral_parent_v1"，子串匹配会放行一个没声明
// 该能力的主机。
func hasCap(caps, want string) bool {
	for _, c := range strings.Split(caps, ",") {
		if strings.TrimSpace(c) == want {
			return true
		}
	}
	return false
}

// isHexOfLength 判断 s 是否是长度恰为 n 的十六进制串。
func isHexOfLength(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// constantTimeEqual 是常数时间比较（长度不同直接返回 false）。
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
