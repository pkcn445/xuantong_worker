package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// 文件节点数据面路由下标（硬契约，见 SDK docs/rpc-spec.md §6.1.2）。
//
// 0xA5/0xA6 的任务内容里**只有数据面地址与一次性凭据，没有路由**——内置后门把
// 路由写死在编译期产物里。本节点没有编译期产物，所以要把路由登记在本地台账，
// 按任务内容第 1 段的地址查表。
const (
	RoutePullWS   = 0 // 拉取对象（WS）
	RoutePluginWS = 1 // 拉取插件（0xA8 固定走这里）
	RoutePushWS   = 2 // 推送回传文件（WS）
	RoutePullHTTP = 3 // HTTP 拉取（0xA5 的 HTTP 形态）
	RoutePushHTTP = 4 // HTTP 推送（0xA6 的 HTTP 形态）
	RouteStage    = 5 // stager 分段拉取
	routeCount    = 7
)

// FileNode 是一个被登记的文件节点（数据面地址 + 路由表）。
//
// 路由与文件节点自己的 config.json（或 meta_json.routes）逐条对应，顺序不能重排：
// master 与节点之间按「下标」约定语义，重排等于把所有存量后门打失联。
type FileNode struct {
	Addr    string    `json:"addr"` // host:port，与 0xA5/0xA6 内容第 1 段一致
	Routes  []string  `json:"routes"`
	Remark  string    `json:"remark,omitempty"`
	Updated time.Time `json:"updated"`
}

// Route 返回指定下标的路由（越界或未登记返回空串）。
func (f *FileNode) Route(i int) string {
	if f == nil || i < 0 || i >= len(f.Routes) {
		return ""
	}
	return strings.TrimSpace(f.Routes[i])
}

// FileNodes 是文件节点路由台账（node-data/filenodes.json，0600）。
//
// 这里只有公开寻址信息（地址 + 随机路由），**不含任何凭据**：一次性凭据只在
// 任务内容里出现，用完即焚，绝不落盘。
type FileNodes struct {
	path string

	mu    sync.RWMutex
	nodes map[string]*FileNode
}

type fileNodesFile struct {
	Nodes []*FileNode `json:"nodes"`
}

// OpenFileNodes 载入（或创建）路由台账。
func OpenFileNodes(dataDir string) (*FileNodes, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	f := &FileNodes{
		path:  filepath.Join(dataDir, "filenodes.json"),
		nodes: map[string]*FileNode{},
	}
	if b, err := os.ReadFile(f.path); err == nil {
		var doc fileNodesFile
		if json.Unmarshal(b, &doc) == nil {
			for _, n := range doc.Nodes {
				if n == nil {
					continue
				}
				key := normAddr(n.Addr)
				if key == "" || len(n.Routes) == 0 {
					continue
				}
				f.nodes[key] = n
			}
		}
	}
	return f, nil
}

func (f *FileNodes) save() error {
	list := make([]*FileNode, 0, len(f.nodes))
	for _, n := range f.nodes {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Addr < list[j].Addr })
	b, err := json.MarshalIndent(fileNodesFile{Nodes: list}, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// normAddr 归一数据面地址：去掉 scheme 与结尾斜杠，统一小写。
// 任务内容的第 1 段是 host:port 形态（GrantTransfer 的 beacon_addr），
// 但操作员手抄 meta_json 时可能带上 http:// 前缀。
func normAddr(addr string) string {
	a := strings.TrimSpace(strings.ToLower(addr))
	for _, p := range []string{"ws://", "wss://", "http://", "https://"} {
		a = strings.TrimPrefix(a, p)
	}
	return strings.TrimRight(a, "/")
}

// Add 登记（或覆盖）一个文件节点。
func (f *FileNodes) Add(addr string, routes []string, remark string) error {
	addr = normAddr(addr)
	if addr == "" {
		return fmt.Errorf("地址不能为空")
	}
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		return fmt.Errorf("地址应为 host:port，不能带路径: %s", addr)
	}
	if len(routes) == 0 {
		return fmt.Errorf("至少要给出拉取与推送两条 HTTP 路由")
	}
	if len(routes) > routeCount {
		routes = routes[:routeCount]
	}
	clean := make([]string, 0, len(routes))
	for i, r := range routes {
		r = strings.TrimSpace(r)
		if r == "" {
			return fmt.Errorf("第 %d 条路由为空", i)
		}
		if !strings.HasPrefix(r, "/") {
			r = "/" + r // meta_json / config 里可能省了前导斜杠
		}
		clean = append(clean, r)
	}
	// 只给了 pull/push 两条时按 HTTP 下标补齐语义（其余留空，用时再报缺）
	if len(clean) == 2 {
		clean = append(clean, "", clean[0], clean[1])
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodes[addr] = &FileNode{Addr: addr, Routes: clean, Remark: remark, Updated: time.Now()}
	return f.save()
}

// Remove 删除登记。
func (f *FileNodes) Remove(addr string) bool {
	key := normAddr(addr)
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.nodes[key]; !ok {
		return false
	}
	delete(f.nodes, key)
	_ = f.save()
	return true
}

// Get 按地址取登记（不存在返回 nil）。
func (f *FileNodes) Get(addr string) *FileNode {
	key := normAddr(addr)
	f.mu.RLock()
	defer f.mu.RUnlock()
	n := f.nodes[key]
	if n == nil {
		return nil
	}
	cp := *n
	cp.Routes = append([]string(nil), n.Routes...)
	return &cp
}

// List 返回全部登记（按地址排序）。
func (f *FileNodes) List() []FileNode {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]FileNode, 0, len(f.nodes))
	for _, n := range f.nodes {
		cp := *n
		cp.Routes = append([]string(nil), n.Routes...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

// Count 返回登记条数。
func (f *FileNodes) Count() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.nodes)
}

// ---------- 控制台命令：文件节点路由台账 ----------

func (n *Node) cmdFileNodeAdd(ctx context.Context, args []string) (string, error) {
	_ = ctx
	if len(args) < 3 {
		return "", fmt.Errorf("用法: filenode-add <数据面地址> <routes> [备注]；routes 用逗号分隔，" +
			"顺序同文件节点 config.json 的 routes 数组（第 4 条 HTTP 拉取 / 第 5 条 HTTP 推送）")
	}
	addr := args[0]
	parts := strings.Split(args[1], ",")
	remark := ""
	if len(args) >= 3 {
		remark = strings.Join(args[2:], " ")
	}
	if err := n.files.Add(addr, parts, remark); err != nil {
		return "", err
	}
	fn := n.files.Get(addr)
	return fmt.Sprintf("已登记文件节点 %s\n  拉取(HTTP)=%s\n  推送(HTTP)=%s\n  meta=%q",
		fn.Addr, fn.Route(RoutePullHTTP), fn.Route(RoutePushHTTP), fn.Remark), nil
}

func (n *Node) cmdFileNodeList(ctx context.Context, args []string) (string, error) {
	_ = ctx
	_ = args
	list := n.files.List()
	if len(list) == 0 {
		return "（暂无文件节点登记；0xA5/0xA6 会因缺少路由而失败）", nil
	}
	var b strings.Builder
	b.WriteString("地址\t拉取HTTP\t推送HTTP\t备注\n")
	for _, fn := range list {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", fn.Addr, fn.Route(RoutePullHTTP), fn.Route(RoutePushHTTP), fn.Remark)
	}
	return b.String(), nil
}

func (n *Node) cmdFileNodeRm(ctx context.Context, args []string) (string, error) {
	_ = ctx
	if len(args) < 1 {
		return "", fmt.Errorf("用法: filenode-rm <数据面地址>")
	}
	if !n.files.Remove(args[0]) {
		return "", fmt.Errorf("未登记: %s", args[0])
	}
	return "已删除登记 " + args[0], nil
}
