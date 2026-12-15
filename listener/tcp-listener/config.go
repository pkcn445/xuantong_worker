package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"xuantong/tcpproto"
)

// 配置文件命名。
const (
	// sdkConfigName 是 SDK 自己的配置文件（接入密钥、gRPC 监听、回连地址）。
	// 由 listenerworker.RunCLI 生成与维护，本程序只读它、并在 ModConfig 时
	// 回写 public_addr 一个字段。
	sdkConfigName = "listener_sdk.json"
	// businessConfigName 是数据面自有配置（XTLP 监听地址与 PSK）。
	// 与 SDK 配置同目录：运维只需要记住一个目录。
	businessConfigName = "tcp.json"
)

// sdkConfigView 是 SDK 配置文件里本程序需要读的字段。
//
// 只按 JSON 读，不依赖 SDK 的内部类型：SDK 的配置结构嵌了 internal 包的类型，
// 第三方模块无法构造，也不应该替 SDK 维护它。
type sdkConfigView struct {
	Name       string `json:"name"`
	RPCListen  string `json:"rpc_listen"`
	RPCAddr    string `json:"rpc_addr"`
	PublicAddr string `json:"public_addr"`
	Listen     string `json:"listen"`
}

// businessConfig 是 tcp.json 的结构。
type businessConfig struct {
	// Listen 是 XTLP 数据面的本地监听地址（0.0.0.0:27901）。为空时回落到
	// SDK 配置里的 listen，再回落到缺省值。
	Listen string `json:"listen"`
	// PSK 是 32 字节预共享密钥的 hex 文本（64 个字符）。
	//
	// 它是本节点与后门之间唯一的长期秘密：绝不进 meta_json / capability_json /
	// 日志 / 任务结果。文件权限 0600。
	PSK string `json:"psk"`
	// AllowFrom 是可选的对端白名单（CIDR 或 IP）。空表示不限制（依赖 PSK 认证）。
	AllowFrom []string `json:"allow_from,omitempty"`
	// MaxSessions 是并发会话上限（<=0 表示不限制）。
	MaxSessions int `json:"max_sessions,omitempty"`
	// Lateral 是横向链路段（additive；缺失时按缺省值补齐并落盘）。
	Lateral lateralConfig `json:"lateral,omitempty"`
}

// lateralConfig 是 tcp.json 的横向链路段。
//
// 本节点没有 HTTP 服务面，中继端点是一个**独立 TCP 端口**（规范 §8.1 写的是
// HTTP 上的随机路径 WebSocket）：这是与规范唯一的形态偏差，段位与语义保持一致。
type lateralConfig struct {
	// Enabled 是否启用横向链路能力。关闭时 4 个可选方法回 UNIMPLEMENTED，
	// 节点不监听中继端口。
	Enabled bool `json:"enabled"`
	// Listen 是中继端点的本地监听地址（如 0.0.0.0:27902）。
	Listen string `json:"listen,omitempty"`
	// PublicHost 是中继端点对外可达的主机名/IP。缺省取 SDK 配置 public_addr
	// 的主机部分。
	PublicHost string `json:"public_host,omitempty"`
	// Route 是中继端点的随机路径（首启生成并落盘，后续启动 MUST 复用）。
	Route string `json:"route,omitempty"`
	// NodeSecret 是节点本地 32 字节秘密的 hex（首启生成并落盘，权限 0600）。
	//
	// link_key 与 relay_key 都由它派生。轮换它会让未撤销的链路全部失效。
	NodeSecret string `json:"node_secret,omitempty"`
	// MaxLinks 是链路数上限（缺省 64）。
	MaxLinks int `json:"max_links,omitempty"`
	// MaxDepth 是链路树深度上限（缺省 4）。
	MaxDepth int `json:"max_depth,omitempty"`
	// MaxStreams 是单链路并发 stream 上限（缺省 32）。
	MaxStreams int `json:"max_streams,omitempty"`
	// PendingTTLSeconds 是 pending 链路的存活时限（缺省 3600）。
	PendingTTLSeconds int `json:"pending_ttl_seconds,omitempty"`
	// OfflineTTLSeconds 是 offline 链路的存活时限（缺省 86400）。
	OfflineTTLSeconds int `json:"offline_ttl_seconds,omitempty"`
	// Relay 是数据面代拨（OPEN(connect)）的配置。
	Relay lateralRelayConfig `json:"relay,omitempty"`
	// Builder 是叶子载荷编译器的配置。
	Builder builderConfig `json:"builder,omitempty"`
}

// lateralRelayConfig 是数据面代拨（OPEN(connect)）的配置。
//
// 白名单为空表示**拒绝全部**代拨；非法条目必须在节点启动期被拒绝（fail-closed）。
type lateralRelayConfig struct {
	// Enabled 是否开放数据面代拨。缺省 false。
	Enabled bool `json:"enabled"`
	// Allow 是目标白名单，支持 CIDR / CIDR:port / host:port / host:portStart-portEnd /
	// *:port。
	Allow []string `json:"allow,omitempty"`
	// MaxStreams 是单链路并发代拨 stream 上限（缺省 16）。
	MaxStreams int `json:"max_streams,omitempty"`
	// MaxBytesPerStream 是单个代拨 stream 的双向累计字节上限（缺省 1 GiB）。
	MaxBytesPerStream int64 `json:"max_bytes_per_stream,omitempty"`
}

// builderConfig 是叶子载荷编译器的配置。
//
// 叶子载荷必须由本节点编译（规范 §10.1：lateral_v1 蕴含 builder_v1）：编译器
// 需要 Go 工具链与 beacon 源码树。缺任一项时载荷生成整体不可用，但节点照常
// 启动（菜单返回 available=false + 可读原因）。
type builderConfig struct {
	// GoBin 是 Go 工具链可执行文件。缺省用 PATH 上的 go。
	GoBin string `json:"go_bin,omitempty"`
	// BeaconSrc 是 beacon 源码树目录（编译时的工作目录）。
	BeaconSrc string `json:"beacon_src,omitempty"`
	// WorkDir 是编译产物与临时文件的目录。缺省取 BeaconSrc 的同级 build 目录。
	WorkDir string `json:"work_dir,omitempty"`
	// TargetGoBin 是目标平台专用的工具链（如 Windows 7 只能用 go 1.20）。
	// 缺省与 GoBin 相同。
	TargetGoBin string `json:"target_go_bin,omitempty"`
	// EnableSleepMask 允许生成载荷默认开启睡眠混淆。
	//
	// 缺省 false：1.9.1 起生成载荷默认关闭 Windows x64 睡眠混淆
	// （内嵌配置写入 disable_sleep_mask=true）。睡眠混淆多线程挂起仍存在
	// 小概率竞态（新线程在挂起检查后出现），关闭后生成载荷的空闲/重连路径
	// 不再进入该逻辑。确有需要时在 tcp.json 的 lateral.builder 下设置
	// "enable_sleep_mask": true；手工 beacon.json 不受此开关影响。
	EnableSleepMask bool `json:"enable_sleep_mask,omitempty"`
}

// MaxConcurrent 返回并发会话上限（<=0 时用内置缺省值）。
func (c *businessConfig) MaxConcurrent() int {
	if c.MaxSessions > 0 {
		return c.MaxSessions
	}
	return maxSessionsDefault
}

// portOf 从监听地址里取出端口文本（meta_json.extra 展示用）。
func portOf(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil {
		return port
	}
	return addr
}

// resolveConfigPath 从命令行参数推导 SDK 配置路径。
//
// 为什么需要自己扫参数：SDK 的 RunCLI 内部解析 -c/--config 后不把最终路径交给
// 业务实现，而 ModConfig 必须回写同一个文件。这里做的是「同规则重算」：
// 未指定时为 ./listener_sdk.json（SDK 的 node.ConfigPath(".", "listener")）。
// 支持 -c/--config 的 "值" 与 "=值" 两种写法，与 Go flag 包一致。
func resolveConfigPath(args []string) string {
	path := "./" + sdkConfigName
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-c" || arg == "--c" || arg == "-config" || arg == "--config":
			if i+1 < len(args) {
				path = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "-c="), strings.HasPrefix(arg, "--c="),
			strings.HasPrefix(arg, "-config="), strings.HasPrefix(arg, "--config="):
			if _, v, ok := strings.Cut(arg, "="); ok && v != "" {
				path = v
			}
		}
	}
	return path
}

// isInitOnly 判断本次调用是否只是 --init / --regen-key（不启动数据面）。
func isInitOnly(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "-init", "--init", "-regen-key", "--regen-key":
			return true
		}
	}
	return false
}

// setValue 从命令行里取 `--set <JSON路径>=<值>` 形式的配置覆盖值（取最后一个）。
//
// SDK 的 --set 解析在 RunCLI 内部，本程序需要在它之前就知道部署期会写入的
// 值（例如首次运行时据此生成 tcp.json 的数据面监听地址），所以这里按同样的
// 规则重算一次。两种写法都认：--set k=v 与 --set k v。
func setValue(args []string, key string) string {
	value := ""
	for i := 0; i < len(args); i++ {
		body := ""
		switch {
		case strings.HasPrefix(args[i], "--set="):
			body = strings.TrimPrefix(args[i], "--set=")
		case strings.HasPrefix(args[i], "-set="):
			body = strings.TrimPrefix(args[i], "-set=")
		case args[i] == "--set" || args[i] == "-set":
			if i+1 < len(args) {
				body = args[i+1]
				i++
			}
		default:
			continue
		}
		k, v, ok := strings.Cut(body, "=")
		if ok && k == key && v != "" {
			value = v
		}
	}
	return value
}

// readSDKConfig 读取 SDK 配置；文件不存在时返回空视图与 found=false。
func readSDKConfig(path string) (sdkConfigView, bool) {
	var view sdkConfigView
	raw, err := os.ReadFile(path)
	if err != nil {
		return view, false
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		return view, false
	}
	return view, true
}

// savePublicAddr 把新的后门回连地址写回 SDK 配置文件（0600）。
//
// 只改 public_addr 一个键，其余字段原样保留：SDK 配置是 SDK 的事实来源，
// 业务实现不得重排、补全或删除它不认识的内容。
func savePublicAddr(path, publicAddr string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取节点配置失败：%w", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("节点配置不是合法 JSON：%w", err)
	}
	encoded, err := json.Marshal(publicAddr)
	if err != nil {
		return err
	}
	doc["public_addr"] = encoded
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return os.WriteFile(path, out, 0o600)
}

// businessConfigPath 返回 tcp.json 的路径（与 SDK 配置同目录）。
func businessConfigPath(sdkPath string) string {
	return filepath.Join(filepath.Dir(sdkPath), businessConfigName)
}

// loadBusinessConfig 读取 tcp.json；缺失时生成一份（PSK 随机、权限 0600）。
//
// fallbackListen 用于 `listen` 未配置时的回落值（通常取 SDK 配置的 listen）。
func loadBusinessConfig(path, fallbackListen string) (*businessConfig, bool, error) {
	if raw, err := os.ReadFile(path); err == nil {
		var cfg businessConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, false, fmt.Errorf("%s 不是合法 JSON：%w", path, err)
		}
		if cfg.Listen == "" {
			cfg.Listen = fallbackListen
		}
		if cfg.PSK != "" {
			if _, err := tcpproto.ParsePSK(cfg.PSK); err != nil {
				return nil, false, fmt.Errorf("%s 的 psk 非法：%w", path, err)
			}
		}
		cfg.Lateral.applyDefaults()
		changed, err := ensureLateralMaterial(&cfg)
		if err != nil {
			return nil, false, err
		}
		if changed {
			// 只回写 lateral 段：tcp.json 里可能有操作员自己加的键，整份重写
			// 会把它们悄悄丢掉。
			if err := patchLateralSection(path, &cfg.Lateral); err != nil {
				return nil, false, err
			}
		}
		return &cfg, false, nil
	} else if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("读取 %s 失败：%w", path, err)
	}

	psk, err := tcpproto.NewPSK()
	if err != nil {
		return nil, false, fmt.Errorf("生成 PSK 失败：%w", err)
	}
	cfg := &businessConfig{Listen: fallbackListen, PSK: hexEncode(psk)}
	if cfg.Listen == "" {
		cfg.Listen = defaultIngressListen
	}
	cfg.Lateral.applyDefaults()
	if _, err := ensureLateralMaterial(cfg); err != nil {
		return nil, false, err
	}
	if err := saveBusinessConfig(path, cfg, true); err != nil {
		return nil, false, err
	}
	return cfg, true, nil
}

// patchLateralSection 只把横向链路段写回 tcp.json，其余键原样保留。
//
// 整份重写会把操作员自己加的键悄悄丢掉——配置文件是运维的，不是节点的。
func patchLateralSection(path string, lateral *lateralConfig) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取 %s 失败：%w", path, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%s 不是合法 JSON：%w", path, err)
	}
	encoded, err := json.Marshal(lateral)
	if err != nil {
		return fmt.Errorf("序列化横向链路段失败：%w", err)
	}
	doc["lateral"] = encoded
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 %s 失败：%w", path, err)
	}
	out = append(out, '\n')
	return os.WriteFile(path, out, 0o600)
}

// applyDefaults 补齐横向链路的缺省项。
//
// 缺省值与规范 §8.4 一致：链路 64 条、深度 4 层、单链路 32 条流、pending 存活
// 1 小时、offline 存活 1 天。数据面代拨缺省关闭（白名单为空即拒绝全部）。
func (c *lateralConfig) applyDefaults() {
	if c.Listen == "" {
		c.Listen = defaultLateralListen
	}
	if c.MaxLinks <= 0 {
		c.MaxLinks = defaultLateralMaxLinks
	}
	if c.MaxDepth <= 0 {
		c.MaxDepth = defaultLateralMaxDepth
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = defaultLateralMaxStreams
	}
	if c.PendingTTLSeconds <= 0 {
		c.PendingTTLSeconds = defaultLateralPendingTTL
	}
	if c.OfflineTTLSeconds <= 0 {
		c.OfflineTTLSeconds = defaultLateralOfflineTTL
	}
	if c.Relay.MaxStreams <= 0 {
		c.Relay.MaxStreams = defaultLateralRelayMaxStreams
	}
	if c.Relay.MaxBytesPerStream <= 0 {
		c.Relay.MaxBytesPerStream = defaultLateralRelayMaxBytes
	}
}

// ensureLateralMaterial 补齐横向链路的本地材料：随机路由与节点秘密。
//
// 两者都必须跨启动保持稳定：路由变了，父级手里的中继地址就失效了；节点秘密
// 变了，所有未撤销的链路都失效（link_key / relay_key 都由它派生）。缺任一项
// 就现场生成并落盘。
func ensureLateralMaterial(cfg *businessConfig) (bool, error) {
	changed := false
	if strings.TrimSpace(cfg.Lateral.Route) == "" {
		route, err := tcpproto.RandomHex(16)
		if err != nil {
			return false, fmt.Errorf("生成横向路由失败：%w", err)
		}
		cfg.Lateral.Route = route
		changed = true
	}
	if strings.TrimSpace(cfg.Lateral.NodeSecret) == "" {
		secret, err := tcpproto.NewPSK()
		if err != nil {
			return false, fmt.Errorf("生成节点秘密失败：%w", err)
		}
		cfg.Lateral.NodeSecret = hexEncode(secret)
		changed = true
	}
	return changed, nil
}

// saveBusinessConfig 写 tcp.json。新建时权限 0600（含 PSK）。
func saveBusinessConfig(path string, cfg *businessConfig, create bool) error {
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	mode := os.FileMode(0o600)
	if create {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fmt.Errorf("创建配置目录失败：%w", err)
		}
	}
	return os.WriteFile(path, out, mode)
}

// hexEncode 把字节编码成小写 hex。
func hexEncode(b []byte) string { return hex.EncodeToString(b) }
