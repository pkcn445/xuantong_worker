// Package engines 定义「webshell 引擎」的统一抽象。
//
// 引擎 = 一种 webshell 家族的收发与操作实现（哥斯拉 / 冰蝎 / 一句话 …）。
// 上层（bridge：SDK 通讯模块）只依赖本包接口，因此新增引擎不需要改动
// 任何 master 对接代码——这正是「引擎模式」的意义。
package engines

import (
	"context"
	"time"
)

// Credentials 是连接一台 webshell 的凭据。
//
// 只存在节点本地（hosts.json，0600），**绝不**写进 HostInfoMsg 或日志。
type Credentials struct {
	Pass     string `json:"pass"`
	Key      string `json:"key"`
	Codec    string `json:"codec,omitempty"`    // 引擎内的加密器/协议变体
	Encoding string `json:"encoding,omitempty"` // auto / UTF-8 / GBK …
	Extra    string `json:"extra,omitempty"`    // 引擎专属（冰蝎的密钥类型等）
}

// Host 是一台已被接管的 webshell 主机。
type Host struct {
	ID       string            `json:"id"`
	Engine   string            `json:"engine"` // godzilla / behinder / oneliner
	Addr     string            `json:"addr"`   // URL 或 host:port
	Cred     Credentials       `json:"cred"`
	Remark   string            `json:"remark"`
	Online   bool              `json:"online"`
	LastSeen time.Time         `json:"last_seen"`
	Info     map[string]string `json:"info,omitempty"` // 最近一次探测缓存
}

// Entry 是一个目录项（各引擎归一到同一形状）。
type Entry struct {
	Name  string
	IsDir bool
	Size  int64
	Time  string
	Perm  string
}

// Session 是进入「已连接」状态后的操作面。
//
// 实现应当复用底层会话（不每次重建），并保证并发安全。
type Session interface {
	// Exec 执行系统命令。命令经引擎翻译（如哥斯拉 Java 马的 argsCount 拆分）。
	Exec(ctx context.Context, cmd string) (string, error)
	// Info 返回基础信息（FileRoot/CurrentDir/OsInfo/CurrentUser/ProcessArch…）。
	Info(ctx context.Context) (map[string]string, error)
	// ListDir 列目录。
	ListDir(ctx context.Context, path string) ([]Entry, error)
	// ReadFile 读取文件（原始字节）。
	ReadFile(ctx context.Context, path string) ([]byte, error)
	// WriteFile 写入文件。
	WriteFile(ctx context.Context, path string, data []byte) error
	// Delete 删除文件/空目录。
	Delete(ctx context.Context, path string) error
	// Close 释放会话（部分引擎会通知服务端销毁 session）。
	Close() error
}

// FileStreamer 是「分片文件收发」能力，由需要的引擎在 Session 上额外实现。
//
// 监听器中继 0xA5/0xA6 时靠它把字节流切成引擎能承受的片：文件节点与 webshell
// 都不允许一次吃掉整个文件（PHP ASP 的上传还受 IIS 请求体上限约束）。
//
// 这是可选接口而不是 Session 的必选方法：一句话后门这类只有命令执行的引擎
// 不该被迫实现文件面（它的 ListDir/ReadFile 本来就是用命令拼的）。
type FileStreamer interface {
	// FileSize 取远端文件字节数（不存在应报错，而不是返回 0）。
	FileSize(ctx context.Context, path string) (int64, error)
	// ReadChunk 从 off 处读取至多 n 字节（越界只返回剩余部分）。
	ReadChunk(ctx context.Context, path string, off int64, n int) ([]byte, error)
	// WriteChunk 把 data 写到 off 处（同偏移重写必须幂等）。
	WriteChunk(ctx context.Context, path string, off int64, data []byte) error
	// PrepareUpload 让目标文件进入「可接着写」的状态。多数引擎是空操作，
	// 但 ASP 的分片上传是 LoadFromFile+SaveToFile，目标文件必须已存在。
	PrepareUpload(ctx context.Context, path string) error
	// ChunkLimit 是单次写入的建议上限（字节）：ASP（IIS 请求体上限 ~200KB）
	// 要比 PHP / Java / C# 小一个量级。
	ChunkLimit() int
}

// FileOps 是「建目录 / 移动(重命名)」的可选接口。
//
// 0xB1（建目录）与 0xB0（重命名）在 master 侧是独立任务类型，哥斯拉原生就有
// newDir / moveFile 两个方法，所以走原生调用而不是拼 shell 命令——命令形态在
// Java 马（Runtime.exec(String[])，不认 shell 元字符）与 Windows 引号规则上
// 容易出岔子。
//
// 这是可选接口：一句话后门这类只能拼命令的引擎不必实现，bridge 会回落到
// mkdir/mv 命令路径。
type FileOps interface {
	// Mkdir 创建目录（已存在应返回可读错误，而不是静默成功）。
	Mkdir(ctx context.Context, path string) error
	// Rename 把 from 移动/重命名为 to（同盘走 rename，跨盘可能失败）。
	Rename(ctx context.Context, from, to string) error
}

// Capable 是引擎自述能力的可选接口，用于 HostInfoMsg.caps 的诚实声明。
type Capable interface {
	Caps() []string
}

// Connector 是「这台引擎怎么连」的可选接口。
//
// 监听器的 add 指令必须按引擎分流：哥斯拉要 `pass + key + 加密器名`，而冰蝎
// 只有口令（密钥 = md5(口令)[:16]，由引擎自己派生）。这些差异属于引擎自身，
// 所以解析规则放在引擎包里，bridge 只负责转发。
type Connector interface {
	// Usage 返回 add 指令里该引擎的用法文本。
	Usage() string
	// ParseArgs 解析 add 指令的参数（**不含引擎名**，args[0] 是马地址），
	// 返回凭据与备注。
	ParseArgs(args []string) (Credentials, string, error)
}

// ConnectorOf 返回某引擎的连接参数解析器（未实现时返回 nil）。
func ConnectorOf(name string) Connector {
	if e, ok := registry[name]; ok {
		if c, ok := e.(Connector); ok {
			return c
		}
	}
	return nil
}

// CapFileStream 表示引擎实现了 FileStreamer（监听器可做 0xA5/0xA6 中继）。
const CapFileStream = "file_stream_v1"

// Engine 是引擎入口：按 Host 建立会话。
type Engine interface {
	// Name 是引擎标识，与 Host.Engine 对应。
	Name() string
	// Open 建立（或复用）会话。凭据错误等业务失败应返回可读 error。
	Open(ctx context.Context, h *Host) (Session, error)
}

var registry = map[string]Engine{}

// Register 注册引擎（在引擎包的 init 中调用）。
func Register(e Engine) {
	registry[e.Name()] = e
}

// Get 按名称取引擎。
func Get(name string) (Engine, bool) {
	e, ok := registry[name]
	return e, ok
}

// Names 返回已注册引擎名（字典序由调用方处理）。
func Names() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	return out
}

// CapsOf 返回某个引擎自述的能力（未实现 Capable 时为空）。
func CapsOf(name string) []string {
	if e, ok := registry[name]; ok {
		if c, ok := e.(Capable); ok {
			return c.Caps()
		}
	}
	return nil
}
