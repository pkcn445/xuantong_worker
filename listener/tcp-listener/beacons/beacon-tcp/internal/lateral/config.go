// Package lateral 实现 xt-lateral/v1 链路协议：握手、AEAD 帧、stream 多路复用
// 与 TCP 传输。
//
// 本包只提供协议库，不包含主机台账、任务队列、master RPC、载荷编译或编排逻辑；
// 监听器节点与后门各自决定把什么协议跑在 stream 上。SMB 传输由 Windows 侧实现者
// 按同一 Transport 接口提供，避免 Linux 构建引入 Windows 依赖。
//
// 监听器节点侧用 Link.SetConnectHandler 处理叶子发起的 OPEN(connect)
// 数据面代拨，用 Link.SetRelayHandler 处理 OPEN(relay) 多级中继；未设置
// 处理器时对应的 OPEN 一律回 OPEN_ERR(CodeTargetDenied)，链路本身继续可用。
//
// # 这是 xuantong/sdk/lateral 的副本
//
// 后门模块受 Go 1.20 约束（Go 1.21 起不再支持 Windows 7），而 sdk 是 go 1.27
// 的模块，go 1.20 的工具链无法依赖它。本包是 sdk/lateral 的**逐字副本**，只保留
// 协议核心（不含节点侧的台账/状态词表/主机元数据）。
//
// 副本与正本必须保持同形：链路协议一旦两侧漂移表现为「握手后莫名断链」，极难
// 排查。改动前先改 xuantong/sdk/lateral，再同步到这里；本包的测试固化了握手与
// 帧的黄金向量，正本改动后必须重跑两边。
package lateral

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Protocol 是链路协议版本标识。
const Protocol = "xt-lateral/v1"

// 传输/方向常量。
const (
	TransportTCP = "tcp"
	TransportSMB = "smb"

	DirectionBind    = "bind"
	DirectionReverse = "reverse"
)

// 流用途。
const (
	PurposeControl uint8 = 1
	PurposeConnect uint8 = 2
	PurposeRelay   uint8 = 3
)

// Config 是一条链路的配置。
type Config struct {
	LinkID    string // 32 位十六进制
	LinkKey   string // 64 位十六进制（32 字节）
	Transport string // tcp / smb
	Direction string // bind / reverse
	Address   string // 叶子侧监听/拨号地址
	BeaconID  string // 叶子稳定 beacon_id（客户端 HELLO 必填）
	Features  []string

	ConnectTimeout time.Duration
	RetryInterval  time.Duration
	MaxFrameBytes  int
}

// DefaultConfig 返回链路默认超时与帧上限。
func DefaultConfig() Config {
	return Config{
		Transport:      TransportTCP,
		Direction:      DirectionBind,
		ConnectTimeout: 10 * time.Second,
		RetryInterval:  5 * time.Second,
		MaxFrameBytes:  64 << 10,
	}
}

// Validate 校验配置形状。
func (c Config) Validate() error {
	if _, err := decodeLinkID(c.LinkID); err != nil {
		return err
	}
	if _, err := decodeLinkKey(c.LinkKey); err != nil {
		return err
	}
	if c.Transport != TransportTCP && c.Transport != TransportSMB {
		return fmt.Errorf("不支持的横向传输：%q", c.Transport)
	}
	if c.Direction != DirectionBind && c.Direction != DirectionReverse {
		return fmt.Errorf("不支持的横向方向：%q", c.Direction)
	}
	if strings.TrimSpace(c.Address) != "" && strings.ContainsAny(c.Address, "|\r\n\t") {
		return errors.New("横向地址含非法字符")
	}
	if c.MaxFrameBytes == 0 {
		c.MaxFrameBytes = 64 << 10
	}
	if c.MaxFrameBytes < 1024 || c.MaxFrameBytes > 64<<10 {
		return fmt.Errorf("MaxFrameBytes 越界：%d", c.MaxFrameBytes)
	}
	return nil
}

// WithDefaults 补齐空字段。
func (c Config) WithDefaults() Config {
	d := DefaultConfig()
	if c.Transport == "" {
		c.Transport = d.Transport
	}
	if c.Direction == "" {
		c.Direction = d.Direction
	}
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = d.ConnectTimeout
	}
	if c.RetryInterval <= 0 {
		c.RetryInterval = d.RetryInterval
	}
	if c.MaxFrameBytes == 0 {
		c.MaxFrameBytes = d.MaxFrameBytes
	}
	return c
}

func decodeLinkID(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 16 {
		return nil, fmt.Errorf("link_id 必须是 32 位十六进制（16 字节）")
	}
	return b, nil
}

func decodeLinkKey(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("link_key 必须是 64 位十六进制（32 字节）")
	}
	return b, nil
}

// tcpDial 是 TCP 客户端传输。
func tcpDial(ctx context.Context, cfg Config) (net.Conn, error) {
	d := net.Dialer{Timeout: cfg.ConnectTimeout}
	return d.DialContext(ctx, "tcp", cfg.Address)
}

// tcpListen 是 TCP 监听传输：接受一条连接后返回。
func tcpListen(ctx context.Context, cfg Config) (net.Conn, error) {
	ln, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = ln.(*net.TCPListener).SetDeadline(dl)
	} else {
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(cfg.ConnectTimeout))
	}
	conn, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// Dial 按 cfg 建立 TCP 连接并作为叶子（发起方）完成握手。
func Dial(ctx context.Context, cfg Config) (*Link, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Transport != TransportTCP {
		return nil, fmt.Errorf("SDK 内置只支持 tcp 传输，%s 由实现者提供", cfg.Transport)
	}
	if strings.TrimSpace(cfg.Address) == "" {
		return nil, errors.New("横向地址为空")
	}
	conn, err := tcpDial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	l, err := NewClient(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return l, nil
}

// Listen 按 cfg 监听 TCP 并接受一条连接，作为叶子（发起方）完成握手。
func Listen(ctx context.Context, cfg Config) (*Link, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Transport != TransportTCP {
		return nil, fmt.Errorf("SDK 内置只支持 tcp 传输，%s 由实现者提供", cfg.Transport)
	}
	if strings.TrimSpace(cfg.Address) == "" {
		return nil, errors.New("横向地址为空")
	}
	conn, err := tcpListen(ctx, cfg)
	if err != nil {
		return nil, err
	}
	l, err := NewClient(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return l, nil
}
