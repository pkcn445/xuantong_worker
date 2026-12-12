# 设计：webshell 监听器（引擎模式）

> 目标：把 **webshell（哥斯拉 / 冰蝎 / 一句话）** 接成玄同 master 眼里的一类 C2 节点——
> master 侧的操作（主机列表、命令、文件、控制台）对 webshell 与对原生 beacon **无差别**。

## 1. 分层

```
                 master（玄同）
                     │  gRPC（SDK 固定协议，单令牌鉴权）
        ┌────────────▼────────────┐
        │  bridge/  SDK 通讯模块   │  只认 engines.Engine 接口，与具体 webshell 无关
        │  service.go  19 个 RPC   │
        │  hostops.go  0xA7/A9/AA/B0/B1/B2 + 0x001/0x002
        │  proc.go     0xA2 进程快照
        │  probe.go    主机信息回填（HostInfoMsg 六行）
        │  builder.go  载荷菜单 / 生成（14 哥斯拉 + 6 冰蝎）
        │  capability.go  28 项能力清单（xt-caps/v1）
        │  store.go / tasklog.go  主机台账 / 任务日志
        │  console.go / hostcmd.go 节点控制台 / 主机指令
        └────────────┬────────────┘
                     │  engines.Engine / Session
     ┌───────────────┼───────────────┬───────────────┐
     ▼               ▼               ▼               ▼
 engines/godzilla  engines/behinder  engines/xt      engines/oneliner   ← 引擎层（各自独立）
 codec/payload/…   后续              LLM 对话伪装    后续
```

**关键约束**：bridge 不允许 import 任何具体引擎的内核包；新增引擎 = 新目录 + `init()` 里
`engines.Register`，bridge 与 master 侧零改动。

## 2. 引擎抽象（`engines`）

```go
type Engine interface {
    Name() string
    Open(ctx, *Host) (Session, error)
}
type Session interface {
    Exec / Info / ListDir / ReadFile / WriteFile / Delete / Close
}
```

`Host` 是「一台被接管的 webshell」：`ID / Engine / Addr / Cred{Pass,Key,Codec,Encoding} / Remark / Online / LastSeen / Info`。

- **凭据只存本地**（`node-data/hosts.json`，0600），任何 RPC 应答里都不出现（规范 3.1 硬要求）。
- `Info` 是最近一次探测缓存（OsInfo/CurrentUser/ProcessArch/CurrentDir…），用于填 `HostInfoMsg`。
- 现在有三套实现共用这层接口：`engines/godzilla`（14 加密器）、`engines/behinder`（4 语言）、
  `engines/xt`（玄同自有引擎：HTTP 通道伪装成 LLM 流式对话，载荷与混淆在独立的 `payload/` 目录）。
  三者的连接参数规则都由各自 `Connector.ParseArgs` 决定，bridge 不感知差异。

哥斯拉引擎的 `Open` 复用了已验证的 `client` + `payload`：按 `Codec` 前缀推断语言 →
选 profile → 推 payload → `auto` 探测代码页（Windows 中文 → GBK）→ 返回 `Session`。

## 3. 与 master 的映射

| master 概念 | webshell 里对应什么 |
|---|---|
| `HostInfoMsg.id` | 台账里随机生成的 `h-xxxxxxxx`（稳定、节点内唯一） |
| `hostname / username / os_version / cpu` | `getBasicsInfo` 的 CurrentUser / OsInfo / ProcessArch |
| `online` | 内存会话是否可用（探测失败即离线） |
| `code_type` | `引擎:加密器`，如 `godzilla:PHP_XOR_BASE64` |
| `sleep_time` | 固定 `1`（webshell 无心跳，由 master 按 1 秒模拟；凭据 TTL 由此推导） |
| `caps` | `exec,dir,download,upload` + 引擎支持分片文件面时的 `file_cred_v1,file_proto_v2` |
| `SendCommand.type` | `0xA1` 命令 / `0xA2` 进程 / `0xA4` 目录 / `0xA5` 投递 / `0xA6` 回传 / `0xA7` 删除 / `0xA9` 压缩 / `0xAA` 杀进程 / `0xB0` 重命名 / `0xB1` 建目录 / `0xB2` 执行程序 / `0x001` 退出 / `0x002` 睡眠 |
| `GetFileDir` | `0xA4` 结果的缓存，格式 `[[目录项],[文件项]]`，每项 `name*size*perm` |
| `HostExec` | `shell` / `execute` / `ls` / `push` → 翻译成 `0xA1`/`0xA4`/`0xA5` |
| `ConsoleExec` | 节点运维命令（加/删主机、文件节点路由、即时 exec/ls/cat/put/get/relay） |

任务流：`SendCommand` → **先写任务日志（凭据段脱敏）** → 返回稳定的 `task_id` →
后台按主机串行执行 → 结果回写日志 → master 用 `GetTaskResults` 轮询取回。这与
beacon 的「入队等心跳」语义一致，只是 webshell 没有心跳，任务在入队后立刻执行。

**任务内容按 master 的任务目录解析**（`docs/rpc-spec.md §7.5`），不再自造格式：

```
0xA5 投递  数据面地址|拉取凭据|落地文件名|目标目录
0xA6 回传  数据面地址|推送凭据|目标文件路径
```

字节流由**监听器自身中继**（webshell 没有出站能力）：0xA5 先由监听器从文件节点
PULL 到本地临时文件再分片写进 webshell；0xA6 由监听器分片读 webshell 后流式 PUSH
到文件节点。数据面路由登记在 `node-data/filenodes.json`——这是与内置后门的唯一
差别（内置后门把路由写死在编译期产物里）。完整设计见 **[MASTER.md](MASTER.md)**。


## 4. 目录

```
webshell-listener/
├── cmd/webshell-listener/    节点主程序（RunCLI）
├── cmd/gzl/                  哥斯拉 CLI / REPL（直接用引擎，不经 master）
├── cmd/bh/                   冰蝎 CLI（生成马 / 连接 / 读写文件）
├── engines/                  引擎抽象 + 注册表（FileStreamer/FileOps/Connector 可选接口）
│   ├── godzilla/             哥斯拉引擎：assets/client/codec/gen/param/payload/xcharset
│   ├── behinder/             冰蝎引擎：client/codec/gen/payload
│   └── xt/                   xuantong_webshell 引擎：client/codec/session/gen（LLM 对话伪装）
├── bridge/                   SDK 通讯模块（仅依赖 engines）
│   ├── service.go            19 个 RPC 装配、任务翻译
│   ├── hostops.go / proc.go  主机侧任务（0xA2/A7/A9/AA/B0/B1/B2/001/002）
│   ├── probe.go              主机信息回填
│   ├── builder.go / capability.go  载荷生成与能力清单
│   ├── relay.go / filenode.go      文件中继与路由台账
│   └── store.go / tasklog.go / console.go / hostcmd.go
├── tools/fsctl               文件节点运维客户端（put/get/stat/lm/grant）
├── tools/relaycli            不经 master 直接跑一次 0xA5/0xA6 的联调工具
├── tools/nodecli             不经 master 直接跑一次节点控制台命令
├── tools/xtcli               玄同引擎独立调试客户端
├── tools/xtgen               玄同马生成器（php/jsp/jspx/aspx/ashx/asp）
├── docs/godzilla-protocol.md 哥斯拉线协议说明
├── docs/xuantong-webshell.md 玄同引擎流量形态 / 线格式 / 实测
├── node-data/                运行时数据（首启生成，不提交）
├── config.example.json       无密钥配置模板
├── DESIGN.md                 本文（分层与设计）
└── MASTER.md                 与 master 的通讯设计与验收记录
```

## 5. 合规要点（对照 `spec/rpc/listenerworker.md`）

- 业务失败一律 `ok=false + message`，不用 `Unavailable/Internal/Unknown`（否则 master 误判节点离线）。
- 可选方法未实现时由 SDK 回 `Unimplemented`；本节点实现了 `ListHostsPaged`、`ConsoleExec`、
  `HostExec`、`Builder`（`GetBuilderMenu` + `GeneratePayload`），并在 `Features` 里声明
  `console_v1` / `host_command_v1` / `builder_v1`；横向链路 4 方法不实现（声明与实现不一致 SDK 会拒绝启动）。
- `SendCommand` 不因未知类型拒收：入队 → 执行时回报「本节点不支持该类型，可用
  `0xA1/A2/A4/A5/A6/A7/A9/AA/B0/B1/B2` + `0x001/0x002`」。
- `access_key` 不进任何 `HostInfoMsg` 字段。
- 能力清单整体采用：**只声明真正支持的操作**。结构性做不到的（`plugin.load`、`host.inject`、
  `host.term.*`、横向链路等）不声明；`host.file.*` 由 0xA5/0xA6 中继实现后已如实声明。

## 6. 与「一句话后门」的差异（后续引擎）

一句话只有命令执行，没有文件 API → 其 `Session` 的 `ListDir/ReadFile/WriteFile` 用命令拼
（`ls -la` / `base64 < file` / 分块写入），`caps` 降级为 `exec`，能力清单随之收缩。
这正是把能力声明放在引擎侧而不是 bridge 侧的原因。
