# 监听器节点（listener）

监听器节点是**协议中立**的：master 不关心监听器与后门之间使用什么协议、传输与加密，只通过
`ListenerWorkerService` 下发指令、管理主机台账、取回结果。内置实现是 `http_bind_worker`
（`http/v1`，HTTP 轮询），第三方可以实现 `tcp/v1`、`dns/v1` 等自己的协议。

- SDK 包：`sdk/listenerworker`
- 服务规范：[sdk/spec/rpc/listenerworker.md](https://github.com/pkcn445/xuantong/blob/main/sdk/spec/rpc/listenerworker.md)
- 规范标识：内置 `http/v1`；第三方在 `WorkerStatus.spec` 中自声明
- 示例：`sdk/examples/listener-tcp`（配套 `sdk/examples/beacon-tcp`）

## 必选方法

| 方法 | 说明 |
|---|---|
| `GetStatus` | 探活与状态透传（在线主机数、队列任务数、uptime、spec、capability_json） |
| `ListHosts` | 本节点全部上线主机 |
| `GetHostInfo` | 单主机详情（含进程/目录缓存） |
| `RemoveHost` | 移除主机 |
| `SetHostRemark` | 修改主机备注 |
| `SendCommand` | 命令中转：翻译成任务入本地队列 |
| `GetTaskResults` | 结果代理：master 查看时拉取 |
| `ClearTaskResults` | 清空任务结果 |
| `GetFileDir` | 目录缓存读取 |
| `GetBuilderMenu` | 后门生成菜单（编译能力探测） |
| `GeneratePayload` | 生成载荷 |
| `ModConfig` | 修改回连地址等配置 |

## 可选方法

| 方法 | 能力 |
|---|---|
| `ListHostsPaged` | 节点侧分页（超大主机集合） |
| `ConsoleExec` | 节点控制台命令（`ConsoleProvider` 注册命令集） |
| `HostExec` | 主机后门指令（`HostCommandProvider`：`shell` / `execute` / `help` + 扩展） |
| `CreateLateralLink` / `RevokeLateralLink` / `ListLateralLinks` / `GetLateralTask` | 横向链路管理（`LateralProvider`） |

## 目录约定

```
listener/
  <worker-name>/
    README.md
    config.example.json
    *.go
```

## 已收录实现

| 目录 | 协议 / 规范标识 | 说明 |
|---|---|---|
| [`tcp-listener/`](tcp-listener/) | `tcp/v1`（XTLP/1 over TCP，AES-256-GCM） | 生产取向 TCP 监听器：主机台账与任务队列、节点控制台（含 payload 下载服务）、后门指令集、文件投递/回传、注入/克隆（Windows x64/x86 目标）/终止进程/端口转发/文件治理、横向链路与载荷生成；**配套后门源码（`beacons/beacon-tcp/`）与线协议模块（`beacons/tcpproto/`）随实现目录收录并打进安装包**。标准安装包见 [release `listener_tcp`](https://github.com/pkcn445/xuantong_worker/releases) |
| [`webshell-listener/`](webshell-listener/) | `webshell/v1`（WebShell 引擎：哥斯拉 / 冰蝎 / 玄同） | WebShell 监听器 **1.0.0**：把哥斯拉（14 加密器 × 4 语言）、冰蝎（php/jsp/jspx/aspx/ashx/asp）与玄同 xuantong_webshell（六种脚本，流量伪装成 LLM 流式对话，生成即随机混淆）马接成标准监听器——主机台账、命令/进程/目录/文件任务、文件中继（0xA5/0xA6，字节不经 master）、Builder 生成 14+6+4 种载荷；**三个引擎的加密器与载荷模板随实现目录内嵌收录**，主机添加拆成 `gsl-host-add` / `bx-host-add` / `xt-host-add`，另含 `gzl` / `bh` / `xtcli` 引擎 CLI 与 [`docs/xuantong-webshell.md`](webshell-listener/docs/xuantong-webshell.md)。标准安装包见 release [`listener_webshell`](https://github.com/pkcn445/xuantong_worker/releases/tag/listener_webshell) |

> 收录实现的 SDK 源码**不随本仓库提交**：各实现目录的 `go.mod` 通过 `replace xuantong/sdk => ../../sdk`
> 引用放在仓库根的 `sdk/`（不提交，见根 README「开发一个 worker」）。

> 开发新监听器时的免杀 / 反检测加固，可参考
> [`docs/tcp-listener-evasion-guide.md`](../docs/tcp-listener-evasion-guide.md)：包含可复用的后门模板清单、
> 生成器契约、网络侧检测面、验证方法与其他监听器验收检查单。

## 自检

```bash
gofmt -l .
go vet ./...
go test ./...
cd sdk && make workercheck ADDR=127.0.0.1:7900 KEY=<16位接入密钥> KIND=listener
```
