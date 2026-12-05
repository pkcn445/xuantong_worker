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
| — | — | 待收录 |

## 自检

```bash
gofmt -l .
go vet ./...
go test ./...
cd sdk && make workercheck ADDR=127.0.0.1:7900 KEY=<16位接入密钥> KIND=listener
```
