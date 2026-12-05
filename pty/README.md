# 终端节点（pty）

终端节点承载「超级终端」会话中继：浏览器与被控端各自直连本节点的终端 WebSocket 端点，节点把两条
连接对接成双向管道，**字节流不经过 master**。

- SDK 包：`sdk/ptyworker`
- 服务规范：[sdk/spec/rpc/ptyworker.md](https://github.com/pkcn445/xuantong/blob/main/sdk/spec/rpc/ptyworker.md)
- 规范标识：`pty/v1`
- 会话凭证：后门侧 32 位 hex 会话密钥 + 操作员侧 token，各自单次使用、TTL 10 分钟

## 必选方法

| 方法 | 说明 |
|---|---|
| `GetStatus` | 探活与状态透传 |
| `CreateSession` | 预建会话并铸发双侧凭证（节点 access_key 绝不下发给被控端） |
| `CloseSession` | 主动结束会话（编排失败回收） |

## 目录约定

```
pty/
  <worker-name>/
    README.md
    config.example.json
    *.go
```

## 已收录实现

| 目录 | 规范标识 | 说明 |
|---|---|---|
| — | — | 待收录 |

## 自检

```bash
gofmt -l .
go vet ./...
go test ./...
cd sdk && make workercheck ADDR=127.0.0.1:7930 KEY=<16位接入密钥> KIND=pty
```
