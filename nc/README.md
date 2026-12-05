# NC 节点（nc）

NC 节点接管裸 TCP 反弹 shell：在配置的多个裸 TCP 端口上监听，连接级主机记录 + 离线历史 + 备注；
操作员终端凭证单次使用、单主机单占用，浏览器直连本节点终端 WebSocket（**字节流不经过 master**）。

- SDK 包：`sdk/ncworker`
- 服务规范：[sdk/spec/rpc/ncworker.md](https://github.com/pkcn445/xuantong/blob/main/sdk/spec/rpc/ncworker.md)
- 规范标识：`nc/v1`
- 接入凭据：反弹连接首行须带 `XVB1 <token>`，未带凭据的连接不被登记

## 必选方法

| 方法 | 说明 |
|---|---|
| `GetStatus` | 探活与状态透传 |
| `ListHosts` | 主机列表（含离线历史） |
| `SetHostRemark` | 修改主机备注 |
| `CloseHost` | 下线：关闭裸 TCP 并置离线 |
| `RemoveHost` | 删除离线记录 |
| `CreateOperatorSession` | 铸发一次性操作员终端凭证并预占主机 |

## 可选方法

| 方法 | 能力 |
|---|---|
| `ReleaseOperatorSession` | 释放未挂载的待接入预占（挂载失败时 master 自动释放） |
| `CreateAccessCredential` | 铸发一次性反弹接入凭据 |

新增可选方法不提升 `nc/v1` 规范标识；旧节点回 `UNIMPLEMENTED` 时 master 按可选能力降级。

## 目录约定

```
nc/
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
cd sdk && make workercheck ADDR=127.0.0.1:7940 KEY=<16位接入密钥> KIND=nc
```
