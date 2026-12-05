# 代理节点（proxy）

代理节点提供端口转发与隧道：支持 `mode=port`（固定目标）与 `mode=socks5`（RFC1928 动态目标），
三种出口（后门 / 节点本机 / 代理节点互联通道），以及横向 `OPEN(connect)` 中继与代理 TOP 编排。

- SDK 包：`sdk/proxyworker`
- 服务规范：[sdk/spec/rpc/proxyworker.md](https://github.com/pkcn445/xuantong/blob/main/sdk/spec/rpc/proxyworker.md)
- 规范标识：`proxy/v1`
- 安全边界：转发端口对公网开放，外部客户端必须凭客户端凭据换一张绑定源 IP 的短期票据，或使用
  SOCKS5 用户名 / 口令；裸露的转发端口等同于开放中继

## 必选方法

| 方法 | 说明 |
|---|---|
| `GetStatus` | 探活与状态透传 |
| `CreateForward` | 创建/幂等重试转发（铸发 16 位转发 key） |
| `CloseForward` | 关闭监听并清理隧道 |
| `RemoveForward` | 关停并删除记录（回滚/清理） |
| `ListForwards` | 转发列表（不含 key） |
| `SetForwardRemark` | 修改备注 |
| `GetForwardTask` | 重新下发：取回任务内容 |

## 可选方法

| 方法 | 能力 |
|---|---|
| `GetClientKey` | 取回外部客户端凭据 |
| `ProbePort` | 推荐 / 校验监听端口 |
| `ProbeForwardTarget` | 经 SOCKS5 转发探测目标 |
| `CreateUpstreamLink` / `ListUpstreamLinks` / `RemoveUpstreamLink` | 代理节点互联通道 |

旧节点回 `UNIMPLEMENTED` 时 master 按可选能力降级，不写台账离线原因。

## 目录约定

```
proxy/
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
cd sdk && make workercheck ADDR=127.0.0.1:7950 KEY=<16位接入密钥> KIND=proxy
```
