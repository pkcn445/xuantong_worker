# 文件管理节点（file）

文件节点提供七桶对象存储（`temp` / `sync` / `plugin` / `trojan` / `shellcode` / `file` / `cred`），
操作员数据面与被控端数据面直传（**字节流不经过 master**），另提供 curl 一次性上传与平台级凭据本。

- SDK 包：`sdk/fileworker`
- 服务规范：[sdk/spec/rpc/fileworker.md](https://github.com/pkcn445/xuantong/blob/main/sdk/spec/rpc/fileworker.md)
- 规范标识：`file/v1`
- 可选能力：`cred_store_v1`、`fs_proto_v2`、`cred_handshake_v1`（在 `capability_json` / `meta_json.features` 声明）

## 必选方法

| 方法 | 说明 |
|---|---|
| `GetStatus` | 探活与状态透传（存储占用、各桶计数） |
| `PutObject` / `GetObject` | 流式上传 / 下载 |
| `StatObject` / `DeleteObject` / `ListObjects` | 对象元数据、删除、列举 |
| `GetPluginMeta` / `ListFileMeta` / `DeleteFileMeta` / `RegisterFileMeta` | 插件元数据与文件元数据 |
| `GrantTransfer` | 一次性直传凭据（PUSH/PULL，绑定分区与元数据类别） |
| `GrantOperatorAccess` | 操作员临时凭证（带权限点清单） |
| `GrantCurlUpload` / `ListCurlUploads` / `RevokeCurlUpload` | curl 一次性上传凭证 |
| `ProcessPlugin` | 插件包加工登记（BOF / PE / ELF） |
| `PutCredential` / `ListCredentials` / `GetCredential` / `DelCredential` | 平台级凭据本（`cred` 桶） |

## 可选能力

- `cred_store_v1`：声明凭据本四个方法可用；
- `fs_proto_v2`：文件面协议 v2；
- `cred_handshake_v1`：凭据握手。

能力缺失时 master 按可选能力降级，不写台账离线原因。

## 目录约定

```
file/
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
cd sdk && make workercheck ADDR=127.0.0.1:7920 KEY=<16位接入密钥> KIND=file
```
