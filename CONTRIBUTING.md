# 贡献指南

本仓库的代码提交标准与主仓 [pkcn445/xuantong](https://github.com/pkcn445/xuantong) 一致。
新增 worker 实现、修复缺陷或完善文档，都按下面的流程提交。

## 1. 提交流程

1. Fork 本仓库到自己的账号；
2. 从 `main` 拉分支：`git switch -c feat/listener-my-worker`；
3. 开发、自检、更新文档（见下）；
4. 向本仓 `main` 发起 Pull Request；
5. 至少 1 个 approval、review 对话全部解决后合并；合并后删除分支。

`main` 已开启分支保护：要求 PR、要求 1 个 approval、新提交会 dismiss 旧 approval、禁止强推与
删除、必须解决 review 对话。管理员保留 bypass 权限，用于紧急修复。

## 2. 分支与提交信息

- 分支：`feat/<type>-<name>`、`fix/<type>-<name>`、`docs/<topic>`、`chore/<topic>`；
- 提交信息沿用主仓的 Conventional Commits 风格：
  - `feat(listener): 新增 tcp 行协议监听器`
  - `fix(file): 修复 GrantTransfer 过期时间计算`
  - `docs: 补充 proxy 节点配置说明`

## 3. 目录与文档规范

- 一个实现一个子目录（见主 README「目录约定」）；
- 实现目录必须包含 `README.md`（协议、端口、能力清单、必选/可选方法、配置字段）与
  `config.example.json`（无密钥模板）；
- 多实现共用代码放到该类型目录下的 `internal/` 或 `pkg/`，不要跨类型共享；
- 新增可选方法/能力时，在 README 与 `capability_json` 中同步声明。

## 4. 代码质量

Go 实现提交前运行：

```bash
gofmt -l .
go vet ./...
go test ./...
```

启动节点后做黑盒合规检查（SDK 的 `workercheck`）：

```bash
cd sdk && make workercheck ADDR=127.0.0.1:7900 KEY=<16位接入密钥> KIND=listener
```

要求：

- 编译通过、`go vet` 无告警、单测覆盖关键解析与状态逻辑；
- gRPC 方法集与服务规范一致（必选方法齐全；可选方法可缺省并回 `UNIMPLEMENTED`）；
- 错误处理与超时：节点侧限时先于 master 调用方超时；业务失败不滥用 gRPC 错误码；
- 日志不输出密钥、token、任务正文等敏感内容；
- 配置读写沿用 SDK 的 `workersdk`（`config.json` + `key.txt`，权限 0600）。

## 5. 安全与合规

- 不提交密钥、`key.txt`、`*.db`、证书、本地配置与日志（`.gitignore` 已覆盖）；
- 示例配置必须是无密钥模板；
- 提交内容仅用于授权测试环境，不得包含真实目标信息或第三方凭据。

## 6. 评审关注点

- 协议与兼容性：是否破坏既有方法/字段语义；
- 并发与资源：连接、goroutine、临时文件是否释放；
- 安全：输入校验、路径穿越、命令注入、日志脱敏；
- 可运维性：端口/配置是否有文档、启动失败是否有可读错误。

## 7. 许可证

贡献代码默认以 [MIT](LICENSE) 许可证授权。
