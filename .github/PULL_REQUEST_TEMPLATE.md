## 变更内容

<!-- 一句话说明这个 PR 做了什么 -->

## 类型

- [ ] 新增 worker 节点实现
- [ ] 修复现有实现
- [ ] 文档 / 示例
- [ ] 其它

## 关联

- 节点类型（listener / pty / file / nc / proxy）：
- 规范标识（如 `tcp/v1`、`pty/v1`）：
- 关联 issue：

## 自检

- [ ] `gofmt` / `go vet ./...` / `go test ./...` 通过
- [ ] 运行中的节点通过 `workercheck` 黑盒检查
- [ ] README 与 `config.example.json` 已同步（端口、能力清单、必选/可选方法）
- [ ] 未提交密钥、`key.txt`、数据库、本地配置或日志
