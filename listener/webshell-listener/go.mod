module xuantong/webshelllistener

go 1.27

require (
	golang.org/x/text v0.44.0
	google.golang.org/grpc v1.85.0
	xuantong/sdk v0.0.0-00010101000000-000000000000
)

require (
	github.com/google/uuid v1.6.0 // indirect
	github.com/pborman/uuid v1.2.1 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261116203732-fd2c7689a808 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

// SDK 不随本仓库提交：构建前把 SDK 放到仓库根的 sdk/（见 README §0），
// 各 worker 的 go.mod 通过这里的 replace 引用它。
replace xuantong/sdk => ../../sdk
