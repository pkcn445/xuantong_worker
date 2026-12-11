module xuantong/tcplistener

go 1.27

require (
	golang.org/x/text v0.44.0
	google.golang.org/protobuf v1.36.12
	xuantong/sdk v0.0.0
	xuantong/tcpproto v0.0.0
)

require (
	github.com/google/uuid v1.6.0 // indirect
	github.com/pborman/uuid v1.2.1 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261116203732-fd2c7689a808 // indirect
	google.golang.org/grpc v1.85.0 // indirect
)

// Worker SDK 不随本仓库提交（避免把 SDK 源码/依赖混进节点实现）。
// 构建前把 SDK 放到仓库根的 sdk/ 目录（见 README「构建」），路径即下面的 replace：
//   <repo>/sdk              ← SDK 模块根（go.mod 里 module xuantong/sdk）
//
// 线协议模块（module xuantong/tcpproto）属于本节点实现，随实现目录收录在
// beacons/tcpproto/（配套后门同目录引用，不再依赖 SDK 交付包里的副本）。
replace xuantong/sdk => ../../sdk

replace xuantong/tcpproto => ./beacons/tcpproto
