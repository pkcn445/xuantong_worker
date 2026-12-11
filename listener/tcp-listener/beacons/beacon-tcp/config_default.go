package main

// embeddedConfigValue 是编译期注入配置的缺省值（空 = 不注入）。
//
// 监听器节点编译横向叶子载荷时，会用 `-overlay` 把本文件替换成一份带真实值的
// 副本（见 SDK/examples/listener-tcp/builder.go）。
//
// 为什么不用 `-ldflags "-X main.embeddedConfig=..."`：那样配置会出现在编译进程
// 的命令行里，而 /proc/<pid>/cmdline 默认对同机所有用户可读——PSK 与 per-link
// link_key 会在编译的那几秒里被本机任意用户抄走。overlay 走文件，不经 argv。
//
// 换句话说：这里放的是**空值**，真实值只存在于构建器生成的临时文件里。
const embeddedConfigValue = ""
