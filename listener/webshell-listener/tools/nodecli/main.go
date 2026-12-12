// Command nodecli 直接向监听器节点发一条控制台命令（不经 master）。
//
// 用途：
//   - 联调节点的 ConsoleExec（平台上叫「节点控制台」，这里少一层平台转发）；
//   - 批量灌主机（host-add behinder …）做验证。
//
// 用法：
//
//	nodecli -addr 127.0.0.1:7980 -key <access_key> -cmd "host-add behinder http://… pass php 备注"
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"

	pb "xuantong/sdk/proto"
	"xuantong/sdk/rpcclient"
)

func main() {
	var (
		addr = flag.String("addr", "127.0.0.1:7980", "节点 gRPC 地址")
		key  = flag.String("key", "", "节点 access_key")
		cmd  = flag.String("cmd", "", "要执行的控制台命令")
	)
	flag.Parse()

	if *key == "" || *cmd == "" {
		fmt.Fprintln(os.Stderr, "用法: nodecli -addr <host:port> -key <access_key> -cmd \"<控制台命令>\"")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	err := rpcclient.Call(ctx, *addr, *key, func(conn *grpc.ClientConn) error {
		c := pb.NewListenerWorkerServiceClient(conn)
		rsp, err := c.ConsoleExec(ctx, &pb.ConsoleExecReq{Command: *cmd, Operator: "nodecli"})
		if err != nil {
			return err
		}
		fmt.Print(rsp.GetMessage())
		if rsp.GetOutput() != "" {
			fmt.Print(rsp.GetOutput())
		}
		if !rsp.GetOk() {
			os.Exit(1)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "调用失败:", err)
		os.Exit(1)
	}
}
