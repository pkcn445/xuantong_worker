// Command fsctl 是文件节点（FileWorkerService）的最小运维客户端，只用于联调：
//
//	fsctl -rpc 127.0.0.1:7920 -key <access_key> put  <bucket> <key> <本地文件>
//	fsctl -rpc 127.0.0.1:7920 -key <access_key> get  <bucket> <key> <本地文件>
//	fsctl -rpc 127.0.0.1:7920 -key <access_key> stat <bucket> <key>
//	fsctl -rpc 127.0.0.1:7920 -key <access_key> grant pull <bucket> <key> <落地文件名>
//	fsctl -rpc 127.0.0.1:7920 -key <access_key> grant push <展示文件名>
//
// grant 打出的 `地址|凭据` 就是 master 拼进 0xA5/0xA6 任务内容的前两段，可直接
// 喂给监听器控制台的 relay 命令做端到端排障。
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	pb "xuantong/sdk/proto"
)

const putChunk = 512 * 1024

func main() {
	rpcAddr := flag.String("rpc", "127.0.0.1:7920", "文件节点 gRPC 地址")
	key := flag.String("key", "", "文件节点接入密钥（16 位）")
	timeout := flag.Duration("t", 60*time.Second, "单次调用超时")
	flag.Parse()
	if *key == "" || flag.NArg() < 2 {
		usage()
	}
	args := flag.Args()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+*key)

	conn, err := grpc.NewClient(*rpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fail("拨号失败：" + err.Error())
	}
	defer conn.Close()
	cli := pb.NewFileWorkerServiceClient(conn)

	switch args[0] {
	case "put":
		need("put <bucket> <key> <本地文件>", args, 4)
		if err := putObject(ctx, cli, args[1], args[2], args[3]); err != nil {
			fail(err.Error())
		}
	case "get":
		need("get <bucket> <key> <本地文件>", args, 4)
		if err := getObject(ctx, cli, args[1], args[2], args[3]); err != nil {
			fail(err.Error())
		}
	case "stat":
		need("stat <bucket> <key>", args, 3)
		rsp, err := cli.StatObject(ctx, &pb.StatObjectReq{Bucket: args[1], Key: args[2]})
		if err != nil {
			fail(err.Error())
		}
		fmt.Printf("ok=%v message=%q size=%d filename=%q\n", rsp.GetOk(), rsp.GetMessage(), rsp.GetSize(), rsp.GetFilename())
	case "lm":
		kind := pb.FileMetaKind_FILE_META_SYNC
		if len(args) >= 2 {
			switch strings.ToLower(args[1]) {
			case "sync":
				kind = pb.FileMetaKind_FILE_META_SYNC
			case "trojan":
				kind = pb.FileMetaKind_FILE_META_TROJAN
			case "file":
				kind = pb.FileMetaKind_FILE_META_FILE
			case "plugin":
				kind = pb.FileMetaKind_FILE_META_PLUGIN
			}
		}
		rsp, err := cli.ListFileMeta(ctx, &pb.ListFileMetaReq{Kind: kind})
		if err != nil {
			fail(err.Error())
		}
		for _, m := range rsp.GetItems() {
			fmt.Printf("%s\t%s\t%s\t%d\t%s\n", m.GetId(), m.GetFilename(), m.GetSizeText(), m.GetSize(), m.GetKey())
		}
	case "grant":
		if len(args) < 3 {
			usage()
		}
		switch args[1] {
		case "pull":
			need("grant pull <bucket> <key> <落地文件名>", args, 5)
			rsp, err := cli.GrantTransfer(ctx, &pb.GrantTransferReq{
				Direction: pb.TransferDirection_TRANSFER_PULL,
				Bucket:    args[2], ObjectKey: args[3], Filename: args[4], TtlSeconds: 900,
			})
			if err != nil {
				fail(err.Error())
			}
			if !rsp.GetOk() {
				fail("授权失败：" + rsp.GetMessage())
			}
			fmt.Printf("%s|%s\n", rsp.GetBeaconAddr(), rsp.GetCredential())
		case "push":
			need("grant push <展示文件名>", args, 3)
			rsp, err := cli.GrantTransfer(ctx, &pb.GrantTransferReq{
				Direction: pb.TransferDirection_TRANSFER_PUSH,
				Filename:  args[2], TtlSeconds: 900,
			})
			if err != nil {
				fail(err.Error())
			}
			if !rsp.GetOk() {
				fail("授权失败：" + rsp.GetMessage())
			}
			fmt.Printf("%s|%s\n", rsp.GetBeaconAddr(), rsp.GetCredential())
		default:
			usage()
		}
	default:
		usage()
	}
}

func putObject(ctx context.Context, cli pb.FileWorkerServiceClient, bucket, key, local string) error {
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	stream, err := cli.PutObject(ctx)
	if err != nil {
		return err
	}
	buf := make([]byte, putChunk)
	var off int64
	for {
		n, rerr := io.ReadFull(f, buf)
		last := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if n > 0 || last {
			if err := stream.Send(&pb.PutChunk{
				Bucket: bucket, Key: key, Offset: off, Data: buf[:n], Last: last,
				Filename: baseName(local),
			}); err != nil {
				return err
			}
			off += int64(n)
		}
		if last {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	rsp, err := stream.CloseAndRecv()
	if err != nil {
		return err
	}
	if !rsp.GetOk() {
		return fmt.Errorf("写入失败：%s", rsp.GetMessage())
	}
	fmt.Printf("put ok bucket=%s key=%s size=%d（本地 %d）\n", rsp.GetBucket(), rsp.GetKey(), rsp.GetSize(), st.Size())
	return nil
}

func getObject(ctx context.Context, cli pb.FileWorkerServiceClient, bucket, key, local string) error {
	stream, err := cli.GetObject(ctx, &pb.GetObjectReq{Bucket: bucket, Key: key})
	if err != nil {
		return err
	}
	f, err := os.Create(local)
	if err != nil {
		return err
	}
	defer f.Close()
	var total int64
	for {
		ch, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if _, err := f.Write(ch.GetData()); err != nil {
			return err
		}
		total += int64(len(ch.GetData()))
		if ch.GetLast() {
			break
		}
	}
	fmt.Printf("get ok %s（%d 字节）\n", local, total)
	return nil
}

func baseName(p string) string {
	p = strings.TrimRight(p, `/\`)
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func need(usage string, args []string, n int) {
	if len(args) < n {
		fail("用法: fsctl " + usage)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `用法:
  fsctl -rpc 127.0.0.1:7920 -key <access_key> put   <bucket> <key> <本地文件>
  fsctl -rpc 127.0.0.1:7920 -key <access_key> get   <bucket> <key> <本地文件>
  fsctl -rpc 127.0.0.1:7920 -key <access_key> stat  <bucket> <key>
  fsctl -rpc 127.0.0.1:7920 -key <access_key> lm    [sync|trojan|file|plugin]
  fsctl -rpc 127.0.0.1:7920 -key <access_key> grant pull <bucket> <key> <落地文件名>
  fsctl -rpc 127.0.0.1:7920 -key <access_key> grant push <展示文件名>`)
	os.Exit(2)
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
