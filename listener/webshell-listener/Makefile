# 常用目标：fmt / vet / test / build（节点与两个引擎 CLI）
#
# 前置：SDK 已放到仓库根的 sdk/（见 README §0；仓库 .gitignore 已忽略 /sdk/）。
GO ?= go
BIN ?= webshell-listener
VERSION := $(shell tr -d ' \t\r\n' < VERSION)

.PHONY: all fmt vet test check build build-linux cli package clean

all: check

fmt:
	@ out="$$(gofmt -l .)"; if [ -n "$$out" ]; then \
		echo "gofmt 未通过（先执行 gofmt -w）："; echo "$$out"; exit 1; \
	fi

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

check: fmt vet test

# 本机节点二进制（版本号注入，与 VERSION 一致）
build:
	$(GO) build -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/webshell-listener

# Linux/amd64 节点二进制（部署到跳板/Linux 用）
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/webshell-listener

# 引擎 CLI（哥斯拉 / 冰蝎 / 联调工具）
cli:
	$(GO) build -o gzl ./cmd/gzl
	$(GO) build -o bh ./cmd/bh
	$(GO) build -o fsctl ./tools/fsctl
	$(GO) build -o relaycli ./tools/relaycli
	$(GO) build -o nodecli ./tools/nodecli

# xt-package/1 标准安装包（linux/amd64，产物在 dist/）
package:
	sh packaging/package.sh

clean:
	rm -f $(BIN) gzl bh fsctl relaycli nodecli xtcli xtgen
