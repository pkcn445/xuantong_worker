# 常用目标：fmt / vet / test / build（linux/amd64）/ package（xt-package/1 安装包）
#
# 前置：SDK 已放到仓库根的 sdk/（见 README §0；仓库 .gitignore 已忽略 /sdk/）。

GO ?= go
BIN ?= xt-listener
OUT ?= dist
ASSET ?= $(OUT)/tarball

.PHONY: all fmt vet test check build package render sdk clean

all: check package

fmt:
	@ out="$$(gofmt -l .)"; if [ -n "$$out" ]; then \
		echo "gofmt 未通过（先执行 gofmt -w）："; echo "$$out"; exit 1; \
	fi

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

check: fmt vet test

# Linux/amd64 节点二进制（部署用）
build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -ldflags "-s -w" -o $(OUT)/$(BIN) .

# 打 xt-package/1 标准安装包（dist/listener_tcp-v<版本>-linux-amd64.tar.gz）
package:
	GO="$(GO)" bash packaging/package.sh

# 安装前预览：只渲染 config.json / tcp.json / systemd 单元，不碰系统
render:
	rm -rf $(OUT)/render
	sh packaging/install.sh --render-only $(OUT)/render
# 检查 SDK 放置是否正确
sdk:
	@ if [ ! -f ../../sdk/go.mod ]; then \
		echo "缺少 SDK：把 SDK 放到仓库根 sdk/（见 README §0）"; exit 1; \
	fi
	@ echo "SDK 就绪：../../sdk"

clean:
	rm -rf $(OUT)
