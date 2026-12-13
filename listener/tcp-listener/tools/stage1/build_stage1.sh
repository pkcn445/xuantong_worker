#!/bin/sh
# build_stage1.sh <stage1.c> <out.bin> <url>
# 用 Linux gcc 生成平坦 x64 PIC shellcode（Windows API 用 ms_abi 调用）。
set -e
SRC="$1"
OUT="$2"
URL="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"
TMPD="${TMPDIR:-/tmp}/xtstage_build"
mkdir -p "$TMPD"
sed "s|URLSTRING|$URL|" "$SRC" > "$TMPD/stage1_build.c"

gcc -Os -c -ffreestanding -fno-builtin -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-ident -fno-pic -fno-pie \
  -fcf-protection=none -mno-red-zone -mcmodel=small \
  -o "$TMPD/stage1.o" "$TMPD/stage1_build.c"

ld -T "$HERE/sc.ld" -o "$TMPD/stage1.elf" "$TMPD/stage1.o"
objcopy -O binary "$TMPD/stage1.elf" "$OUT"

xxd -p "$OUT" | tr -d '\n' > "$OUT.hex"
echo "bin: $(stat -c%s "$OUT") bytes"
echo "hex: $(stat -c%s "$OUT.hex") bytes"
sha256sum "$OUT"
