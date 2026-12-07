#!/usr/bin/env bash
# 编译 macOS 本地 OCR 桥（Vision.framework，系统自带）
# 产物：src/hygiene/ocr/bin/ocr-vision（已 gitignore，不进仓库）
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/bin"
if ! command -v swiftc >/dev/null 2>&1; then
  echo "❌ 找不到 swiftc。macOS 需要 Xcode 命令行工具：xcode-select --install" >&2
  exit 1
fi
swiftc -O "$DIR/vision.swift" -o "$DIR/bin/ocr-vision"
echo "✅ 已编译: $DIR/bin/ocr-vision"
