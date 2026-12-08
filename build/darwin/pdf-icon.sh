#!/bin/sh
# Makes build/darwin/pdf-icon.png and pdf-icon.icns (the PDF document icon)
# from pdf-icon.swift. Usage: sh build/darwin/pdf-icon.sh
set -eu
cd "$(dirname "$0")"
swift pdf-icon.swift pdf-icon.png
set_dir=$(mktemp -d)/pdf-icon.iconset
mkdir -p "$set_dir"
for s in 16 32 128 256 512; do
	sips -z $s $s pdf-icon.png --out "$set_dir/icon_${s}x${s}.png" >/dev/null
	sips -z $((s * 2)) $((s * 2)) pdf-icon.png --out "$set_dir/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns -o pdf-icon.icns "$set_dir"
rm -rf "$(dirname "$set_dir")"
