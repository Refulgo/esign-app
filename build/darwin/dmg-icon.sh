#!/bin/sh
# Makes build/darwin/dmg-icon.png and dmg-icon.icns (the .dmg file's icon)
# from dmg-icon.swift. Usage: sh build/darwin/dmg-icon.sh
set -eu
cd "$(dirname "$0")"
swift dmg-icon.swift dmg-icon.png
set_dir=$(mktemp -d)/dmg-icon.iconset
mkdir -p "$set_dir"
for s in 16 32 128 256 512; do
	sips -z $s $s dmg-icon.png --out "$set_dir/icon_${s}x${s}.png" >/dev/null
	sips -z $((s * 2)) $((s * 2)) dmg-icon.png --out "$set_dir/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns -o dmg-icon.icns "$set_dir"
rm -rf "$(dirname "$set_dir")"
