#!/usr/bin/env bash
# Single-command installer. The release archive is verified before any extraction.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || { echo "请使用 sudo bash 运行。" >&2; exit 1; }
[[ $# == 1 || $# == 2 ]] || { echo "用法：sudo bash install.sh [--external] console.example.com" >&2; exit 1; }
version=1.1.0
tag=v$version
file="NestLink-$version-ubuntu-server.tar.gz"
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
fetch() { curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 --connect-timeout 15 "$@"; }
api=https://api.github.com/repos/ZHanry/NestLink/releases
fetch "$api/tags/$tag" -o meta.json
metadata=$(python3 -I -c '
import json,re,sys
meta=json.load(open("meta.json"))
if meta.get("tag_name") != sys.argv[2]: sys.exit("发布版本不匹配")
asset=next((a for a in meta["assets"] if a["name"] == sys.argv[1]), None)
if not asset or type(asset.get("id")) is not int or asset["id"] < 1: sys.exit("未找到服务端安装包")
digest=asset.get("digest") or ""
if not re.fullmatch("sha256:[0-9a-f]{64}",digest): sys.exit("缺少安装包 SHA-256")
print(asset["id"],digest[7:])' "$file" "$tag")
read -r asset expected <<<"$metadata"
fetch -H 'Accept: application/octet-stream' "$api/assets/$asset" -o "$file"
printf '%s  %s\n' "$expected" "$file" | sha256sum --check --strict -
tar --no-same-owner -xzf "$file"
bash "NestLink-$version-server/install.sh" "$@"
