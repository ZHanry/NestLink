#!/usr/bin/env bash
# Single-command installer. The release archive is verified before any extraction.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || { echo "请使用 sudo bash 运行。" >&2; exit 1; }
[[ $# == 1 || $# == 2 ]] || { echo "用法：sudo bash install.sh [--external] console.example.com" >&2; exit 1; }
version=2.5.0
tag=${NESTLINK_RELEASE:-v$version}
[[ $tag == "v$version" || $tag =~ ^v2\.5\.0-rc\.[1-9][0-9]*$ ]] || { echo "不支持的版本标签。" >&2; exit 1; }
file="NestLink-$version-server.tar.gz"
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
fetch() { curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 --connect-timeout 15 "$@"; }
fetch "https://api.github.com/repos/ZHanry/NestLink/releases/tags/$tag" -o meta.json
expected=$(python3 -I -c '
import json,re,sys
meta=json.load(open("meta.json"))
asset=next(a for a in meta["assets"] if a["name"]==sys.argv[1])
digest=asset.get("digest") or ""
if not re.fullmatch("sha256:[0-9a-f]{64}",digest): sys.exit("缺少安装包 SHA-256")
print(digest[7:])' "$file")
fetch "https://github.com/ZHanry/NestLink/releases/download/$tag/$file" -o "$file"
printf '%s  %s\n' "$expected" "$file" | sha256sum --check --strict -
tar --no-same-owner -xzf "$file"
bash "NestLink-$version-server/install.sh" "$@"
