#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $# != 2 ]]; then echo "usage: package.sh BINARY_DIRECTORY OUTPUT_DIRECTORY" >&2; exit 2; fi
version=$(cat VERSION)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
out="$2"
mkdir -p "$out"
out=$(realpath "$out")
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
root="$temp/NestLink-$version-server"
mkdir -p "$root/bin" "$root/web" "$root/licenses"
for arch in amd64 arm64; do
    binary="$1/nestlink-server-$arch"
    test -s "$binary"
    machine=$(LC_ALL=C readelf -h "$binary" | grep 'Machine:')
    case "$arch:$machine" in
        amd64:*X86-64*|arm64:*AArch64*) ;;
        *) echo "Unexpected architecture for $binary" >&2; exit 1;;
    esac
    install -m755 "$binary" "$root/bin/$arch"
done
install -m644 VERSION LICENSE packaging/server/nestlink.service packaging/server/gateway.py "$root/"
install -m755 packaging/server/{install,uninstall}.sh "$root/"
install -m644 web/{index.html,style.css,app.js,channel.js,remote.js,exchange.js,logon.js,logon-worker.js} brand/icon.svg "$root/web/"
install -m644 build/login/{winlogin.js,winlogin_bg.wasm} "$root/web/"
install -m644 build/login/NOTICE.txt "$root/licenses/browser-login.txt"
install -m644 /usr/share/doc/libboost1.83-dev/copyright "$root/licenses/boost.txt"
install -m644 /usr/share/doc/nlohmann-json3-dev/copyright "$root/licenses/json.txt"
(
    cd "$root"
    find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS
    sha256sum --check --quiet SHA256SUMS
)
tar -C "$temp" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$out/NestLink-$version-server.tar.gz" "NestLink-$version-server"
