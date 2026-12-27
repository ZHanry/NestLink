#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd "$(dirname "$(realpath "$0")")"
die() { echo "NestLink: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "请使用 sudo 运行安装程序。"
mode=auto
if [[ ${1:-} == --external ]]; then mode=external; shift; fi
[[ $# == 1 ]] || die "用法：sudo bash install.sh [--external] console.example.com"
domain=$1
source /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || die "需要 Ubuntu 24.04 LTS。"
[[ -d /run/systemd/system ]] || die "需要运行 systemd。"
arch=$(dpkg --print-architecture)
[[ $arch == amd64 || $arch == arm64 ]] || die "需要 x64 或 ARM64。"
sha256sum --check --quiet SHA256SUMS || die "安装包文件校验失败。"
command -v python3 >/dev/null || die "需要 Ubuntu 的 python3 软件包。"
exec 9>/run/nestlink-install.lock
flock -n 9 || die "已有安装任务。"
cfg=/etc/nestlink
app=/usr/lib/nestlink
state=/var/lib/nestlink
unit=/etc/systemd/system/nestlink.service
caddyfile=/etc/caddy/Caddyfile
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
python3 -I gateway.py generate "$scratch" "$domain" || die "请输入有效的域名，不带 https:// 和路径。"
install_application() {
    local target=$1
    install -d -m755 "$target" "$target/web" "$target/licenses"
    install -m755 "bin/$arch" "$target/nestlink-server"
    install -m644 VERSION LICENSE gateway.py "$target/"
    install -m755 uninstall.sh "$target/"
    install -m644 web/* "$target/web/"
    install -m644 licenses/* "$target/licenses/"
}

installation="nestlink-direct $domain $(cat VERSION)"
if [[ -e $state || -L $state ]]; then
    [[ -d $state && ! -L $state && -f $state/.nestlink && ! -L $state/.nestlink &&
       -f $state/nestlink.db && ! -L $state/nestlink.db && -s $state/nestlink.db ]] ||
        die "数据目录不完整，已保留原文件。"
    [[ $(cat "$state/.nestlink") == "$installation" ]] ||
        die "$state 中已有其他部署的数据，已保留。请先备份并使用独立的安装环境。"
fi
if [[ -f $state/.nestlink && -f $cfg/installed && -f $app/VERSION && $(cat "$app/VERSION") == "$(cat VERSION)" && $(cat "$cfg/installed") == "$domain $mode" ]]; then
    systemctl start nestlink.service
    python3 -I gateway.py health "$cfg/server.json"
    echo "NestLink $(cat VERSION) 正在运行 https://$domain"
    exit 0
fi
for target in "$cfg" "$app" "$unit"; do
    [[ ! -e $target && ! -L $target ]] || die "$target 已存在。请先核对原有部署，不会覆盖配置。"
done
if getent passwd nestlink >/dev/null; then
    [[ $(id -u nestlink) -ne 0 && $(id -gn nestlink) == nestlink &&
       $(getent passwd nestlink | cut -d: -f6-7) == /var/lib/nestlink:/usr/sbin/nologin ]] ||
        die "现有 nestlink 用户的权限不符合要求。"
elif getent group nestlink >/dev/null; then
    die "已有未识别的 nestlink 用户组。"
fi
if ! command -v ss >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends iproute2
fi
busy() { ss -H -ltn "sport = :$1" | grep -q .; }
busy 28747 && die "本机端口 28747 已被占用。"
packages=()
for package in libsqlite3-0 libssl3t64 libstdc++6 ca-certificates; do
    dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null | grep -qx installed || packages+=("$package")
done
if [[ $mode == auto ]] && ! command -v caddy >/dev/null; then
    if busy 80 || busy 443 || [[ -e $caddyfile ]]; then
        die "80/443 或网关配置已被使用。保留现有网关，请用 --external 安装主体。"
    fi
    packages+=(caddy)
    fresh_gateway=1
fi
if ((${#packages[@]})); then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends "${packages[@]}"
fi
if [[ $mode == auto ]]; then
    if [[ ${fresh_gateway:-0} == 1 ]]; then
        systemctl enable --now caddy
    fi
    [[ -f $caddyfile && ! -L $caddyfile ]] && id caddy >/dev/null 2>&1 &&
        systemctl is-active --quiet caddy && [[ $(systemctl show -p User --value caddy) == caddy ]] &&
        [[ $(systemctl show -p ExecStart --value caddy) == *"/etc/caddy/Caddyfile"* ]] ||
        die "现有网关不是标准系统 Caddy。请使用 --external 保留原网关。"
    python3 -I gateway.py check-live "$caddyfile" "$domain" ||
        die "没有改动现有 Caddy。请核对运行配置，或使用 --external。"
    cp -p -- "$caddyfile" "$scratch/original"
    python3 -I gateway.py merge "$caddyfile" "$scratch/next"
fi

if ! id nestlink >/dev/null 2>&1; then
    useradd --system --home-dir "$state" --shell /usr/sbin/nologin --user-group nestlink
fi
registered=0
replaced=0
rollback() {
    local code=$?
    trap - EXIT
    set +e
    if [[ $code != 0 && $registered == 1 ]]; then
        if [[ $replaced == 1 ]]; then
            if ! cmp -s "$scratch/next" "$caddyfile"; then
                echo "网关文件在安装期间已变更，请核对 $cfg/original 和 $caddyfile。" >&2
                rm -rf -- "$scratch"; exit "$code"
            fi
            cp -p -- "$scratch/original" "$caddyfile"
            systemctl reload caddy || { echo "请检查网关，已保留安装文件。" >&2; rm -rf -- "$scratch"; exit "$code"; }
        fi
        systemctl disable --now nestlink.service >/dev/null 2>&1
        rm -f -- "$unit"
        rm -rf -- "$cfg" "$app"
        systemctl daemon-reload
        echo "已回退本次安装，保留数据库和初始密码。" >&2
    fi
    rm -rf -- "$scratch"
    exit "$code"
}
trap rollback EXIT
mkdir "$cfg" "$app"
registered=1
chmod 755 "$cfg" "$app"
install -m640 -g nestlink "$scratch/server.json" "$cfg/"
group=root
if [[ $mode == auto ]]; then group=caddy; fi
install -m640 -g "$group" "$scratch/"*.caddy "$cfg/"
install_application "$app"
install -m644 nestlink.service "$unit"
if [[ $mode == auto ]]; then
    install -m600 "$scratch/original" "$cfg/original"
    install -m640 -g caddy "$scratch/next" "$cfg/proposed"
    runuser -u caddy -- caddy validate --config "$cfg/proposed" --adapter caddyfile >/dev/null 2>&1 ||
        die "网关配置验证失败，原有站点保持不变。可使用 --external。"
fi
if [[ ! -f $state/nestlink.db ]]; then
    install -d -m700 -o nestlink -g nestlink "$state"
    printf '%s\n' "$installation" >"$state/.nestlink"
    runuser -u nestlink -- "$app/nestlink-server" --init "$state/nestlink.db" >"$scratch/initial-password"
    install -m600 "$scratch/initial-password" "$state/initial-password"
fi
systemctl daemon-reload
systemctl enable --now nestlink.service
python3 -I gateway.py health "$cfg/server.json"
if [[ $mode == auto ]]; then
    cmp -s "$scratch/original" "$caddyfile" || die "Caddyfile 已在安装期间变更。"
    python3 -I gateway.py check-live "$caddyfile" "$domain"
    cp -- "$scratch/next" "$caddyfile"
    replaced=1
    systemctl reload caddy
    python3 -I gateway.py check-live "$caddyfile"
    sha256sum "$caddyfile" >"$cfg/caddy.sha256"
    rm -f -- "$cfg/proposed"
else
    echo "服务端主体已就绪。请按说明将 $cfg/global.caddy 与 $cfg/sites.caddy 接到自有网关。"
fi
printf '%s %s\n' "$domain" "$mode" >"$cfg/installed"
echo "NestLink $(cat VERSION) 已安装"
echo "管理地址  https://$domain"
echo "管理员    admin"
if [[ -s $state/initial-password ]]; then
    echo "初始密码  sudo cat $state/initial-password"
    echo "首次登录后请修改管理员密码。服务端会自动删除初始密码文件。"
fi
