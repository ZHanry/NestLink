#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || { echo "请使用 sudo 运行。" >&2; exit 1; }
exec 9>/run/nestlink-install.lock
flock -n 9
cfg=/etc/nestlink
app=/usr/lib/nestlink
caddyfile=/etc/caddy/Caddyfile
[[ -f $cfg/installed && -f $app/VERSION && ! -L $cfg && ! -L $app ]] || { echo "未找到此安装器管理的 NestLink。" >&2; exit 1; }
read -r domain mode < "$cfg/installed"
if [[ $mode == auto ]]; then
    [[ -f $cfg/original && ! -L $caddyfile ]] && sha256sum -c --quiet "$cfg/caddy.sha256" ||
        { echo "Caddyfile 已修改，已停止卸载。请先合并改动或恢复安装时的文件。" >&2; exit 1; }
    python3 -I "$app/gateway.py" check-live "$caddyfile"
    cp -- "$caddyfile" "$cfg/pre-uninstall"
    cp -- "$cfg/original" "$caddyfile"
    if ! systemctl reload caddy; then
        cp -- "$cfg/pre-uninstall" "$caddyfile"
        systemctl reload caddy
        exit 1
    fi
elif [[ $mode != external || ${1:-} != --external-detached ]]; then
    echo "请先从自有网关移除 NestLink 配置，重新加载后加 --external-detached 参数。" >&2
    exit 1
fi
systemctl disable --now nestlink.service
rm -f -- /etc/systemd/system/nestlink.service
systemctl daemon-reload
rm -rf -- "$cfg" "$app"
echo "已卸载 $domain 的 NestLink，保留 Caddy 和 /var/lib/nestlink 下的数据。"
