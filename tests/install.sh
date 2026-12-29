#!/usr/bin/env bash
# Exercise the systemd package on a fresh, disposable Ubuntu runner.
set -euo pipefail
[[ $EUID == 0 ]]
if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_OS:-} != Linux ]]; then
    [[ -f /run/nestlink-disposable && $(systemd-detect-virt --vm) == qemu ]] ||
        { echo "Requires a disposable Ubuntu runner or an explicitly marked throwaway QEMU guest." >&2; exit 1; }
fi
[[ ! -e /var/lib/nestlink && ! -e /etc/nestlink && ! -e /usr/lib/nestlink && ! -e /etc/caddy/Caddyfile ]]
[[ $# == 1 ]]
archive=$(realpath "$1")
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cd "$root"
tar -xzf "$archive"
cd NestLink-*-server
version=$(cat VERSION)
[[ $(bin/"$(dpkg --print-architecture)" --version) == "$version" ]]
# Reject an unrecognized data directory before changing any files or starting services.
mkdir /var/lib/nestlink
echo "console.example.localhost $version" >/var/lib/nestlink/.nestlink
echo untouched >/var/lib/nestlink/nestlink.db
if bash install.sh console.example.localhost; then echo 'Replaced existing data' >&2; exit 1; fi
[[ $(cat /var/lib/nestlink/nestlink.db) == untouched && ! -e /etc/nestlink && ! -e /usr/lib/nestlink && ! -e /etc/caddy/Caddyfile ]]
mv /var/lib/nestlink "$root/unrecognized"
# Exercise a regular install with no gateway or packages prepared.
if ! bash install.sh console.example.localhost; then
    # Diagnose a pre-existing listener without changing it or disclosing addresses.
    ss -H -ltnp '( sport = :80 or sport = :443 )' |
        awk '{n=split($4,a,":"); print "Gateway port",a[n],$6}' >&2
    exit 1
fi
systemctl is-active --quiet caddy
systemctl is-active --quiet nestlink.service
python3 -I gateway.py health /etc/nestlink/server.json
cp /var/lib/nestlink/initial-password "$root/password"
bash uninstall.sh
[[ ! -e /etc/nestlink && ! -e /usr/lib/nestlink ]]
[[ $(cat /var/lib/nestlink/.nestlink) == "nestlink-direct console.example.localhost $version" ]]
echo 'PASS: fresh install, automatic gateway and preserved user data'
cat >/etc/caddy/Caddyfile <<'EOF'
{
    local_certs
    skip_install_trust
}
http://127.0.0.1:21983 {
    respond "existing"
}
EOF
systemctl restart caddy
cp /etc/caddy/Caddyfile "$root/existing"
echo '# Unsaved local change' >> /etc/caddy/Caddyfile
echo 'http://127.0.0.1:21984 { ' >> /etc/caddy/Caddyfile
echo ' respond "different"' >> /etc/caddy/Caddyfile
echo '}' >> /etc/caddy/Caddyfile
cp /etc/caddy/Caddyfile "$root/changed"
if bash install.sh console.example.localhost; then echo 'Unexpectedly replaced a pending change' >&2; exit 1; fi
cmp "$root/changed" /etc/caddy/Caddyfile
cp "$root/existing" /etc/caddy/Caddyfile
bash install.sh console.example.localhost
bash install.sh console.example.localhost
cmp "$root/password" /var/lib/nestlink/initial-password
systemctl is-active --quiet nestlink.service
[[ $(systemctl show -p User --value nestlink) == nestlink ]]
[[ $(stat -c '%a' /var/lib/nestlink/initial-password) == 600 ]]
test -s /var/lib/nestlink/initial-password
[[ $(curl -fsS http://127.0.0.1:21983/) == existing ]]
for attempt in {1..20}; do
    if curl --silent --fail --noproxy '*' --resolve console.example.localhost:443:127.0.0.1 \
       --cacert /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt https://console.example.localhost/health |
       grep -q "$version"; then break; fi
    if [[ $attempt == 20 ]]; then echo 'HTTPS site did not start' >&2; exit 1; fi
    sleep 1
done
python3 -I - <<'PY'
import http.client, json, secrets, socket, ssl
from pathlib import Path
domain = "console.example.localhost"
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
tls.minimum_version = ssl.TLSVersion.TLSv1_2
tls.load_verify_locations(cafile="/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt")
initial = Path("/var/lib/nestlink/initial-password")
password = initial.read_text().strip()
version = Path("VERSION").read_text().strip()
def post(path, body, token=None):
    client = http.client.HTTPConnection(domain, timeout=8)
    client.sock = tls.wrap_socket(socket.create_connection(("127.0.0.1", 443), 8), server_hostname=domain)
    headers = {"Host": domain, "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    client.request("POST", "/api/v1/" + path, json.dumps(body), headers)
    res = client.getresponse()
    data = json.load(res)
    client.close()
    return res.status, data
payload = dict(user="admin", password=password, web=True, publicKey="04" + "a"*128, name="browser", version=version)
code, result = post("login", payload)
assert code == 200
new = secrets.token_hex(16)
assert post("password", dict(password=password, newPassword=new), result["token"])[0] == 200
assert not initial.exists() and post("login", payload)[0] == 401
payload["password"] = new
assert post("login", payload)[0] == 200
print("PASS: HTTPS sign-in, password change, bootstrap file removal and old password rejection")
PY
systemctl kill --signal=KILL --kill-whom=main nestlink
sleep 5
python3 -I gateway.py health /etc/nestlink/server.json
bash uninstall.sh
cmp "$root/existing" /etc/caddy/Caddyfile
[[ $(curl -fsS http://127.0.0.1:21983/) == existing ]]
[[ -f /var/lib/nestlink/nestlink.db && ! -e /usr/lib/nestlink ]]
bash install.sh --external console.example.localhost
[[ ! -e /var/lib/nestlink/initial-password ]]
cmp "$root/existing" /etc/caddy/Caddyfile
bash uninstall.sh --external-detached
cmp "$root/existing" /etc/caddy/Caddyfile
echo 'PASS: protected gateway, install, HTTPS, recovery, uninstall and external gateway'
