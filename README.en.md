# NestLink

Self-hosted remote desktop, public HTTPS addresses for local web apps, and private IPv4 networking for Windows. The Ubuntu package includes the web console. The desktop and console UI are in Simplified Chinese.

[中文](README.md) · [Download 0.1.0](https://github.com/ZHanry/NestLink/releases/tag/v0.1.0) · [Security](SECURITY.md)

## Install

Use a clean Ubuntu 24.04 LTS x64 or ARM64 host with systemd. Point your console domain at the server and allow inbound TCP 80 and 443. For public web apps, also point `*.tunnel.console.example.com` at the server. Use DNS-only records. Replace the example domain in this command.

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v0.1.0/install.sh | sudo bash -s -- console.example.com
~~~

The installer verifies the archive and uses system Caddy. For a custom gateway add `--external` before the domain and integrate the generated Caddy fragments. See the [deployment guide](docs/guide.md).

Read the first password with `sudo cat /var/lib/nestlink/initial-password`. Sign in as `admin` over HTTPS, and change the password. The service removes the bootstrap file after the password is changed. Use the Windows x64 installer on Windows 10 22H2 or Windows 11, then run the app as a standard user. Sign in on both PCs using the same server and account. Both ends must run 0.1.0. There is no data import.

## Use

- **远程控制** requests control of an unlocked Windows desktop. The host must approve every session. The primary display, keyboard and mouse are supported.
- **内网穿透** publishes an authorized HTTP service from this PC or the LAN at a public HTTPS address. Enter a port such as `3000` or a private IPv4 address and port such as `192.168.1.25:3000`. Anyone with the link can access the site. Protect the application itself.
- **虚拟组网** connects computers in the same account using a private virtual IPv4 address. Approve the Windows adapter prompt when connecting.

The app stays in the notification area when you close the window after signing in. Traffic is relayed by the server you operate. Transport encryption terminates there. Use a trusted server with sufficient bandwidth.
