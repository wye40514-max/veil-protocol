# VEIL/2 安装与使用教程

> 先说清边界：VEIL 是未经安全审计的原型，目的是验证设计。回落是 SNI 级，
> 不是 Reality 的 ClientHello 鉴权级；本文不声称它能绕过任何具体审查系统。
> 日常使用请继续用成熟协议（VLESS+Reality / Hysteria2 / AnyTLS 等）。
> 本教程帮你把原型在自己的 VPS 上跑起来玩。

你需要：一台 Debian/Ubuntu VPS（能 SSH 登录、最好有 root），以及本地电脑
（Mac/Windows/Linux 均可）装有 Python 3.9+。手机端通过 Loon/Stash/
Shadowrocket 把流量转给本地跑着的 VEIL 客户端（见 §4）。

---

## 1. 一键安装（服务端）

SSH 登录 VPS 后执行：

```bash
curl -fsSL https://raw.githubusercontent.com/wye40514-max/veil-protocol/main/install.sh -o install.sh
bash install.sh
```

脚本会问你伪装域名（SNI），直接回车用示例 `example.com` 可以先跑通测试；
想认真部署，填你自己的域名（见 §6）。脚本自动完成：

- 检查/安装 python3、openssl（缺失时 apt 安装）
- 从 GitHub 拉代码到 `/opt/veil/`
- 生成 UUID、自签名证书，写配置 `/etc/veil/config.json`（权限 600）
- 注册 systemd 服务 `veil` 并启动、开机自启（无 systemd 时降级 nohup）
- 打印服务端参数和完整的客户端连接命令

**UUID 只在安装完成时打印一次，等同于密码，立刻保存，不要发给任何人。**
忘了只能去 VPS 上看 `/etc/veil/config.json`。

常用变体（环境变量控制）：

```bash
# 指定自己的域名 + 随机端口
VEIL_SNI=your.domain VEIL_PORT=random bash install.sh

# 查看状态 / 更新代码 / 卸载
bash install.sh status
bash install.sh update
bash install.sh uninstall
```

装完别忘了在云厂商控制台的**安全组/防火墙放行 TCP 端口**（默认 8443，
或你指定的端口），否则外面连不进来。

## 2. 手动安装（备选）

不想跑脚本、或想看清每一步时：

```bash
# 1) 依赖
sudo apt update && sudo apt install -y python3 openssl curl

# 2) 下载代码
sudo mkdir -p /opt/veil /etc/veil
cd /opt/veil
for f in server.py common.py client.py; do
  sudo curl -fsSLO https://raw.githubusercontent.com/wye40514-max/veil-protocol/main/$f
done

# 3) 生成 UUID 和自签名证书（把 your.domain 换成你的伪装域名）
UUID=$(python3 -c "import uuid; print(uuid.uuid4())"); echo $UUID   # 保存好
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout /etc/veil/key.pem -out /etc/veil/cert.pem \
  -subj "/CN=your.domain" -addext "subjectAltName=DNS:your.domain"
sudo chmod 600 /etc/veil/key.pem

# 4) 写配置（把 <uuid> 换成上一步的 UUID）
sudo tee /etc/veil/config.json >/dev/null <<EOF
{"listen":"0.0.0.0","port":8443,"cert":"/etc/veil/cert.pem","key":"/etc/veil/key.pem",
 "sni":"your.domain","fallback":"your.domain:443","vision":true,
 "users":[{"name":"default","uuid":"<uuid>"}]}
EOF
sudo chmod 600 /etc/veil/config.json

# 5) 先前台试跑，看到监听日志再 Ctrl+C
sudo python3 /opt/veil/server.py --config /etc/veil/config.json

# 6) 注册 systemd 服务
sudo tee /etc/systemd/system/veil.service >/dev/null <<'EOF'
[Unit]
Description=VEIL/2 proxy server (prototype)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/veil/server.py --config /etc/veil/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now veil
sudo systemctl status veil
```

## 3. 客户端（本地电脑）

VEIL 没有手机 App，客户端是一个 Python 程序，在本地开一个 SOCKS5 入口：

```bash
# 下载客户端（两个文件放同一目录）
curl -fsSLO https://raw.githubusercontent.com/wye40514-max/veil-protocol/main/client.py
curl -fsSLO https://raw.githubusercontent.com/wye40514-max/veil-protocol/main/common.py

# 把服务端自签名证书拷下来用于验证（换真证书后不需要这步）
scp root@<服务器IP>:/etc/veil/cert.pem ./veil-cert.pem

# 启动客户端：本地 SOCKS5 在 127.0.0.1:11080
python3 client.py --socks 127.0.0.1:11080 --server <服务器IP>:8443 \
    --uuid <你的UUID> --sni your.domain \
    --cafile veil-cert.pem --resume-file resume.token

# 另开终端验证
curl --socks5-hostname 127.0.0.1:11080 https://example.com/
```

看到 example.com 的 HTML 就通了。客户端保持运行，断线会自动重连
（带 resumption token 恢复会话）。

也可以用配置文件 `client.json`，之后只需 `python3 client.py --config client.json`：

```json
{"socks":"127.0.0.1:11080","server":"<服务器IP>:8443","uuid":"<你的UUID>",
 "sni":"your.domain","cafile":"veil-cert.pem","resume_file":"resume.token",
 "vision":true,"ping_interval":25}
```

注意 SOCKS5 入口无鉴权，只绑 `127.0.0.1`，不要暴露到局域网/公网。

## 4. 在 Loon / Stash / Shadowrocket 里用

思路：手机 App 里加一个 **SOCKS5 节点**，指向跑着 VEIL 客户端的那台
电脑。分两种情况：

**情况 A：客户端就跑在手机能访问的电脑上（同一 WiFi）**

先把客户端改绑局域网地址（注意无鉴权，只在可信家庭网络里这么做）：

```bash
python3 client.py --socks 0.0.0.0:11080 --server <服务器IP>:8443 \
    --uuid <你的UUID> --sni your.domain --cafile veil-cert.pem
```

查电脑的局域网 IP（如 `192.168.1.10`），然后：

Loon 配置片段（`[Proxy]` 段）：

```ini
VEIL = socks5, 192.168.1.10, 11080
```

Stash / Clash 配置片段（`proxies:` 下）：

```yaml
proxies:
  - name: VEIL
    type: socks5
    server: 192.168.1.10
    port: 11080
    udp: true
```

Shadowrocket：添加节点 → 类型选 SOCKS5 → 服务器填 `192.168.1.10`、
端口 `11080`，用户名密码留空。

**情况 B：只在电脑本机用**

SOCKS5 保持 `127.0.0.1:11080`，浏览器/系统代理指向它即可，手机 App
用不了（除非电脑开热点共享或做端口转发，这里不展开）。

> 为什么不能在 Loon/Stash 里直接填 VEIL 节点？因为它们不支持 VEIL 协议，
> 只支持标准协议。SOCKS5 是本地转接层，这是原型阶段的现实。

## 5. 配置项说明

服务端 `/etc/veil/config.json`（改完 `sudo systemctl restart veil` 生效）：

| 配置项 | 默认 | 说明 |
|---|---|---|
| `listen` | `0.0.0.0` | 监听地址 |
| `port` | `8443` | 监听端口，记得安全组放行 |
| `cert` / `key` | — | TLS 证书与私钥路径 |
| `sni` | — | 伪装域名，客户端 `--sni` 必须与之一致 |
| `fallback` | `<sni>:443` | SNI 不对的探测流量回落到的真实站点 |
| `vision` | `true` | Vision 式直通开关（降级版，见 README） |
| `padding_scheme` | 预设 level 1 | AnyTLS 式填充编排，如 `stop=8,0=30-30,1=100-400`；服务端下发给客户端 |
| `padding` | `1` | 填充预设档位 0/1/2（0=关），与 `padding_scheme` 二选一 |
| `rate_limit_kbps` | `0`（不限） | 每会话限速，KB/s，双向各算 |
| `max_connections` | `256` | 总连接上限 |
| `max_per_ip` | `32` | 每 IP 连接上限 |
| `max_streams` | `256` | 每会话并发流上限 |
| `idle_timeout` | `180` | 会话无帧超时断开（秒） |
| `stream_timeout` | `600` | 单流无数据超时关闭（秒） |
| `users` | — | 多用户列表，每项 `{"name","uuid","rate_kbps"?}`，可给每人单独限速 |

多用户示例（给朋友开一个限速账号，删掉该行即回收）：

```json
"users":[{"name":"me","uuid":"<你的UUID>"},
         {"name":"friend","uuid":"<朋友的UUID>","rate_kbps":5120}]
```

客户端常用参数：`--socks` 本地入口、`--server` 服务端地址、`--uuid`、
`--sni`、`--cafile` 证书验证（自签名必填，真证书可省略走系统 CA）、
`--insecure` 跳过验证（仅测试，生产禁用）、`--ping-interval` 保活间隔。

## 6. 换自己域名 + Let's Encrypt 真证书

自签名证书 + 示例域名只能跑通测试：主动探测一验就穿。认真部署这样做：

1. 注册一个域名，把一条子域名（如 `veil.your.domain`）的 A 记录指向 VPS IP。
2. 在 VPS 上用 certbot 签证书（需先放行 80 端口，或用 DNS 验证）：

```bash
sudo apt install -y certbot
sudo certbot certonly --standalone -d veil.your.domain
# 证书在 /etc/letsencrypt/live/veil.your.domain/{fullchain,privkey}.pem
```

3. 改 `/etc/veil/config.json`：`cert` 指向 `fullchain.pem`、`key` 指向
   `privkey.pem`、`sni` 改 `veil.your.domain`、`fallback` 改
   `veil.your.domain:443`（回落到你自己域名，最好在该域名下真放一个
   静态站，伪装叙事就是"一个普通 HTTPS 站点"）。
4. `sudo systemctl restart veil`。
5. 客户端去掉 `--cafile`（走系统 CA 验证真证书），`--sni` 改新域名。

证书 90 天到期，certbot 会自动续期；续期后需要重启 veil 服务加载新证书，
可加续期钩子：`certbot renew --deploy-hook "systemctl restart veil"`。

## 7. 常见问题排查

**连不上 / 超时**
- 安全组/防火墙放行端口了吗？`sudo ufw allow 8443/tcp`（用 ufw 时）。
- 服务在跑吗？`bash install.sh status` 或 `sudo systemctl status veil`。
- 端口被占？`sudo ss -tlnp | grep 8443`，换 `VEIL_PORT` 重装或改配置。
- 客户端 `--server` 的 IP/端口写对了吗？先在本地 `nc -vz <服务器IP> 8443`。

**证书错误（CERTIFICATE_VERIFY_FAILED）**
- 自签名必须带 `--cafile veil-cert.pem`，且文件是服务端那张。
- `--sni` 必须和证书的域名一致；装的时候用的 SNI 和客户端填的要相同。
- 换了真证书就去掉 `--cafile`；别用 `--insecure` 糊弄生产。

**连上了但打不开网页**
- 先 `curl --socks5-hostname 127.0.0.1:11080 https://example.com/` 分层定位：
  curl 通、App 不通 → 检查 Loon/Stash 的 SOCKS5 节点地址端口；
  curl 不通 → 看客户端终端日志和服务端日志。
- UUID 填错时服务端会回诱饵页面而不是报错，表现为"连上但内容不对"，
  核对 UUID 与 `/etc/veil/config.json` 是否一致。

**看日志**

```bash
sudo journalctl -u veil -f          # systemd 部署
tail -f /etc/veil/veil.log          # nohup 降级部署
```

**手机连不上电脑上的客户端**
- 客户端要绑 `0.0.0.0:11080`（默认只绑回环）；电脑防火墙放行 11080；
  手机和电脑同一 WiFi；节点里填电脑的局域网 IP 不是 127.0.0.1。

## 8. 卸载

```bash
bash install.sh uninstall
```

停止服务并删除 `/opt/veil` 与 `/etc/veil`（含配置和证书）。手动安装的
则 `sudo systemctl disable --now veil` 后删掉 unit 文件和两个目录。
