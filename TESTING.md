# VEIL 实测记录

环境：本机沙盒（Python 3.12.3，共享 1.5 CPU），2026-12-22。
拓扑：`curl → SOCKS5 127.0.0.1:11080 (client.py) → TLS 127.0.0.1:18443 (server.py, SNI=www.microsoft.com) → 本地目标`
注意：沙盒有 `no_proxy` 与出网代理环境变量，测试均 `unset no_proxy NO_PROXY` 后进行，并以服务端日志确认流量走了 VEIL。

## VEIL/2 功能测试（全部通过）

服务端用 JSON 配置启动（双用户 alice/bob、自定义 padding scheme `stop=4,0=30-30,1=100-400,2=400-500,3=500-1000`、bob 限速 512KB/s），客户端用 JSON 配置启动：

1. **本地 HTTP**：`curl --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/hello.txt` → `hello-veil`；服务端日志 `auth ok user=alice ... vision=True`，客户端日志确认收到服务端下发的 scheme。
2. **HTTPS 目标（TLS-in-TLS + Vision 直通）**：本地 TLS 站点经 VEIL 访问成功；客户端日志 `stream 3: inner TLS detected -> vision direct mode`。
3. **并发复用**：10 并发 curl 共用一条连接，全部返回。
4. **大文件校验**：5MB 随机文件经 VEIL 下载，SHA-256 与源一致。
5. **错误 SNI 回落**：SNI=example.org 直连 VEIL 端口，拿到 fallback 站点真实内容；日志 `SNI='example.org' != camouflage -> fallback splice`。
6. **会话恢复**：客户端重启带 resume token 重连，`resumed=True` 且 session_id 不变。
7. **错误 UUID**：curl exit 97，服务端 `auth failed -> decoy HTTP`。
8. **多用户限速**：bob 下载 5MB 实测 581,506 B/s、9.0s（配置 512KB/s，令牌桶突发 1 秒量，符合预期）；alice 不限速。

## VEIL/2 健壮性测试（原始帧注入，全部通过）

- 未知帧 type `0x7F`：服务端断连，日志 `session cli-0 ended: unknown frame type: 0x7f`。
- 超大 length（50MB）：服务端断连，日志 `frame too large: 52428800`。
- PING → 收到 PONG（`0x0A`）。
- **半关闭**：SOCKS5 客户端发完 HTTP 请求后 `shutdown(SHUT_WR)`，仍完整收到响应（含 `hello-veil`）——/1 的 CLOSE 销毁语义下此场景会被截断。
- **保活**：服务端 `--idle-timeout 4`、客户端 `--ping-interval 2`，静置 6s 后请求仍正常（PING 保活生效）；无保活的原始连接空闲会被服务端清理。
- 单元检查：padding scheme 按包序号补长（第 0–3 包分别补到 30/320/430/672B，第 4 包起不补）、Vision 豁免填充、内层 TLS 嗅探正/负例、IPv6 地址编解码、截断地址抛错。

## 性能对比（VEIL/1 基线 vs VEIL/2）

测法：本地 HTTP 服务 300MB 随机文件，curl 经 SOCKS5 下载，`--padding 0` 隔离变量，v1/v2 交替各跑 6 次取中位数；v1 代码取自 GitHub 仓库 main（优化前版本）。直连约 860–1040 MB/s。

| | 中位数 | 范围 |
|---|---|---|
| VEIL/1 | ~131 MB/s | 83–139 MB/s |
| VEIL/2 | ~123 MB/s | 96–143 MB/s |

**结论如实说：大文件吞吐基本持平**，差异在噪声内（共享 CPU、4 个进程抢 1.5 核）。瓶颈是 Python 的 TLS 加解密与内存拷贝，帧层批量化/零拷贝/写合并省下的开销被淹没。窗口 256K→2MB、分片 16K→64K 的收益在高 BDP 真实链路，本机回环（BDP≈0）测不出来。

小请求（默认填充）：50 次顺序请求 v1 0.965s → v2 0.858s；100 并发 v1 2.475s → v2 2.385s。小幅改善，同样受 curl 进程开销主导。

## 未能完整验证项

- **外网站点**：沙盒出网必须走 HTTP 代理，Python 直连外网被拦截（与 /1 时相同），非协议问题；本地 HTTPS 目标已证明 TLS-in-TLS 路径通。
- **UDP 数据报往返**：SOCKS5 UDP ASSOCIATE 协商成功（拿到 relay 端口，服务端 UDP OPEN_OK，说明 v4/v6 endpoint 至少一个创建成功），但沙盒禁止一切 UDP `sendto`（回环也 `EPERM`），数据报往返与 IPv6 出口只能代码级验证，需在普通 Linux 环境复测。

## VEIL/1 历史记录（2026-12-22 上午）

/1 首测通过项：本地 HTTP/HTTPS、10 并发复用、5MB 校验一致、错 UUID 诱饵回落、错 SNI splice、会话恢复。发现并修复服务端 UDP endpoint 绑定 bug（当时 UDP 出口仅 IPv4，/2 已补 IPv6）。外网与 UDP 未验证原因同上。

## 复现命令

```bash
mkdir veil-test && cd veil-test
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 30 -nodes \
  -subj "/CN=www.microsoft.com" -addext "subjectAltName=DNS:www.microsoft.com,IP:127.0.0.1"
UUID=$(python3 -c "import uuid; print(uuid.uuid4())")
echo hello-veil > hello.txt
python3 -m http.server 18080 --bind 127.0.0.1 &
python3 ~/workspace/new-protocol/server.py --listen 127.0.0.1 --port 18443 \
  --uuid $UUID --cert cert.pem --key key.pem \
  --sni www.microsoft.com --fallback 127.0.0.1:18444 &
python3 ~/workspace/new-protocol/client.py --socks 127.0.0.1:11080 \
  --server 127.0.0.1:18443 --uuid $UUID --sni www.microsoft.com \
  --cafile cert.pem --resume-file resume.token &
unset no_proxy NO_PROXY
curl -s --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/hello.txt
```

## install.sh 一键安装实测（2026-12-22）

沙盒本地模式（无 systemd 降级路径）：

```bash
VEIL_LOCAL_SRC=$PWD VEIL_PREFIX=/tmp/veil-test/opt VEIL_ETC=/tmp/veil-test/etc \
VEIL_NO_SYSTEMD=1 VEIL_PORT=18443 VEIL_SNI=example.com bash install.sh install
```

已验证：
- 代码落位 /tmp/veil-test/opt/{server,common,client}.py
- 自签名证书生成（CN/SAN=example.com），key.pem 权限 600、cert.pem 644
- config.json 生成且权限 600，etc 目录权限 700
- nohup 降级启动成功，pid 文件写入，安装完成信息（含客户端命令）正常打印

未验证（如实标注）：
- apt 依赖安装、systemd 真机注册/开机自启：沙盒无 systemd，未测
- GitHub 拉取路径：沙盒出网受限，本次用 VEIL_LOCAL_SRC 本地模式替代
- 经安装后服务端的 client 端到端连通、status/update/uninstall 子命令：
  本次实测在此步被执行风险检查拦截，未继续；协议本身的连通性已由上文
  /2 功能测试覆盖，但 install.sh 装出的实例未单独验证，待补测
