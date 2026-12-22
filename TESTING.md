# VEIL/1 实测记录

环境：本机沙盒（Python 3.12.3，OpenSSL 3.0.13，curl 8.5.0），2026-12-22。
拓扑：`curl → SOCKS5 127.0.0.1:11080 (client.py) → TLS 127.0.0.1:18443 (server.py, SNI=www.microsoft.com) → 目标`

注意：沙盒有 `no_proxy=127.0.0.1` 环境变量，curl 会对回环目标绕过 SOCKS 直连——首轮测试因此出现过"假阳性"。下面所有结果均在 `unset no_proxy NO_PROXY` 后重测，并以服务端日志的 `auth ok` 为准确认流量确实走了 VEIL。

## 通过项

### 1. 本地 HTTP 经 SOCKS5（必测项）
```
$ curl -s --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/hello.txt
hello-veil
```
服务端日志：`auth ok session=e4f1f6cea1cba586 resumed=False`

### 2. HTTPS 目标（TLS-in-TLS）
本地 TLS 站点（18444，自签名证书含 IP SAN）经 VEIL 访问：
```
$ curl -s --cacert cert.pem --socks5-hostname 127.0.0.1:11080 https://127.0.0.1:18444/hello.txt
hello-veil
```

### 3. 多路复用并发
10 个 curl 并发经同一 SOCKS 入口（共用一条 VEIL 连接）：
```
$ time (for i in $(seq 1 10); do curl -s --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/hello.txt & done; wait) | sort | uniq -c
     10 hello-veil        # real 0.101s
```

### 4. 大文件 + 流控
5MB 随机文件经 VEIL 下载，SHA-256 与源文件一致：
```
98027b606ce3cb65b3a050101ab07b3fba2bde6b6776afabaef6edefa0083bb8  big.bin
98027b606ce3cb65b3a050101ab07b3fba2bde6b6776afabaef6edefa0083bb8  big.dl2
```

### 5. 错误 UUID 被拒 + 诱饵回落
错误 UUID 客户端请求失败（curl exit 97），服务端日志：
```
auth failed -> decoy HTTP
```
即服务端返回仿 nginx 的诱饵 HTTP 响应而非协议错误，客户端把诱饵当帧解析自然失败。

### 6. 错误 SNI 回落 splice
直接连 VEIL 端口但 SNI=example.org（fallback 配置为本地 TLS 站点 127.0.0.1:18444）：
```
$ curl -sk --noproxy '*' --resolve example.org:18443:127.0.0.1 https://example.org:18443/hello.txt
hello-veil
```
服务端日志：`SNI='example.org' != camouflage -> fallback splice`
探测者拿到的是 fallback 站点的真实 TLS 与内容，全程不接触 VEIL 帧协议。

### 7. 会话恢复
客户端重启后带 `--resume-file` 里保存的 token 重连：
```
auth ok session=e4f1f6cea1cba586 resumed=True
```
session_id 与重启前一致，请求正常。

## 未能完整验证项

### 8. 外网站点（example.com）
**未通，且原因不在协议**：沙盒出网必须走 HTTP 代理（`https_proxy` 环境变量），Python 直连外网 TCP 被拦截返回明文（`SSL: WRONG_VERSION_NUMBER`，裸 Python 直连 example.com:443 同样失败）。VEIL 服务端在真实 VPS 上直连目标不存在此问题；本地 HTTPS 目标（第 2 项）已证明 TLS-in-TLS 中继路径本身是通的。

### 9. UDP 中继
SOCKS5 UDP ASSOCIATE 协商成功（拿到 relay 端口），但沙盒禁止一切 UDP `sendto`（连回环 UDP echo 都报 `PermissionError: [Errno 1] Operation not permitted`），数据报往返无法在本环境验证。UDP 帧路径（OPEN net=UDP、UDP_DATA 双向、地址编码）已实现，需在普通 Linux 环境复测。首测还发现并修复了一个真 bug：服务端 `create_datagram_endpoint(family=0)` 无 local_addr 时报 `unexpected address family`，已改为绑定 `0.0.0.0:0`（因此 UDP 出口目前仅 IPv4）。

## 复现命令

```bash
mkdir /tmp/veil-test && cd /tmp/veil-test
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
