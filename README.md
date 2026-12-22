# VEIL/1（纱幕协议）— 设计规格与原型说明

> **诚实边界，先说在前面**：这是未经任何安全审计的原型，目的是把几个成熟协议的设计思想拼成一个可运行、可读懂的参考实现。Python 实现的性能上限大约在百 Mbps 量级且吃单核，不要拿它替代 VLESS+Reality / Hysteria2 / TUIC / AnyTLS 上生产。本文不声称它能绕过任何具体审查系统——抗探测能力取决于部署细节（IP、域名、证书、流量形态），不是协议名字。

## 1. 设计目标

一句话：**VLESS 的极简头部 + Reality 的回落伪装思路 + AnyTLS 式会话复用与填充 + HTTP/2 式流控**，全部跑在一条 TLS 1.3 连接里。

| 设计点 | 借鉴 | 改了什么 / 为什么 |
|---|---|---|
| 协议层不加密、UUID 鉴权 | VLESS | VLESS 的核心洞察：外层已有 TLS，协议层再加密是重复劳动。VEIL 同样只做 UUID 鉴权，加密全交给 TLS 1.3。头部比 VLESS 还简：没有 addon/flow 字段，流控与复用移到帧层统一处理 |
| 未鉴权流量回落真实站点 | Reality | Reality 把鉴权藏在 ClientHello 里（X25519 key share + session ID），探测者连 TLS 都摸不到真面目。VEIL 原型做不到那一步（Python ssl 无法定制 ClientHello 字段），退而求其次：**SNI 路由**——SNI 不是约定的伪装域名就把原始字节流拼接（splice）到真实站点，探测者拿到的是真站点的真证书、真内容；SNI 对了但 UUID 错，返回一个仿 nginx 的诱饵 HTTP 响应。差距在 §6 明说 |
| 单连接多路复用 | AnyTLS 会话复用、smux、HTTP/2 | AnyTLS 证明了"一条 TLS 连接承载全部流量"在 iOS 上对电量和握手延迟都友好。VEIL 用 9 字节帧头（stream_id + type + length）做复用，客户端所有 SOCKS 请求共用一条连接，断线重连才重新握手 |
| 每流流控窗口 | HTTP/2 / smux | 初始窗口 256KB，接收方每消费 64KB 回 WINDOW 帧。没有流控的复用协议会被一条大下载堵死其他流（队头阻塞的帧层版本），这是 smux 早期版本的教训 |
| 填充帧 | AnyTLS padding scheme、XHTTP | AnyTLS 用可配置 padding scheme 打散长度指纹；XHTTP 靠分片/填充混淆包长。VEIL 用独立 PADDING 帧（接收方直接丢弃，不用猜数据边界）：握手帧填充到 256–512B 随机桶，小数据帧后随机跟 0–128B（level 1）或 0–512B（level 2）填充，DATA 帧上限 16KB 强制分片 |
| UDP 中继 | TUIC / Hysteria2 的 UDP 思路，帧格式学 VLESS | TUIC/Hy2 把 UDP 塞进 QUIC datagram。VEIL 没有 QUIC，UDP 数据报作为帧在 TLS 连接里走（每报带目标地址，学 VLESS 的 UDP 封装）。代价：UDP 丢包语义丢失、队头阻塞，见 §6 |
| 会话恢复 | TLS session resumption / TUIC 的连接复用精神 | 服务端在 AUTH_OK 里发 resumption token（HMAC 签名、1 小时过期），客户端重连时在 HELLO 里带上，服务端恢复同一 session_id 并跳过诱饵延迟路径。token 不是 UUID 的替代品，两者都要有。流本身不恢复（断线中的流直接失败，应用层重试） |

## 2. 线格式

外层：TCP + TLS 1.3（强制，`minimum_version = TLSv1_3`）。内层帧：

```
+-----------+--------+-----------+------------------+
| stream_id |  type  |  length   |     payload      |
|   u32 BE  |  u8    |  u32 BE   |  length bytes    |
+-----------+--------+-----------+------------------+
```

- `stream_id = 0`：控制流。客户端数据流用奇数 id，服务端不主动开流。
- 帧类型：`0x01 HELLO`、`0x02 AUTH_OK`、`0x03 OPEN`、`0x04 OPEN_OK`、`0x05 OPEN_FAIL`、`0x06 DATA`、`0x07 CLOSE`、`0x08 WINDOW`、`0x09 PING`、`0x0A PONG`、`0x0B PADDING`、`0x0C UDP_DATA`。
- 单帧 payload 上限 1MB，DATA 帧实际分片到 ≤16KB。
- 地址编码与 SOCKS5/VLESS 相同：`atyp u8 | addr | port u16 BE`（1=IPv4，3=域名，4=IPv6）。故意选无聊但久经考验的编码。

各帧 payload：

- **HELLO**（控制流）：`version u8 | uuid 16B | token_len u8 | resumption_token | 随机填充`
- **AUTH_OK**（控制流）：`session_id 8B | token_len u8 | 新 resumption_token | 随机填充`
- **OPEN**：`net u8 (1=TCP, 2=UDP) | 地址编码`
- **DATA**：原始字节，受流控窗口约束
- **WINDOW**：`credit u32 BE`
- **UDP_DATA**：`地址编码 | 数据报`（每报独立带目标/来源地址）
- **PING/PONG/PADDING**：任意字节，PADDING 直接丢弃

## 3. 握手流程

```
客户端                                          服务端
  | --- TCP connect --------------------------> |
  | --- TLS ClientHello (SNI=伪装域名) -------> |  peek SNI
  |                                             |  SNI 不对 → 原始字节 splice 到真实站点
  | <=========== TLS 1.3 握手 =================> |
  | --- HELLO (uuid, [resumption token], pad) -> |  校验 UUID
  |                                             |  UUID 错 → 诱饵 HTTP 响应后关闭
  | <-- AUTH_OK (session_id, 新 token, pad) --- |
  | --- OPEN (stream 1, TCP, example.com:443) -> |
  | <-- OPEN_OK ------------------------------- |
  | <=========== DATA / WINDOW 双向 ===========> |
  | --- OPEN (stream 3, UDP) -----------------> |  同连接再开流，零握手
  | <=========== UDP_DATA =====================> |
```

服务端实现细节：用 `ssl.MemoryBIO` 手工驱动 TLS，这样能在终止 TLS **之前** peek ClientHello 的 SNI 并决定 splice 还是自己终止——这是整个回落设计的关键，`asyncio.start_server(ssl=...)` 做不到。

## 4. 客户端

本地 SOCKS5 入口（无鉴权，仅建议绑回环）：TCP CONNECT + UDP ASSOCIATE。所有请求复用一条到服务端的 TLS 连接；连接断了下次请求自动重连并带 resumption token。

证书验证：`--cafile` 指定 CA/固定证书（推荐）；`--insecure` 只为自签名原型测试存在，生产禁用。

## 5. 安全分析（原型视角）

**做对的：**
- 加密与完整性完全依赖 TLS 1.3，不自创密码学。唯一自研的密码学用法是 resumption token 的 HMAC-SHA256，构造是教科书式的。
- UUID 比较走集合查找；token 校验用 `hmac.compare_digest`。
- 探测面：错 SNI 看到真站点；对 SNI 错 UUID 看到诱饵 HTTP；两种情况都不暴露帧协议。
- 填充打散握手与小包的长度指纹。

**没做到的 / 已知弱点：**
- **证书不是借来的**。Reality 的精髓是探测者看到的是目标站点的真证书链；VEIL 服务端终止 TLS 用的是自己的证书。SNI 写 `www.microsoft.com` 但证书是自签名或别的域名签的，主动探测一验就穿。生产部署必须用与伪装 SNI 匹配的真证书（自己域名的 Let's Encrypt 证书 + SNI 用自己域名），那时伪装叙事变成"一个普通 HTTPS 站点"，而不是"借大站的皮"。
- **鉴权不在 ClientHello 里**。Reality 探测者在 TLS 握手阶段就被分流；VEIL 要先完成 TLS 握手才分流，握手本身的指纹（JA3/JA4、证书）是暴露面。
- 流量形态：单条长连接 + 帧长分布仍可能被统计分类；padding level 1 只是粗粒度打散，没有 AnyTLS 那种按包序号精细编排的 scheme。
- 无前向保密之外的额外保护：TLS 1.3 本身有 PFS，这条其实没问题；但 resumption token 泄露 = 1 小时内可冒充"老会话"（仍需 UUID，所以实际风险有限）。
- 服务端不做速率限制/连接数限制，公网部署会被滥用扫描拖垮。
- UDP 走 TCP：丢包时整条连接队头阻塞，游戏/通话类 UDP 体验会明显差于 TUIC/Hy2。

## 6. 与成熟协议对比

| | VEIL/1（本原型） | VLESS+Reality | Hysteria2 | TUIC | AnyTLS |
|---|---|---|---|---|---|
| 传输层 | TCP+TLS 1.3 | TCP+TLS（借用） | QUIC/UDP | QUIC/UDP | TCP+TLS |
| 鉴权位置 | TLS 内 UUID | ClientHello 内 | QUIC 内 | QUIC 内 | TLS 内 |
| 探测回落 | SNI splice + 诱饵 HTTP | 真站点全量回落 | 伪装 HTTP/3 站点 | 无（靠 QUIC 指纹） | 无专门回落 |
| 多路复用 | 帧复用+流控 | 靠 mux addon（可选） | QUIC 原生流 | QUIC 原生流 | 会话复用 |
| UDP | 帧封装（TCP 承载） | 帧封装 | QUIC datagram | QUIC datagram | 帧封装 |
| 长度指纹对抗 | PADDING 帧 2 档 | 无（靠 TLS 形态） | Brutal 拥塞控制主打速度 | 无 | padding scheme 精细编排 |
| 会话恢复 | resumption token | 无 | QUIC 连接迁移 | 0-RTT | 会话复用 |
| 成熟度 | 原型，未审计 | 久经实战 | 久经实战 | 久经实战 | 较新，生态在涨 |

VEIL 的定位不是"更好"，是"把各家的一个想法各拿一块拼起来看长什么样"。真要日常用，继续用你的花云 + Loon/Stash。

## 7. 运行

```bash
# 生成自签名证书（仅原型测试；生产用真域名 + Let's Encrypt，SNI 用自己域名）
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 30 -nodes \
  -subj "/CN=www.microsoft.com" -addext "subjectAltName=DNS:www.microsoft.com"

UUID=$(python3 -c "import uuid; print(uuid.uuid4())")
python3 server.py --port 8443 --uuid $UUID --cert cert.pem --key key.pem \
  --sni www.microsoft.com --fallback www.microsoft.com:443
python3 client.py --socks 127.0.0.1:11080 --server <服务器IP>:8443 \
  --uuid $UUID --sni www.microsoft.com --cafile cert.pem --resume-file resume.token
curl --socks5-hostname 127.0.0.1:11080 https://example.com/
```

生产环境证书建议：自己注册域名 → Let's Encrypt 签发 → `--sni` 与 `--fallback` 都指向自己域名/自己真站点（fallback 放一个真实的静态站），客户端 `--cafile` 可省略走系统 CA。不要用大站域名配自签名证书，等于自报家门。

## 8. 已知局限清单

1. 未经审计的原型；Python 性能与并发上限低（单进程 asyncio，MemoryBIO 手工泵数据）。
2. 回落是 SNI 级而非 Reality 的 ClientHello 鉴权级；证书需自备且与 SNI 匹配。
3. UDP 仅 IPv4 出口；数据报经 TCP 承载，无丢包语义。
4. 流不跨重连恢复；resumption 只恢复会话身份。
5. 无速率限制、无多用户配额、无流量统计、无配置文件（全命令行参数）。
6. SOCKS5 入口无鉴权，只应绑回环地址。
7. padding 是粗粒度随机填充，不保证对抗基于机器学习的流量分类。

实测记录见 [TESTING.md](TESTING.md)。
