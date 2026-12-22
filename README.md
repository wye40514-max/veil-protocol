# VEIL/2（纱幕协议）— 设计规格与原型说明

> **诚实边界，先说在前面**：这是未经任何安全审计的原型，目的是把几个成熟协议的设计思想拼成一个可运行、可读懂的参考实现。Python 实现的性能上限在百 MB/s 量级且吃单核（实测见 TESTING.md），不要拿它替代 VLESS+Reality / Hysteria2 / TUIC / AnyTLS 上生产。本文不声称它能绕过任何具体审查系统——抗探测能力取决于部署细节（IP、域名、证书、流量形态），不是协议名字。

## 0. VEIL/2 变更与兼容策略

相对 VEIL/1 的变更（其中 HELLO/AUTH_OK 不兼容，故升版本号）：

| 变更 | 说明 |
|---|---|
| HELLO 增加 `flags u8` | bit0 = 客户端支持 Vision 式直通 |
| AUTH_OK 增加 `flags u8 \| scheme_len u8 \| padding scheme` | 服务端下发填充 scheme（AnyTLS 式，服务端统一编排）并确认直通开关 |
| 新增帧 `0x0D VISION` | 某条流检测到内层 TLS 后切换直通模式（大帧、免填充） |
| CLOSE 改为半关闭语义 | 发送方表示"我不再发 DATA"，对端可继续回数据直到自己也 CLOSE；/1 是直接销毁流，会截断半关闭场景的响应 |
| 填充 scheme 化 | 按包序号编排填充长度区间，替代 /1 的粗粒度随机填充；`--padding 0/1/2` 保留为预设 scheme |
| 参数调优 | DATA 分片 16K→64K、初始窗口 256K→2MB、credit 步长 64K→512K、读写批量化（见 §1 性能行） |
| 补齐短板 | UDP IPv6 出口、多用户（命名+各自限速）、连接数/每 IP/每会话流数限制、会话与流空闲超时、PING 保活与死连接检测、JSON 配置文件、异常帧防御（超大 length/未知 type 直接断连） |

**兼容策略**：帧格式本身不变，但 VEIL/2 服务端拒绝 VEIL/1 的 HELLO（走诱饵回落），/1 客户端连 /2 服务端、/2 客户端连 /1 服务端都不能用。客户端与服务端必须一起升级。

## 1. 设计目标

一句话：**VLESS 的极简头部 + Reality 的回落伪装思路 + AnyTLS 式会话复用与填充 scheme + XTLS Vision 式内层 TLS 直通（降级版）+ HTTP/2 式流控**，全部跑在一条 TLS 1.3 连接里。

| 设计点 | 借鉴 | 改了什么 / 为什么 |
|---|---|---|
| 协议层不加密、UUID 鉴权 | VLESS | 外层已有 TLS，协议层再加密是重复劳动。VEIL 只做 UUID 鉴权，加密全交给 TLS 1.3；没有 addon/flow 字段，流控与复用移到帧层统一处理 |
| 未鉴权流量回落真实站点 | Reality | Reality 把鉴权藏在 ClientHello 里，VEIL 做不到（Python ssl 无法定制 ClientHello 字段），退而求其次：**SNI 路由**——SNI 不是约定的伪装域名就把原始字节流 splice 到真实站点；SNI 对了但 UUID/版本错，返回仿 nginx 诱饵 HTTP。差距在 §5/§6 明说 |
| 单连接多路复用 | AnyTLS、smux、HTTP/2 | 9 字节帧头做复用，所有 SOCKS 请求共用一条连接。/2 起 CLOSE 是半关闭，语义对齐 TCP |
| 每流流控窗口 | HTTP/2 / smux | 初始窗口 2MB，接收方每消费 512K 回 WINDOW 帧（/1 是 256K/64K，高 BDP 链路上窗口太小会限速）。没有流控的复用会被一条大下载堵死其他流 |
| 填充 scheme | AnyTLS padding scheme | 服务端在 AUTH_OK 下发 scheme（如 `stop=8,0=30-30,1=100-400,...`）：按连接内包序号，把前 N 个包用 PADDING 帧补到编排的长度区间，之后不再填充。独立 PADDING 帧、接收方直接丢弃，不用猜数据边界。`--padding-scheme` 自定义，`--padding 0` 关闭。注意：scheme 只管连接开头的包，长连接的后续流量形态不靠它 |
| Vision 式直通（降级版） | XTLS Vision | **真 Vision** 检测到内层 TLS 1.3 后把内层 TLS 记录直接 splice 过外层，免双重加密。VEIL 做不到：外层 TLS 由 Python ssl 终止，没有原始记录 splice 通路。/2 实现的是降级版：任一端嗅探到流的首个 DATA 以 TLS 记录头（`0x16/0x17 0x03 0x01-0x04`）开头，就发 VISION 帧把该流切到直通模式——64K 大帧、免填充、credit 步长翻倍。省的是帧层与填充开销，**双重加密仍在**，这是与真 Vision 的本质差距 |
| UDP 中继 | TUIC/Hy2 思路，帧格式学 VLESS | UDP 数据报作为帧在 TLS 连接里走，每报带目标地址。/2 服务端同时开 IPv4+IPv6 两个出口 endpoint，按目标地址族路由（域名先解析并缓存）。代价不变：丢包语义丢失、队头阻塞 |
| 会话恢复 | TLS resumption 精神 | AUTH_OK 发 resumption token（HMAC 签名、1 小时过期），重连带上恢复同一 session_id。token 不是 UUID 替代品。流不跨重连恢复 |
| 性能（实现层） | — | /2：帧解析批量化（一次 socket/TLS 读解析出全部完整帧，payload 用 memoryview 零拷贝切片）、写合并（同一 tick 内的帧拼成一次 TLS 写，只在缓冲超 4MB 时 drain）、服务端 TLS 写同步化（不再每帧 drain）、客户端本地写 writelines 批量。实测大文件吞吐与 /1 基本持平（~120–135 MB/s，共享 CPU 上 TLS+拷贝是瓶颈，见 TESTING.md），小请求延迟略降。窗口/分片调优的收益主要在真实高 BDP 链路，本机回环测不出来——不吹 |

## 2. 线格式

外层：TCP + TLS 1.3（强制）。内层帧（与 /1 相同）：

```
+-----------+--------+-----------+------------------+
| stream_id |  type  |  length   |     payload      |
|   u32 BE  |  u8    |  u32 BE   |  length bytes    |
+-----------+--------+-----------+------------------+
```

- `stream_id = 0`：控制流。客户端数据流用奇数 id，服务端不主动开流。OPEN 用偶数/0 id 视为协议错误，断连。
- 帧类型：`0x01 HELLO`、`0x02 AUTH_OK`、`0x03 OPEN`、`0x04 OPEN_OK`、`0x05 OPEN_FAIL`、`0x06 DATA`、`0x07 CLOSE`（半关闭）、`0x08 WINDOW`、`0x09 PING`、`0x0A PONG`、`0x0B PADDING`、`0x0C UDP_DATA`、`0x0D VISION`。
- 单帧 payload 上限 1MB，超限或未知 type 直接断连（发垃圾帧的对端要么坏了要么在探测）。DATA 分片 ≤64KB。
- 地址编码与 SOCKS5/VLESS 相同：`atyp u8 | addr | port u16 BE`（1=IPv4，3=域名，4=IPv6），解码做截断校验。

各帧 payload：

- **HELLO**：`version u8 (=2) | uuid 16B | token_len u8 | resumption_token | flags u8 | 随机填充`
- **AUTH_OK**：`session_id 8B | token_len u8 | 新 token | flags u8 | scheme_len u8 | scheme ascii | 随机填充`
- **OPEN**：`net u8 (1=TCP, 2=UDP) | 地址编码`
- **DATA**：原始字节，受流控窗口约束
- **VISION**：空。发送方宣布该流进入直通模式
- **WINDOW**：`credit u32 BE`
- **UDP_DATA**：`地址编码 | 数据报`
- **PING/PONG/PADDING**：任意字节，PADDING 直接丢弃

填充 scheme 语法（同 AnyTLS）：`stop=N` 表示只对前 N 个包填充；`i=lo-hi` 表示第 i 个包（0 基，含全部帧类型计数）用 PADDING 帧补到总长落在 [lo,hi] 随机取值；本身已超长的包不补。直通模式的 DATA 帧豁免填充（但仍计数）。预设：level 1 = `stop=8,0=30-30,1=100-400,2=400-500,3=400-500,4..7=500-1000`；level 2 延到 16 个包、最大 2000。

## 3. 握手流程

```
客户端                                          服务端
  | --- TCP connect --------------------------> |
  | --- TLS ClientHello (SNI=伪装域名) -------> |  peek SNI
  |                                             |  SNI 不对 → 原始字节 splice 到真实站点
  | <=========== TLS 1.3 握手 =================> |
  | --- HELLO (v2, uuid, [token], flags) -----> |  校验版本+UUID
  |                                             |  不对 → 诱饵 HTTP 后关闭
  | <-- AUTH_OK (session, token, flags, scheme) |
  | --- OPEN (stream 1, TCP, example.com:443) -> |
  | <-- OPEN_OK ------------------------------- |
  | <=========== DATA / WINDOW 双向 ===========> |
  | --- VISION (stream 1) --------------------> |  嗅探到内层 TLS 时任一端发出
  | <=========== 直通模式 DATA ===============> |
  | --- CLOSE (stream 1) ---------------------> |  半关闭：我发完了
  | <-- DATA ... CLOSE ----------------------- |  对端回完再关
```

保活与清理：客户端每 25s（`--ping-interval`）发 PING，连续 3 个周期无 PONG 判定对端已死并断开重连（治 NAT 超时/服务端崩溃的半开连接）；服务端会话 180s 无任何帧断开（`--idle-timeout`），单流 600s 无数据关闭（`--stream-timeout`）。

服务端实现细节：`ssl.MemoryBIO` 手工驱动 TLS，终止前 peek SNI 决定 splice 还是自己终止；/2 写路径同步化 + 写合并，不再每帧 `drain()`。

## 4. 客户端

本地 SOCKS5 入口（无鉴权，仅建议绑回环）：TCP CONNECT + UDP ASSOCIATE。所有请求复用一条连接，断线自动重连带 resumption token。填充 scheme 以服务端下发的为准，本地 `--padding` 只是服务端没下发时的兜底预设。

证书验证：`--cafile` 指定 CA/固定证书（推荐）；`--insecure` 只为自签名原型测试存在，生产禁用。

## 5. 安全分析（原型视角）

**做对的：**
- 加密与完整性完全依赖 TLS 1.3，不自创密码学。唯一自研用法是 resumption token 的 HMAC-SHA256 + `compare_digest`。
- 探测面：错 SNI 看到真站点；对 SNI 错 UUID/版本看到诱饵 HTTP；异常帧直接断连，不暴露帧协议细节。
- 填充 scheme 编排连接开头包长；直通模式只对已加密的内层 TLS 免填充。
- /2 新增资源上限：总连接数（默认 256）、每 IP（32）、每会话流数（256）、可选每用户/每会话限速、空闲超时——公网部署被扫描/滥用的面收窄了，但仍无流量统计与配额。

**没做到的 / 已知弱点：**
- **证书不是借来的**（同 /1）：服务端用自己的证书，SNI 写大站域名配自签名一验就穿。生产必须用与伪装 SNI 匹配的真证书（自己域名 + Let's Encrypt），伪装叙事是"普通 HTTPS 站点"。
- **鉴权不在 ClientHello 里**：先完成 TLS 握手才分流，握手指纹（JA3/JA4、证书）是暴露面。
- **直通不是真 Vision**：双重加密仍在，帧头仍在；只是省填充与小帧开销。内层 TLS 嗅探只看首包记录头，误判概率低但存在（首包恰好以 `16 03 01` 开头的明文协议会被误切直通，后果只是免填充，不影响正确性）。
- 流量形态：单条长连接 + 帧长分布仍可能被统计分类；scheme 只编排开头 8–16 个包。
- resumption token 泄露 = 1 小时内可冒充"老会话"（仍需 UUID，风险有限）。
- UDP 走 TCP：队头阻塞，游戏/通话类 UDP 明显差于 TUIC/Hy2。客户端 UDP 入口仍只绑 IPv4 回环（SOCKS5 回复单地址），IPv6 目标靠服务端出口解决。

## 6. 与成熟协议对比

| | VEIL/2（本原型） | VLESS+Reality | Hysteria2 | TUIC | AnyTLS |
|---|---|---|---|---|---|
| 传输层 | TCP+TLS 1.3 | TCP+TLS（借用） | QUIC/UDP | QUIC/UDP | TCP+TLS |
| 鉴权位置 | TLS 内 UUID | ClientHello 内 | QUIC 内 | QUIC 内 | TLS 内 |
| 探测回落 | SNI splice + 诱饵 HTTP | 真站点全量回落 | 伪装 HTTP/3 站点 | 无 | 无专门回落 |
| 多路复用 | 帧复用+流控+半关闭 | mux addon（可选） | QUIC 原生流 | QUIC 原生流 | 会话复用 |
| 内层 TLS 处理 | 直通降级版（免填充大帧） | Vision 免双重加密 | QUIC 本身即加密层 | 同左 | 无 |
| UDP | 帧封装，v4/v6 出口 | 帧封装 | QUIC datagram | QUIC datagram | 帧封装 |
| 长度指纹对抗 | padding scheme（服务端下发） | 无（靠 TLS 形态） | Brutal 主打速度 | 无 | padding scheme |
| 会话恢复 | resumption token | 无 | 连接迁移 | 0-RTT | 会话复用 |
| 多用户/限速 | 有（命名用户、令牌桶） | 面板生态 | 面板生态 | 面板生态 | 面板生态 |
| 成熟度 | 原型，未审计 | 久经实战 | 久经实战 | 久经实战 | 较新，生态在涨 |

VEIL 的定位不是"更好"，是"把各家的一个想法各拿一块拼起来看长什么样"。真要日常用，继续用花云 + Loon/Stash。

## 7. 运行

### 一键安装（Debian/Ubuntu VPS）

```bash
curl -fsSL https://raw.githubusercontent.com/wye40514-max/veil-protocol/main/install.sh -o install.sh
bash install.sh
```

脚本自动装依赖、拉代码到 `/opt/veil`、生成 UUID 与自签名证书、写
`/etc/veil/config.json`、注册 systemd 服务并打印客户端连接命令；
支持 `status` / `update` / `uninstall` 子命令。完整教程（含手动安装、
Loon/Stash/Shadowrocket 转接、换真证书、故障排查）见
[TUTORIAL.md](TUTORIAL.md)。

### 手动运行

命令行（与 /1 基本兼容，新增参数都有默认值）：

```bash
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 30 -nodes \
  -subj "/CN=www.microsoft.com" -addext "subjectAltName=DNS:www.microsoft.com"
UUID=$(python3 -c "import uuid; print(uuid.uuid4())")
python3 server.py --port 8443 --uuid $UUID --cert cert.pem --key key.pem \
  --sni www.microsoft.com --fallback www.microsoft.com:443
python3 client.py --socks 127.0.0.1:11080 --server <服务器IP>:8443 \
  --uuid $UUID --sni www.microsoft.com --cafile cert.pem --resume-file resume.token
curl --socks5-hostname 127.0.0.1:11080 https://example.com/
```

或 JSON 配置文件（命令行参数覆盖文件值）。服务端 `server.json`：

```json
{"listen":"0.0.0.0","port":8443,"cert":"cert.pem","key":"key.pem",
 "sni":"your.domain","fallback":"your.domain:443",
 "padding_scheme":"stop=8,0=30-30,1=100-400,2=400-500",
 "vision":true,"rate_limit_kbps":0,
 "max_connections":256,"max_per_ip":32,"max_streams":256,
 "idle_timeout":180,"stream_timeout":600,
 "users":[{"name":"alice","uuid":"<uuid>"},
          {"name":"bob","uuid":"<uuid>","rate_kbps":5120}]}
```

客户端 `client.json`：

```json
{"socks":"127.0.0.1:11080","server":"<服务器IP>:8443","uuid":"<uuid>",
 "sni":"your.domain","cafile":"cert.pem","resume_file":"resume.token",
 "vision":true,"ping_interval":25}
```

```bash
python3 server.py --config server.json
python3 client.py --config client.json
```

生产证书建议同 /1：自己域名 + Let's Encrypt，`--sni`/`--fallback` 指向自己域名/真站点。不要用大站域名配自签名。

## 8. 已知局限清单

1. 未经审计的原型；Python 性能上限低（单进程 asyncio + MemoryBIO），大文件吞吐与 /1 持平约 120–135 MB/s（本机共享 CPU 实测），瓶颈是 TLS 与内存拷贝，不是帧层。
2. 回落是 SNI 级而非 Reality 的 ClientHello 鉴权级；证书需自备且与 SNI 匹配。
3. 直通是降级版：双重加密与帧头都在，不是真 Vision。
4. UDP 经 TCP 承载，无丢包语义；客户端 UDP 入口仅 IPv4 回环（服务端出口已支持 v4+v6）。UDP 数据报往返未在本机沙盒验证（沙盒禁 UDP sendto），见 TESTING.md。
5. 流不跨重连恢复；resumption 只恢复会话身份。
6. 无流量统计/配额/到期管理；限速是令牌桶粗粒度实现（突发 = 1 秒量）。
7. SOCKS5 入口无鉴权，只应绑回环。
8. padding scheme 只编排连接开头包长，不保证对抗机器学习流量分类。
9. VEIL/1 与 /2 不互通，须同步升级。

实测记录见 [TESTING.md](TESTING.md)。
