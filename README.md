# 双网段 dnsmasq 租约驱动的权威 DNS + 装机抓包租约核对

两套 DHCP（dnsmasq，两个独立网段）各自导出**全量 IPv4 租约文件**，由 FastAPI
接收、校验后落盘；独立的 UDP 权威 DNS 进程（dnslib）轮询同一数据卷，热加载
后对内网域 `intranet.local`（可配置）提供：

- A 查询：`主机名.内网域` → 租约 IPv4 地址；
- PTR 查询：两段地址的 `in-addr.arpa` 反查 → 主机名 FQDN；
- 区域顶点的 SOA/NS；其余名称/类型返回权威 NXDOMAIN（不提供递归）。

另外，装机抓包（DHCPv4 首次选址）可上传到对应网段复查：服务解析经典
Ethernet PCAP，合并重传后判定每笔分配是否被 ACK 确认，并对照本段租约快照
核对 IP/MAC，给出可复查的编号与结论。

## 语义约定（对应需求）

| 需求 | 实现 |
| --- | --- |
| 两个网段同时导入、各自只替换本段文件 | `PUT /segments/{seg1\|seg2}/leases`，每段一个快照文件 `leases-<seg>.json`，原子 `tmp+rename`，互不影响 |
| 导入期间照常应答 | DNS 持有不可变视图，整视图原子切换；写入为原子替换，并发查询永远读到完整旧视图或完整新视图 |
| 文件有误沿用本段上一份 | 整文件全量校验（任一行非法即 HTTP 400），校验通过前不写盘，旧快照继续服务 |
| 同一主机名多笔有效租约 | 暂停该名的 A 查询，同时暂停涉及的全部地址的 PTR 查询（NXDOMAIN） |
| 租约到期自动停止供出旧绑定 | 每次重建视图时过滤到期租约，无需新文件；只剩一笔有效租约时自动恢复正/反查 |
| TTL 不超过租约剩余秒数 | 每条记录 `TTL = min(租约剩余秒数, DNS_TTL_MAX)`；`expiry=0` 的静态/BOOTP 租约不过期，取 `DNS_TTL_MAX` |
| 无主机名租约（dnsmasq `*`） | 不参与 A，也不产生 PTR |
| 租约导入附 UTC 采集时刻 | `PUT /segments/{seg}/leases?captured_at=2026-12-02T08:30:00Z`（ISO 8601 且必须带时区偏移），随快照持久化 |
| 装机抓包上传复查 | `POST /segments/{seg}/pcap`（经典 Ethernet PCAP），返回 `review_id`，存档于 `pcap-reviews/` 子目录 |
| 首次选址确认判定 | ACK 的客户端 MAC、事务号（xid）、服务器标识（option 54）与 SELECTING REQUEST 一致，且 yiaddr 正是请求地址（option 50）才算 `confirmed`；同 (MAC, xid) 重传合并为一笔 |
| 证据不全 | 无 ACK、孤儿 ACK、ACK 地址/服务器标识不符、收到 NAK 等一律 `pending` 并注明原因；续约/释放等非首次选址消息只计数不参与 |
| 租约核对 | 本段最近成功快照的采集时刻落在 ACK 所授租期 `[ACK时刻, ACK时刻+option51]` 内时，按**采集时有效**的租约核对：吻合 `match` / 缺租约 `missing_lease` / MAC 不符 `mac_mismatch`；其余（无快照、快照无采集时刻、采集时刻在租期外、ACK 未带租期）报 `not_verifiable` 并注明原因 |
| 补导与查询并发 | 快照原子替换，复查查询不阻塞；一次核对只读一份快照对象；导入成功后新查询自动用新版（核对结论在每次查询时按当前快照重算） |

## 目录结构

```
app/
  config.py      环境变量配置与网段校验（两网段不得重叠）
  leases.py      dnsmasq 租约文件解析/整文件校验
  storage.py     每段快照的原子持久化与按 mtime 热加载；抓包复查存档
  pcap.py        经典 Ethernet PCAP 解析，提取 DHCPv4 消息（纯 struct，无依赖）
  review.py      首次选址事务归并、确认判定、按快照核对
  resolver.py    不可变 DNS 视图：到期过滤、重名挂起、TTL 计算
  dns_server.py  dnslib 权威 UDP 服务 + 轮询线程
  api.py         FastAPI 接收端（租约导入 + 抓包复查）
  run_api.py / run_dns.py  进程入口
  dig.py         容器内迷你 dig（不依赖 bind-utils）
tests/           101 项 pytest（解析、视图、存储、API、真实 UDP 端到端、并发导入、PCAP 解析与核对）
samples/         试跑样例（scripts/make_samples.py 按当前时间生成租约；make_pcap_samples.py 生成装机抓包）
scripts/         trial.sh 试跑、run_local.sh 无 Docker 本地启动、make_samples.py、make_pcap_samples.py
Dockerfile, docker-compose.yml, requirements.txt, .env.example
```

## HTTP 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/health` | 存活检查 |
| GET | `/segments` | 两段的网段、租约数、有效/到期数 |
| GET | `/segments/{seg}` | 单段状态（含快照采集时刻） |
| PUT | `/segments/{seg}/leases` | 上传**全量** dnsmasq 租约文本（`text/plain`），整文件替换本段；`?captured_at=` 附快照 UTC 采集时刻 |
| GET | `/segments/{seg}/leases` | 查看本段当前快照（含剩余秒数） |
| POST | `/segments/{seg}/pcap` | 上传单网段经典 Ethernet PCAP（DHCPv4 首次选址），返回 `review_id` 与完整报告（201） |
| GET | `/pcap-reviews` | 列出存档的复查（可按 `?segment=` 过滤） |
| GET | `/pcap-reviews/{review_id}` | 按编号复查；核对结论按本段**当前**快照实时重算 |

租约行格式（dnsmasq 原生，4 或 5 字段均可，`#` 注释与空行忽略）：

```
<到期 epoch> <MAC> <IPv4> <主机名|*> <client-id|*>
```

非法情形（字段数错误、到期时间非数字/负数、MAC/IP/主机名格式错、IPv6、
地址不属于本段、段内 IP 重复）都会返回 `400` 并保留上一份快照。

## 装机抓包复查（DHCPv4 首次选址）

`POST /segments/{seg}/pcap` 接收**经典 libpcap 格式**（Ethernet，含 802.1Q
VLAN 解包；pcapng 与其它链路类型明确拒绝，超限返回 413），只分析 UDP 67/68
之间的 DHCPv4 报文：

- 只处理首次选址（SELECTING：REQUEST 同时带 option 50 请求地址与 option 54
  服务器标识）；续约、init-reboot、RELEASE/INFORM/DECLINE 计入
  `ignored_messages`，不参与判定；
- 同一 `(客户端 MAC, xid)` 的 DISCOVER/REQUEST/ACK 重传合并为一笔事务；
- **确认（confirmed）**：存在 ACK，其客户端 MAC、xid、option 54 与 REQUEST
  一致，且 yiaddr 正是 option 50 请求的地址；
- **待核实（pending）**：证据不全——REQUEST 无 ACK、ACK 无 REQUEST、ACK
  所授地址或服务器标识与 REQUEST 不符、收到 NAK，均注明具体原因；
- 确认的分配再对照本段最近成功导入的快照核对：快照采集时刻（导入时的
  `captured_at`）落在 ACK 所授租期 `[ACK时刻, ACK时刻+option51]` 内时，按
  **采集时有效**的租约判定 `match` / `missing_lease` / `mac_mismatch`；
  否则给出 `not_verifiable` 及原因（未导入过快照、快照无采集时刻、采集
  时刻在租期外、ACK 未携带租期选项）。

上传即存档（`review_id`，落盘 `/data/pcap-reviews/`），报告里的核对结论在
**每次查询时按当前快照重算**：补导期间查询照常，一次核对只读一份快照，
导入成功后新查询自动用新版。

```bash
# 样例抓包的时间戳在生成时写入，先试跑前重新生成，让租期窗口覆盖当前时刻
python3 scripts/make_pcap_samples.py

# 上传抓包，拿复查编号
curl -fsS -X POST -H 'Content-Type: application/vnd.tcpdump.pcap' \
  --data-binary @samples/seg1-install.pcap \
  http://127.0.0.1:8080/segments/seg1/pcap

# 导入带采集时刻的租约快照后，用编号复查（结论随快照更新）
curl -fsS -X PUT --data-binary @samples/seg1.leases \
  "http://127.0.0.1:8080/segments/seg1/leases?captured_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
curl -fsS http://127.0.0.1:8080/pcap-reviews/<review_id>
curl -fsS "http://127.0.0.1:8080/pcap-reviews?segment=seg1"
```

## Docker Compose 启动

```bash
cp .env.example .env          # 按需修改网段/域名/TTL
docker compose up -d --build
docker compose ps
# API  -> http://127.0.0.1:8080
# DNS  -> 127.0.0.1:5353/udp（宿主 53 常被占用；生产可改为 "53:53/udp"）
```

两容器共享命名卷 `lease-data`（挂载到 `/data`）：API 只写、DNS 只读+轮询。

## 试跑样例

```bash
# 方式 A：compose
docker compose up -d --build
./scripts/trial.sh

# 方式 B：无 Docker（本机 venv 内有 fastapi/uvicorn/dnslib）
VENV_PY=/path/to/venv/bin/python DNS_LISTEN_PORT=5354 bash scripts/run_local.sh
USE_COMPOSE=0 DNS_PORT=5354 PY=/path/to/venv/bin/python bash scripts/trial.sh
```

试跑覆盖：双段导入 → 正反查 → TTL 受剩余租约时间约束 → 重名 `laptop-7`
双向挂起 → 坏文件 400 且旧绑定不变 → 短租约到期自动消失（约 45 秒等待）→
冲突租约移除后自动恢复 → 再导入恢复初始状态 → 上传装机抓包拿复查编号 →
快照无采集时刻时核对注明原因 → 附采集时刻重导后复查给出
吻合/MAC 不符/缺租约三种结论 → 列出存档复查。

手动查询：

```bash
python -m app.dig @127.0.0.1 -p 5353 -t A   bench-1.intranet.local
python -m app.dig @127.0.0.1 -p 5353 -t PTR 21.1.10.10.in-addr.arpa
curl -X PUT --data-binary @samples/seg1.leases \
  http://127.0.0.1:8080/segments/seg1/leases
```

## 配置项（环境变量）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SEG1_CIDR` / `SEG2_CIDR` | 必填 | 两网段，IPv4 且不得重叠 |
| `DNS_DOMAIN` | `intranet.local` | 单一内网域 |
| `DNS_TTL_MAX` | `300` | TTL 上限秒数，实际 TTL 不超过租约剩余时间 |
| `DNS_POLL_INTERVAL` | `0.5` | DNS 进程轮询数据卷间隔（秒） |
| `DNS_DATA_DIR` | `/data` | 快照目录（compose 中为共享卷） |
| `PCAP_MAX_BYTES` | `67108864` | 单个上传抓包的大小上限（字节），超限返回 413 |
| `DNS_LISTEN_HOST/PORT` | `0.0.0.0:53` | DNS 监听 |
| `API_LISTEN_HOST/PORT` | `0.0.0.0:8080` | API 监听 |

## 运行测试

```bash
pip install -r requirements.txt pytest
python -m pytest tests/ -q
```
