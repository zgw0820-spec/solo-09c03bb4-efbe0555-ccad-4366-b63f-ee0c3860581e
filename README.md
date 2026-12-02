# 双网段 dnsmasq 租约驱动的权威 DNS

两套 DHCP（dnsmasq，两个独立网段）各自导出**全量 IPv4 租约文件**，由 FastAPI
接收、校验后落盘；独立的 UDP 权威 DNS 进程（dnslib）轮询同一数据卷，热加载
后对内网域 `intranet.local`（可配置）提供：

- A 查询：`主机名.内网域` → 租约 IPv4 地址；
- PTR 查询：两段地址的 `in-addr.arpa` 反查 → 主机名 FQDN；
- 区域顶点的 SOA/NS；其余名称/类型返回权威 NXDOMAIN（不提供递归）。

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

## 目录结构

```
app/
  config.py      环境变量配置与网段校验（两网段不得重叠）
  leases.py      dnsmasq 租约文件解析/整文件校验
  storage.py     每段快照的原子持久化与按 mtime 热加载
  resolver.py    不可变 DNS 视图：到期过滤、重名挂起、TTL 计算
  dns_server.py  dnslib 权威 UDP 服务 + 轮询线程
  api.py         FastAPI 接收端
  run_api.py / run_dns.py  进程入口
  dig.py         容器内迷你 dig（不依赖 bind-utils）
tests/           54 项 pytest（解析、视图、存储、API、真实 UDP 端到端、并发导入）
samples/         试跑样例（scripts/make_samples.py 按当前时间生成）
scripts/         trial.sh 试跑、run_local.sh 无 Docker 本地启动、make_samples.py
Dockerfile, docker-compose.yml, requirements.txt, .env.example
```

## HTTP 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/health` | 存活检查 |
| GET | `/segments` | 两段的网段、租约数、有效/到期数 |
| GET | `/segments/{seg}` | 单段状态 |
| PUT | `/segments/{seg}/leases` | 上传**全量** dnsmasq 租约文本（`text/plain`），整文件替换本段 |
| GET | `/segments/{seg}/leases` | 查看本段当前快照（含剩余秒数） |

租约行格式（dnsmasq 原生，4 或 5 字段均可，`#` 注释与空行忽略）：

```
<到期 epoch> <MAC> <IPv4> <主机名|*> <client-id|*>
```

非法情形（字段数错误、到期时间非数字/负数、MAC/IP/主机名格式错、IPv6、
地址不属于本段、段内 IP 重复）都会返回 `400` 并保留上一份快照。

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
冲突租约移除后自动恢复 → 再导入恢复初始状态。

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
| `DNS_LISTEN_HOST/PORT` | `0.0.0.0:53` | DNS 监听 |
| `API_LISTEN_HOST/PORT` | `0.0.0.0:8080` | API 监听 |

## 运行测试

```bash
pip install -r requirements.txt pytest
python -m pytest tests/ -q
```
