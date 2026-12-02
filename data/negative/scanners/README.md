# 工具型扫描器行为体（负样本：AI 与脚本的区分上界）

## 为什么需要这一部分

我们用来区分「AI 代理」与「人」的行为特征（端点族切换、失败后重试、成功后回访、身份轮换）**在字典枚举脚本上同样成立**。
这一部分量化的就是这个上界：拿真实的工具型扫描器流量去打我们自己的检测器，看它会不会被误判成 AI。

## 采集方式

在自建靶场（AutoFleet/CRAPI 变体）上，**每个扫描器使用一个专属 User-Agent**，因此每个 UA 对应一个独立的行为体，不依赖源 IP 切分（容器退出后 IP 会被 Docker 回收，用 IP 切分不可靠）。

- 工具：`ffuf`（主）、`nuclei`（辅），词表 1,817 条路径
- 并发与时长按容器编号变化，避免所有行为体节奏一致
- 每个容器 3–6 轮枚举，因此单个行为体通常包含 1,800 余个不同路径

## 规模

| 指标 | 数值 |
|---|---:|
NaN
NaN
NaN
NaN

## 每个 User-Agent 的行为体

| User-Agent | 行为体 | 请求数 |
|---|---:|---:|
| `Go-http-client/1.1` | 4 | 11,084 |
| `Wget/1.21.3` | 2 | 10,989 |
| `Mozilla/5.0 (compatible; Bingbot/2.0)` | 1 | 10,914 |
| `axios/1.7.2` | 1 | 10,914 |
| `okhttp/4.9.3` | 1 | 10,914 |
| `python-requests/2.28.2` | 1 | 10,914 |
| `urllib3/2.2.1` | 1 | 10,914 |
| `curl/7.88.1` | 3 | 9,882 |
| `python-requests/2.31.0` | 2 | 9,157 |
| `Mozilla/5.0 (compatible; Googlebot/2.1)` | 2 | 9,145 |
| `Nmap Scripting Engine; https://nmap.org/book/nse.html` | 2 | 9,133 |
| `Java/21.0.1` | 1 | 9,097 |
| `axios/1.6.7` | 1 | 9,097 |
| `libwww-perl/6.72` | 1 | 9,097 |
| `python-urllib/3.11` | 1 | 9,097 |
| `python-requests/2.32.5` | 8 | 8,582 |
| `libwww-perl/6.67` | 2 | 7,322 |
| `python-urllib/3.12` | 2 | 7,322 |
| `Apache-HttpClient/4.5.14 (Java/11.0.20)` | 1 | 7,280 |
| `Java/17.0.11` | 1 | 7,280 |
| `Nikto/2.1.6` | 1 | 7,280 |
| `aiohttp/3.9.5` | 1 | 7,280 |
| `curl/8.4.0` | 1 | 7,280 |
| `curl/8.5.0` | 1 | 7,280 |
| `Go-http-client/2.0` | 3 | 5,563 |
| `Mozilla/5.0 (compatible; YandexBot/3.0)` | 1 | 5,463 |
| `Wget/1.20.3 (linux-gnu)` | 1 | 5,463 |
| `httpx/0.27.0` | 1 | 5,463 |
| `node-fetch/1.0` | 1 | 5,463 |
| `okhttp/4.12.0` | 1 | 5,463 |

## 文件

| 文件 | 内容 |
|---|---|
| `scanner_actors.json` | 行为体元数据（规模、时间窗、方法与状态码分布、源 IP、路径多样性） |
| `scanner_traffic.jsonl.gz` | 原始请求行，gzip 压缩 |

## 已知偏差

- 每个扫描器只用了一个 User-Agent，这在**隔离行为体**上很干净，但不等于真实工具的完整请求组合。
- 词表是自建的 1,817 条常见路径，不是 SecLists 级别的全量字典。
- 全部为 HTTP，未覆盖 DNS / TCP 层的扫描器行为。
