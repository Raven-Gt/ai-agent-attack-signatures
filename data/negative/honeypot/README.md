# 蜜罐行为体（负样本来源）

## 来源

| 节点 | 蜜罐 | 协议 | 数据源 |
|---|---|---|---|
| 腾讯硅谷 `170.106.76.75` | Cowrie | SSH / Telnet | 中央库 `node=tencent-silicon-valley` |
| 腾讯硅谷 `170.106.76.75` | Dionaea | 多协议漏洞利用探测 | 同上 |
| 腾讯硅谷 `170.106.76.75` | ADBHoney | Android Debug Bridge | 同上 |
| 阿里云北京 `8.152.208.142` | H0neytr4p | HTTP / HTTPS | `actors_http_aliyun.jsonl` |

中央采集库：Armbian 节点 `100.76.42.74` 上的 `raven-honeynet` collector，`/opt/raven-honeynet/data/honeynet.sqlite3`。

## 切分口径

| 文件 | 口径 | 行为体数 |
|---|---|---:|
| `actors.jsonl` | ★ **协议层 `session_id`**（蜜罐自己按会话切的） | **68,874** |
| `actors_http_aliyun.jsonl` | **源 IP + 10 分钟窗口**（HTTP 无会话概念） | **2,436** |

两者构成同一套「行为体」抽象，可与正样本的 session 口径（静默 600s 切断）互换使用。

## 类别

- `honeypot` 字段区分采集面：`cowrie`（SSH/Telnet 凭据爆破）、`dionaea`（漏洞利用探测）、`adbhoney`、`h0neytr4p`（HTTP/HTTPS）、`aurelia`。
- `event_type` 区分攻击类型：`cowrie.login.success`（真实入侵成功）、`cowrie.command.input`（真实命令执行）、`cowrie.session.file_download` / `dionaea.file.download`（文件下载）。
- `country` / `latitude` / `longitude` 为源 IP 的 GeoIP 归属（GeoLite2-City）。
- `is_local_test` 标记我们自己的自测流量（12 个行为体），评测时应剔除。
- HTTP 侧的 `trapped` 字段（见原始 H0neytr4p 日志）区分**触发了陷阱的真实攻击**与**未触发的普通访问**——后者即评测所需的正常流量。

## 不包含的内容

**真实攻击 payload 二进制样本（388 个）不在本目录内**，仅保留其 SHA-256 / MD5 / 大小 / 首末次出现时间等元数据（见 `data/aggregate/honeypot_payload_index.csv`）。

## 规模

| 指标 | 数值 |
|---|---:|
| 事件总数（session 口径） | 645,450 |
| 行为体（session 口径） | 68,874 |
| 其中含真实命令 | 60,030 |
| 其中登录成功（真实入侵） | 60,161 |
| 事件数 ≥5 的行为体 | 60,500 |
| 事件数 ≥20 的行为体 | 4,307 |

## Detector behaviour on this corpus

The published detector (14 evidence rules, noisy-OR fusion, decision threshold 0.35) was run over
every actor in this corpus. The features of every actor are in `honeypot_http_features.jsonl`
and the scores in `honeypot_http_scores.json`.

| Population | Actors | Flagged as AI | Rate |
|---|---:|---:|---:|
| Real attackers observed by this honeypot (HTTP) | 29 | **0** | **0.00%** |

That is the measurement that matters for a defender: the detector does not mistake a person for
an AI agent. What it does mistake for one is a *scripted* scanner - measured on the 56 scanner
actors in `../scanners/`, 37.5% of them cross the threshold.

See `docs/RESULTS.md` for the three-population comparison and the features that separate an
AI agent from a human attacker.

## Agent-protocol traffic observed by this corpus

Besides the shell sessions, the HTTP side of this corpus contains **21 real MCP/JSON-RPC
requests** from two distinct clients, captured between 2026-11-21 and 2026-12-01:

```
{"jsonrpc":"2.0","id":5074387,"method":"initialize","params":{
  "protocolVersion":"2025-06-18","capabilities":{"sampling":{},"elicitation":{},...},
  "clientInfo":{"name":"internet-census-mcp-scanner","version":"1.0.0"}}}
```

- `internet-census-mcp-scanner` - 10 requests, protocol version 2025-06-18
- `mcp-fingerprint-probe` - 4 requests, protocol version 2025-03-26 (one of them disguises its
  User-Agent as `zgrab/0.x`)
- a further 7 `rpc.discover` / `call` requests from one address

All of them post to `/mcp` with `Accept: application/json, text/event-stream`. The patterns
were replayed against 9,905,794 real requests and matched zero times; two are published as
tier-1 signatures and three as tier-2. See `docs/TERMINAL_BEHAVIOUR.md`.
