# arXiv 投稿 —— 所有需要填的字段（已备好）

## 1. 提交包

```
F:\UserData\Desktop\北京中关村\压缩归档\论文投稿\arxiv-submission.tar.gz   (364 KB)
  ├─ main.tex          1010 行
  ├─ main.bbl          (已生成，arXiv 不跑 bibtex，必须带)
  ├─ REFERENCES.bib
  └─ figures/fig01..fig12.pdf   (12 张矢量图)
```

本地已验证：18 页、**Overfull 0 / Underfull 0 / Undefined 0**、arXiv 安全的 class。

## 2. 表单要填的字段（照抄）

### Title
```
Attribution Limits of AI Pentest Agents: An Empirical Study of 65 Audited Codebases
```

### Authors  ← **需要你确认格式**
```
Junyan Liu (Tianjin University)
```
（邮箱 `liujunyan@tju.edu.cn` 填在下一栏）

### Subjects / Categories
```
Computer Science > Cryptography and Security (cs.CR)   ← 主分类
Computer Science > Networking and Internet Architecture (cs.NI)
```

### Abstract
```
We report an empirical study of 65 AI penetration-testing agent frameworks, combining
static source auditing with live traffic collection and scoring against three real-world
corpora.

We extract 618 traffic signatures and tier them by attributability: 66 are
framework-exclusive and observable in an HTTP access log (T1), 342 express generic attack
semantics (T2), and 210 are generic tooling identifiers or over-broad patterns (T3). The
T1 set is validated against 9,905,794 public internet requests from 80,987 source
addresses and 142,705 real WAF attack transactions spanning 30 days; it matches zero
rules in both corpora, and exactly one source address matches two or more rules.

Alongside the signatures we build an actor-level behavioural detector whose decision unit
is the actor (all requests from one source address within a time window). 141
features grouped into eleven families feed seventeen evidence rules fused with a noisy-OR
model. Across 15 live agent captures covering 12 frameworks the detector reaches 86.7%
segment recall and 83.3% framework recall (one-sided 95% lower bound 0.779), retains 90%
recall under leave-one-framework-out, and runs at a 2.72% false-positive rate on 1,582
real attacker actors (95% CI [2.02%, 3.64%]).

The central negative result is that attribution and detection are different problems, and
neither is solved by signatures alone. An agent that delegates to sqlmap, ffuf or nuclei
is indistinguishable from a human running the same tool: on six scanner actors the
false-positive rate is 66.67% and raising the decision threshold does not help. We
quantify this boundary with three independent pieces of evidence, and show that the only
reliable attribution signal for an AI agent is its outbound traffic to an LLM gateway,
which requires egress logs rather than passive inspection.

We release the signatures, the captured datasets and the evaluation code so that every
reported measurement can be reproduced and extended.
```

### Comments
```
18 pages, 12 figures. Code, datasets and the full evaluation pipeline:
https://github.com/Raven-Gt/ai-agent-attack-signatures
```

### License
```
arXiv.org perpetual non-exclusive license to distribute this article
(默认选项，不用改)
```

### Report（DOI 字段，optional）
```
留空 —— arXiv 会自动分配 DOI
```

## 3. 你要做的两步（我做不了）

1. **注册/登录 arxiv.org**
   - https://arxiv.org/login → 没有账号就点 **Register**
   - 邮箱填 `liujunyan@tju.edu.cn`（机构邮箱，可通过 arXiv 的机构邮箱验证）
   - **去邮箱点验证链接**（这一步必须你本人操作）

2. **把包拖上去**
   - https://arxiv.org/submit → **Upload a new submission**
   - 把 `arxiv-submission.tar.gz` 拖到上传框
   - 分类选 `cs.CR`

登录后告诉我，我可以用浏览器把剩下的字段全部填好（标题/摘要/分类/Comments），
最后只留「上传文件」和「Submit」两个动作给你点。
