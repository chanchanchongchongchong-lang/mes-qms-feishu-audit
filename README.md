> **项目导航**：[个人主页](https://github.com/chanchanchongchongchong-lang) · [b2b-compliance-rag-eval（合规 RAG 与评测）](https://github.com/chanchanchongchongchong-lang/b2b-compliance-rag-eval) · [expcite（引用溯源校验）](https://github.com/chanchanchongchongchong-lang/expcite)

# mes-qms-feishu-audit

离散制造场景下用于核对来料质检（QMS）、产线工单（MES）和售后退修（RMA）数据的本地 SQLite 稽核与飞书预警脚本。所有样本数据均为本地固定种子（`seed=2027`）生成的中性合成记录，零第三方依赖（仅 Python 3.10+ 标准库），支持在断网环境一键跑通离线验证。

## 快速运行

在仓库根目录执行（若 `data/ops_demo1.db` 不存在，入口脚本会自动调用 `src/generate_data.py` 建库）：

```bash
# 离线运行全部检查项（自动建库、6 表校验、10 条口径 SQL、全 5 类脱敏断言、L0 分流与飞书 Card 2.0 报文）
python -X utf8 run_audit.py --dry-run

# 同时打印完整的模拟飞书 Card 2.0 JSON 报文
python -X utf8 run_audit.py --dry-run --show-card-json

# 运行单元测试
python -X utf8 -m unittest discover -s tests -v
```

正常执行后输出 `AUDIT_PIPELINE_VERIFY: ALL 4 GATES PASSED (0 ERRORS)`。

## 主要设计与解决的问题

### 1. 三张业务表统一关联与脏数据隔离
来料、产线和退修记录通常分在不同系统，批次号对不上，直接用 `WHERE qty > 0` 过滤又容易掩盖录单错误。脚本参考 ISA-95、IATF 16949 和 RMA 8D 的字段习惯，在 SQLite（`STRICT + WAL`，强制校验 `SQLite >= 3.37.0` 与逐连接 `PRAGMA foreign_keys = ON`）里建了 3 张业务表（`qms_supplier_iqc`、`mes_work_orders`、`rma_returns`，合计 1,477 条有效记录）和 3 张辅助表（`dq_quarantine`、`alert_silence_state`、`bitable_sync_map`），通过 `lot_id` 和 HMAC 假名化 `sn_hash` 串联。

违例数据不会静默丢弃，而是连同原始 JSON 写进 `dq_quarantine`（样本拦截 90 条，脏数据率 5.74%）。单表有效率低于 95% 时自动标为 `DQ_DEGRADED`（如样本中 `rma_returns` 有效率 91.70%），提醒先排查源数据，防止误报。

### 2. 10 条固定口径 SQL
为了避免不同人拉数口径不一致，常用统计固化在 [sql/10_business_sql.sql](sql/10_business_sql.sql) 的 10 条兼容 SQLite 3.37+ 的 SQL 里，总耗时约 12 ms：
- 区分承诺日 OTD、原始需求日 OTD 和严格 OTIF，暴露改期带来的口径水分；
- 用 `julianday` 按自然日算产量加权 7 日移动平均（MA7），防止停产日拉偏均值；
- 用显式 `ROWS` 窗口做帕累托累计占比，处理连续低良率区间、COPQ 损失排序和跨年 ISO 周（含 `2026-W53`）。

### 3. Pre-LLM 脱敏与 L0 规则/缓存分流边界
所有指标汇总均在 SQLite 内算完，不交给大模型做算术。本仓库在离线模式下**提供确定性 L0 规则/哈希缓存分流 + Pre-LLM PII 正则脱敏 + 可选 L2 LLM 接口边界（离线模式零实网 LLM API 调用）**：
- 5 类 PII 与商密字段强制遮蔽并做零残留断言：`PHONE`、`EMAIL`、`NET_ADDR`、`AMOUNT`、`PERSON_TITLE`；
- 样本实测（1,477 条有效记录）：筛出 579 条非标异常文本，经 L0 哈希缓存（452 条）与制造缺陷词典规则（12 条）拦截 80.14%，仅 115 条（7.79%）留待可选的外部 LLM 接口进一步归因。

如后续接入外部 LLM API，单次调用费用建议按实际模型刊例与命中率透明估算：

```text
单次调用估算成本 = (in_cache_hit × p_hit + in_cache_miss × p_in + out_tokens × p_out) / 1,000,000
总调用成本       = N_l1 × UnitCost(L1) + N_l2 × UnitCost(L2)
```

本仓库当前快照按单次 `1,450 input + 180 output tokens` 估算，仅 115 条长尾非标文本子集需入模（约 `166,750 input + 20,700 output tokens`）。

### 4. 飞书同步控量、防重与交互边界
飞书基础版单表上限 2,000 行且并发写入容易触发 `1254291` 锁冲突。同步逻辑限制只传汇总和异常摘要（不超过 1,500 行），按 `BATCH_SIZE=200` 串行写入；通过 `bitable_sync_map` 和 UUIDv4 `client_token` 双层防重复插入；告警经 `alert_silence_state` 分级静默（冷却 30 分钟），最后由自定义机器人带 `timestamp + "\n" + secret` 的 HMAC-SHA256 签名推送 Card 2.0 卡片。

**飞书接口能力边界**：自定义机器人 Webhook（`HMAC-SHA256` 签名）**仅支持单向 Card 2.0 通知与 URL 外链跳转，不支持服务端卡片按钮回调**；若需卡片交互回调（如群内一键指派/闭环），需切换为企业自建应用并接入 WebSocket 长连接。

## 数据流向

```mermaid
flowchart LR
    A["合成业务流<br/>QMS 来料 / MES 产线 / RMA 退修"] --> B["前置脱敏与数据校验<br/>HMAC-SHA256 假名化 + DQ 规则"]
    B -->|违例记录| C["dq_quarantine<br/>脏数据隔离表"]
    B -->|有效记录| D["SQLite 6 表 (WAL + STRICT)<br/>qms_supplier_iqc / mes_work_orders / rma_returns"]
    D --> E["10 条固定口径 SQL<br/>ISO周 / OTIF / ROWS帕累托 / 加权MA7 / COPQ"]
    D -->|非标异常文本| F["全 5 类 PII 脱敏 + L0 规则缓存<br/>（可选 LLM 接口边界，离线零调用）"]
    E --> G["飞书同步与静默控制<br/>bitable_sync_map 防重 + alert_silence_state"]
    F --> G
    G --> H["飞书多维表格 (<=1,500行)<br/>异常台账与 8D 跟踪"]
    G --> I["飞书群机器人 Card 2.0<br/>单向通知 + URL 跳转（HMAC-SHA256）"]
```

## 演进路线（存储扩容）

```text
SQLite (单厂低并发写，瓶颈在粗粒度写锁而非容量)
  -> PostgreSQL (多产线并发写与行级锁事务)
  -> DuckDB / 离线数仓 (跨年大表离线聚合)
```

## 仓库结构

```text
.
├── run_audit.py                  # 一键离线验真入口（首次运行自动建库）
├── src/
│   ├── __init__.py
│   ├── generate_data.py          # 固定种子合成数据生成器（6 表 STRICT + WAL）
│   ├── run_sql_verify.py         # 10 条固定口径 SQL 逐条回归脚本
│   └── feishu_sync_and_alert.py  # 飞书多维表格幂等同步与 Card 2.0 告警模块
├── sql/
│   ├── schema.sql                # 6 表 STRICT 建表定义
│   └── 10_business_sql.sql       # Q01..Q10 业务口径 SQL
├── tests/
│   └── test_audit_pipeline.py    # unittest 端到端单元测试
└── .github/workflows/ci.yml      # GitHub Actions (ubuntu/windows × Python 3.10/3.12)
```
