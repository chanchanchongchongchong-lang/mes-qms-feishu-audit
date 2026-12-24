# 硬科技制造运营数据稽核与异常预警闭环系统（交付演示版）

> **一句话定位**：面向离散制造与硬科技供应链（MES / QMS / RMA），以 **6 表 `STRICT + WAL` SQLite 确定性引擎 + L0 规则/国产轻量大模型分级归因 + 飞书多维表格双层幂等与 Card 2.0 告警**，将跨系统人工对账从小时级压缩至秒级，并将大模型月度归因成本压降 **99.85%**。

---

## 1. 业务痛点与核心价值

| 制造业典型运营痛点 | 传统手工 / 粗放脚本缺陷 | 本系统工程解法与量化结果 |
|---|---|---|
| **MES / QMS / RMA 三本账割裂** | 产线良率、来料质检与全球退修孤岛化，出厂合格批次上市爆发无法反向溯源 | 对标 **ISA-95 / IATF 16949 / RMA 8D** 建立统一批次血缘键（`lot_id` + HMAC 假名化 `sn_hash`），10 条核心 SQL 总耗时 **< 10 ms** |
| **脏数据静默污染 KPI** | 简单 `WHERE qty > 0` 丢弃异常，掩盖上游录单偏倚并伪造虚假良率 | **Quarantine-First 隔离优先**：违例记录携完整 JSON 载荷落入 `dq_quarantine`；单表有效率 `< 95%` 自动触发 `DQ_DEGRADED` 并抑制误报 |
| **口径暗坑导致管理误判** | 承诺日改期掩盖迟交、非加权均值拉偏趋势、SQLite 跨年周裂出 `W00` | 固化 **承诺日 OTD vs 原始需求日 OTD vs 严格 OTIF**（暴露超 60pp 口径鸿沟）、**`julianday` 自然日产量加权 MA7**、**显式 `ROWS` 帕累托**与全版本 ISO 周公式 |
| **全量明细直灌大模型烧钱且幻觉** | 全量工单直调推理模型，月费高达数千元且算术不可复现 | **确定性计算留在 SQLite，大模型严守长尾非标文本入口**：Pre-LLM 正则 PII 脱敏 + L0 规则/缓存拦截大头 + L1/L2 关思考严格 `json_schema`，30 万行/月基线费用由 **¥5,970.00 降至 ¥8.80/月（-99.85%）** |
| **飞书平台限额与告警轰炸** | 免费版单表 2,000 行/200 次内置自动化易爆仓；并发写触发 `1254291`；重复跑重复发卡 | 仅同步聚合与异常摘要（`<=1,500` 行），`BATCH_SIZE=200` 串行写 + **`bitable_sync_map` + `client_token` 双层幂等** + **`alert_silence_state` 分级静默** + 自定义机器人 Card 2.0 HMAC-SHA256 直推 |

---

## 2. 五层收敛系统架构

```mermaid
flowchart LR
    A["三源合成业务流<br/>QMS 来料 / MES 产线 / RMA 退修"] --> B["前置脱敏与隔离闸门<br/>HMAC-SHA256 假名化 + DQ 校验"]
    B -->|违例 BLOCK/INFO| C["dq_quarantine<br/>不可篡改审计表"]
    B -->|通过 STRICT+CHECK| D["SQLite 6 表底座 (WAL + STRICT)<br/>qms_supplier_iqc / mes_work_orders / rma_returns"]
    D --> E["10 条工业严格 SQL 引擎<br/>ISO周 / OTIF / ROWS帕累托 / 加权MA7 / 连续孤岛 / COPQ"]
    D -->|仅非标异常子集| F["Pre-LLM PII 清洗 + 三级归因漏斗<br/>L0 规则缓存 -> L1 Flash 严格Schema -> L2 Max 兜底"]
    E --> G["飞书协同闭环层<br/>bitable_sync_map 双层幂等 + alert_silence_state 静默"]
    F --> G
    G --> H["飞书多维表格 (<=1,500行)<br/>异常台账与 8D 跟踪"]
    G --> I["飞书群机器人 Card 2.0<br/>HMAC-SHA256 验签 + Top-5 聚合"]
```

---

## 3. 3 分钟一键离线验收（零外部依赖、零 API Key）

> 说明：本仓库全部演示数据均为 **100% 中性合成数据**（`seed=2027`，采用 `PLANT_ALPHA`、`LINE_A01`、`PWR-M1`、`SUP_A01` 等中性编码），内置全离线 `--dry-run` 确定性验真模式，断网环境亦可 3 秒复现完整闭环。

在项目根目录执行：

```bash
# 1. 一键运行交付版全链路离线体检（10 条 SQL + 数据有效率 + Pre-LLM 脱敏/L0 漏斗 + FinOps 成本账本 + Card 2.0 JSON）
python -X utf8 edition_employer/employer_run.py --dry-run

# 2. 单独回归 10 条工业严格 SQL
python -X utf8 run_sql_verify.py

# 3. 单独验收飞书双层幂等计划、13 位毫秒戳、静默状态机与 HMAC-SHA256 Card 2.0
python -X utf8 feishu_sync_and_alert.py --dry-run
```

---

## 4. 关键工程指标与 FinOps 成本账本

| 核算口径（非思考模式 + 静态系统前缀缓存） | 全量直灌反模式 | 三级漏斗（L0 规则缓存 + L1 Flash + L2 Max） | 降本幅度 |
|---|---|---|---|
| **中型工厂基线（300,000 行/月，阿里云百炼 `qwen3.8-flash` + `qwen4-max`）** | ¥5,970.00 / 月 | **¥8.80 / 月**（4,500 次有效入模） | **-99.85%** |
| **中小工厂基线（100,000 行/月，常规在线 `qwen-flash`）** | ¥280.00 / 月（高峰对照） | **¥1.37 / 月**（Batch 5 折低至 **¥0.73 / 月**） | **-99.51%** |

- **数据规模红线**：三张核心业务表干净记录合计 **1,477 行**（`<= 1,500` 行安全红线，预留免费版 2,000 行缓冲），隔离审计表 `dq_quarantine` 拦截 **90 条**违例脏记录（综合脏数据率 **5.74%**）。
- **平滑扩容路线**：百万行内坚守纯 SQLite（`STRICT + WAL`，高频状态点查与小事务写入零运维成本）→ 百万至亿行只读 OLAP 通过 **DuckDB `ATTACH` SQLite** 零迁移提速 → 多厂区高并发写入平滑演进至 **PostgreSQL（事务状态）+ ClickHouse/Doris（宽表分析）**；飞书群互动二期可复用多维表格自建应用开启 **WebSocket 长连接**，无需公网 IP 即可解锁卡片按钮回调。

---

## 5. 交付目录清单

- `schema.sql`：6 表 `STRICT + WAL` 生产级 DDL（含 3 张核心业务表 + 隔离审计表 + 告警静默表 + 飞书幂等映射表）
- `generate_data.py`：固定种子合成造数器与 Quarantine-First ETL 模拟脚本
- `sql/10_business_sql.sql`：10 条工业严格口径 SQL（全版本兼容 SQLite `>= 3.37.0`）
- `run_sql_verify.py`：10 条 SQL 自动回归与耗时验证脚本
- `feishu_sync_and_alert.py`：飞书多维表格双层幂等串行写入 + Card 2.0 HMAC-SHA256 告警推送引擎
- `edition_employer/employer_run.py`：求职演示版一键全链路体检与离线回放入口
- `edition_employer/demo_90s_script.md`：90 秒系统演示口播脚本
