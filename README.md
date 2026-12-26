# mes-qms-feishu-audit

离散制造场景下用于核对来料质检（QMS）、产线工单（MES）和售后退修（RMA）数据的本地 SQLite 稽核与飞书预警脚本。所有演示数据均为本地固定种子（`seed=2027`）生成的中性合成样本，支持断网环境直接跑通离线验证。

## 快速运行

在仓库根目录执行：

```bash
# 离线运行全部检查项（6 表校验、10 条口径 SQL、脱敏与三级路由、成本测算、飞书 Card 2.0 报文）
python -X utf8 employer_run.py --dry-run

# 同时打印完整的模拟飞书 Card 2.0 JSON 报文
python -X utf8 employer_run.py --dry-run --show-card-json
```

脚本无外部第三方依赖，也不需要配置 API Key，正常执行后输出 `EMPLOYER_DEMO_VERIFY: ALL 4 GATES PASSED (0 ERRORS)`。

## 主要设计与解决的问题

### 1. 三张业务表统一关联与脏数据隔离
工厂里来料、产线和退修记录通常分在不同系统，批次号对不上，直接用 `WHERE qty > 0` 过滤又容易掩盖录单错误。脚本参考 ISA-95、IATF 16949 和 RMA 8D 的字段习惯，在 SQLite（`STRICT + WAL`）里建了 3 张业务表（`qms_supplier_iqc`、`mes_work_orders`、`rma_returns`，合计 1,477 条有效记录）和 3 张辅助表（`dq_quarantine`、`alert_silence_state`、`bitable_sync_map`），通过 `lot_id` 和 HMAC 假名化 `sn_hash` 串联。

违例数据不会静默丢弃，而是连同原始 JSON 写进 `dq_quarantine`（样本拦截 90 条，脏数据率 5.74%）。单表有效率低于 95% 时自动标为 `DQ_DEGRADED`，提醒先排查源数据，防止发误报。

### 2. 10 条固定口径 SQL
为了避免不同人拉数口径不一致，把常用统计写死在 10 条兼容 SQLite 3.37+ 的 SQL 里，总耗时约 15 ms：
- 区分承诺日 OTD、原始需求日 OTD 和严格 OTIF，暴露改期带来的口径水分；
- 用 `julianday` 按自然日算产量加权 7 日移动平均（MA7），防止停产日拉偏均值；
- 用显式 `ROWS` 窗口做帕累托累计占比，处理连续低良率区间、COPQ 损失排序和跨年 ISO 周。

### 3. 脱敏与三级归因路由
所有指标汇总都在 SQLite 内算完，不交给大模型做算术。只有非标异常备注文本会先经正则脱敏（手机号、邮箱、地址、人名、金额），再按三级顺序处理：L0 规则与缓存拦截大部分重复异常，未命中的再进入 L1 Flash（关闭思考、严格 `json_schema`），疑难长尾由 L2 Max 兜底。样本中 1,477 条记录筛选出 579 条非标文本，L0 拦截 80.14%，仅 115 条（7.79%）进入大模型。

### 4. 飞书同步控量与防重
飞书免费版单表上限 2,000 行且并发写入容易触发 `1254291` 锁冲突。同步逻辑限制只传汇总和异常摘要（不超过 1,500 行），按 `BATCH_SIZE=200` 串行写入；通过 `bitable_sync_map` 和 `client_token` 双层防重复插入；告警经 `alert_silence_state` 分级静默（冷却 30 分钟），最后由自定义机器人带 HMAC-SHA256 签名推送 Card 2.0 卡片。

## 数据流向

```mermaid
flowchart LR
    A["合成业务流<br/>QMS 来料 / MES 产线 / RMA 退修"] --> B["前置脱敏与数据校验<br/>HMAC-SHA256 假名化 + DQ 规则"]
    B -->|违例记录| C["dq_quarantine<br/>脏数据隔离表"]
    B -->|有效记录| D["SQLite 6 表 (WAL + STRICT)<br/>qms_supplier_iqc / mes_work_orders / rma_returns"]
    D --> E["10 条固定口径 SQL<br/>ISO周 / OTIF / ROWS帕累托 / 加权MA7 / COPQ"]
    D -->|非标异常文本| F["正则 PII 脱敏 + 三级归因<br/>L0 规则缓存 -> L1 Flash -> L2 Max"]
    E --> G["飞书同步与静默控制<br/>bitable_sync_map 防重 + alert_silence_state"]
    F --> G
    G --> H["飞书多维表格 (<=1,500行)<br/>异常台账与 8D 跟踪"]
    G --> I["飞书群机器人 Card 2.0<br/>HMAC-SHA256 验签 + Top-5 聚合"]
```

## 成本测算与扩容思路

以下按关闭思考模式加静态前缀缓存估算（精确到人民币分）：

| 规模基线 | 全量明细直接入模 | 三级路由（L0 规则缓存 + L1 Flash + L2 Max） | 降幅 |
| :--- | :---: | :---: | :---: |
| 中型工厂（300,000 行/月，`qwen3.8-flash` + `qwen4-max`） | ¥5,970.00 / 月 | ¥8.80 / 月（4,500 次有效调用） | -99.85% |
| 中小工厂（100,000 行/月，`qwen-flash`） | ¥280.00 / 月 | ¥1.37 / 月（Batch 5 折 ¥0.73 / 月） | -99.51% |

当前本地样本实测对比：全量入模 `¥29.39`，三级路由 `¥0.50`。

数据量在百万行以内直接用纯 SQLite（`STRICT + WAL`）维护成本最低；到百万至亿行只读分析场景时，可以用 DuckDB `ATTACH` SQLite 加速查询；若扩展到多厂区高并发写入，再切到 PostgreSQL 加 ClickHouse/Doris。飞书二期若需要卡片按钮交互，可以复用多维表格自建应用开 WebSocket 长连接，无需暴露公网 IP。

## 仓库文件

```text
.
├── employer_run.py     # 单文件离线演示入口（含造数、建表、10 条 SQL、脱敏漏斗、成本测算与飞书模拟）
├── demo_90s_script.md  # 90 秒演示说明脚本
└── README.md
```
