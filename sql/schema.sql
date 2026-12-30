-- 硬科技制造运营数据稽核与异常预警闭环（6 表 STRICT + WAL 生产级底座）
-- 兼容基线：SQLite >= 3.37.0（支持 STRICT 强类型表；ISO 周计算在查询层采用全版本兼容公式）
-- 对标标准：ANSI/ISA-95 Level 3 (MES) | IATF 16949:2016 §8.4/§8.6/§8.7 (QMS/IQC) | RMA 六阶段 & 8D 闭环

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA cache_size = -20000;

DROP TABLE IF EXISTS bitable_sync_map;
DROP TABLE IF EXISTS alert_silence_state;
DROP TABLE IF EXISTS dq_quarantine;
DROP TABLE IF EXISTS rma_returns;
DROP TABLE IF EXISTS mes_work_orders;
DROP TABLE IF EXISTS qms_supplier_iqc;

-- 1. QMS 供应商交付与来料质检表（IATF 16949 §8.4.2.4 / §8.6.4 / §8.7.1）
CREATE TABLE qms_supplier_iqc (
    iqc_id TEXT PRIMARY KEY,
    po_id TEXT NOT NULL,
    po_line_no INTEGER NOT NULL CHECK (po_line_no > 0),
    shipment_seq INTEGER NOT NULL DEFAULT 1 CHECK (shipment_seq > 0),
    supplier_code TEXT NOT NULL,           -- HMAC-SHA256 确定性假名化供应商编码（如 SUP_A01）
    supplier_tier TEXT NOT NULL CHECK (supplier_tier IN ('A', 'B', 'C')),
    material_code TEXT NOT NULL,
    material_category TEXT NOT NULL CHECK (material_category IN ('OPTICS', 'AUTO_MCU', 'BMS_CELL', 'MED_CATHETER')),
    is_single_source INTEGER NOT NULL CHECK (is_single_source IN (0, 1)),
    unit_cost_cny REAL NOT NULL CHECK (unit_cost_cny > 0),
    compliance_cert TEXT NOT NULL,
    lot_id TEXT NOT NULL,                  -- 来料批次号（跨表溯源至 MES / RMA）
    requested_date TEXT NOT NULL,          -- OTD/OTIF 主基准：采购原始需求日 YYYY-MM-DD
    promised_date TEXT NOT NULL,           -- 供应商确认承诺日（识别频繁改期漏洞）
    actual_receipt_ts TEXT,                -- 我方收货入库 UTC 时间戳（NULL 表示到期在途逾期，保留在 OTD 分母）
    receipt_date_local TEXT,               -- 东八区收货本地日 YYYY-MM-DD
    ordered_qty INTEGER NOT NULL CHECK (ordered_qty > 0),
    received_qty INTEGER NOT NULL DEFAULT 0 CHECK (received_qty >= 0),
    inspected_qty INTEGER NOT NULL DEFAULT 0 CHECK (inspected_qty >= 0),
    defect_qty INTEGER NOT NULL DEFAULT 0 CHECK (defect_qty >= 0),
    aql_level TEXT NOT NULL DEFAULT 'AQL_1.0',
    iqc_result TEXT NOT NULL CHECK (iqc_result IN ('PASS', 'REJECT', 'MRB_WAIVER', 'SORTING', 'PENDING')),
    order_status TEXT NOT NULL CHECK (order_status IN ('OPEN', 'RECEIVED', 'PARTIAL', 'CUST_CANCELED', 'CUST_HOLD')),
    defect_code TEXT,
    inspector_note_raw TEXT,
    ingest_batch_id TEXT NOT NULL,
    CHECK (inspected_qty <= received_qty),
    CHECK (defect_qty <= inspected_qty),
    UNIQUE (po_id, po_line_no, shipment_seq, lot_id)
) STRICT;

-- 2. MES 产线执行与良率表（ANSI/ISA-95 Level 3）
CREATE TABLE mes_work_orders (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    wo_id TEXT NOT NULL,
    station_code TEXT NOT NULL,
    lot_id TEXT NOT NULL,                  -- 生产批次号
    material_lot_id TEXT NOT NULL,         -- 关联 QMS 来料批次（qms_supplier_iqc.lot_id）
    sn_hash TEXT NOT NULL,                 -- 加盐 HMAC-SHA256 截断 16 位单机/批次指纹
    plant_code TEXT NOT NULL,
    line_id TEXT NOT NULL,
    sku_code TEXT NOT NULL,                -- 中性脱敏硬件型号编码
    shift_code TEXT NOT NULL CHECK (shift_code IN ('DAY', 'NIGHT', 'SWING')),
    start_ts_utc TEXT NOT NULL,
    end_ts_utc TEXT NOT NULL,
    shift_date TEXT NOT NULL,              -- 工厂班次业务日（UTC+8 按 08:00 交班切日）
    input_qty INTEGER NOT NULL CHECK (input_qty > 0),
    first_pass_qty INTEGER NOT NULL CHECK (first_pass_qty >= 0),
    rework_pass_qty INTEGER NOT NULL DEFAULT 0 CHECK (rework_pass_qty >= 0),
    scrap_qty INTEGER NOT NULL DEFAULT 0 CHECK (scrap_qty >= 0),
    defect_code TEXT,                      -- NULL 或 'OTHER' 路由至 L0-L2 异常归因漏斗
    defect_desc_raw TEXT,
    wo_status TEXT NOT NULL CHECK (wo_status IN ('RELEASED', 'IN_PROGRESS', 'COMPLETED', 'HOLD', 'SCRAPPED')),
    ingest_batch_id TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    CHECK (end_ts_utc >= start_ts_utc),
    CHECK (first_pass_qty + rework_pass_qty + scrap_qty <= input_qty),
    UNIQUE (wo_id, station_code, lot_id)
) STRICT;

-- 3. RMA 客诉退修与失效分析表（逆向物流六阶段 + NFF + 8D 闭环）
CREATE TABLE rma_returns (
    rma_id TEXT PRIMARY KEY,
    sn_hash TEXT NOT NULL,
    lot_id TEXT,                           -- 关联 MES 生产批次（允许部分渠道空值，归入待补录）
    sku_code TEXT NOT NULL,
    region TEXT NOT NULL CHECK (region IN ('CN', 'NA', 'EU', 'JP')),
    channel_tier TEXT NOT NULL CHECK (channel_tier IN ('OEM', 'DISTRIBUTOR', 'DIRECT_B2B', 'RETAIL')),
    severity_level TEXT NOT NULL CHECK (severity_level IN ('P0', 'P1', 'P2')),
    sla_hours INTEGER NOT NULL CHECK (sla_hours > 0),
    rma_open_ts_utc TEXT NOT NULL,
    received_ts_utc TEXT,
    closed_ts_utc TEXT,
    warranty_flag INTEGER NOT NULL CHECK (warranty_flag IN (0, 1)),
    symptom_raw TEXT NOT NULL,             -- 100% 原始自由文本（Pre-LLM 脱敏与 L0-L2 归因入口）
    triage_status TEXT NOT NULL CHECK (triage_status IN ('OPEN', 'RECEIVED', 'TRIAGING', 'NFF', 'CONFIRMED_FAIL', 'REPAIRED', 'SCRAPPED', 'CLOSED')),
    nff_flag INTEGER NOT NULL DEFAULT 0 CHECK (nff_flag IN (0, 1)),
    root_cause_code TEXT,
    root_cause_source TEXT CHECK (root_cause_source IS NULL OR root_cause_source IN ('RULE', 'LLM', 'ENGINEER_VERIFIED')),
    llm_confidence REAL CHECK (llm_confidence IS NULL OR (llm_confidence >= 0.0 AND llm_confidence <= 1.0)),
    disposition TEXT CHECK (disposition IS NULL OR disposition IN ('REPAIR', 'REPLACE', 'HARVEST', 'SCRAP', 'RETURN_AS_IS')),
    car_8d_id TEXT,
    rma_cost_cny REAL NOT NULL CHECK (rma_cost_cny >= 0),
    ingest_batch_id TEXT NOT NULL,
    CHECK (received_ts_utc IS NULL OR received_ts_utc >= rma_open_ts_utc),
    CHECK (closed_ts_utc IS NULL OR received_ts_utc IS NULL OR closed_ts_utc >= received_ts_utc)
) STRICT;

-- 4. 脏数据隔离审计表（Quarantine-First：原始证据不可篡改，绝不静默丢弃）
CREATE TABLE dq_quarantine (
    quarantine_id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_table TEXT NOT NULL CHECK (source_table IN ('mes_work_orders', 'qms_supplier_iqc', 'rma_returns')),
    ingest_batch_id TEXT NOT NULL,
    business_key TEXT NOT NULL,
    rule_id TEXT NOT NULL,                 -- DQ_001_NULL_REQUIRED / DQ_002_TYPE_STRICT / DQ_003_DUP_EXACT / DQ_004_DUP_CONFLICT / DQ_005_TS_INVERSION / DQ_006_QTY_BALANCE
    severity TEXT NOT NULL CHECK (severity IN ('BLOCK', 'WARN', 'INFO')),
    raw_payload_json TEXT NOT NULL,        -- 脱敏后的原始违例载荷，供上游排障溯源
    detected_at_utc TEXT NOT NULL
) STRICT;

-- 5. 告警去重与分级静默状态机表（Alertmanager 防风暴模型）
CREATE TABLE alert_silence_state (
    alert_fingerprint TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('P0', 'P1', 'P2')),
    first_triggered_at TEXT NOT NULL,
    last_sent_at TEXT NOT NULL,
    cooldown_until_utc TEXT NOT NULL,
    suppressed_count INTEGER NOT NULL DEFAULT 0 CHECK (suppressed_count >= 0),
    last_metric_value REAL,
    status TEXT NOT NULL CHECK (status IN ('FIRING', 'ACKED', 'RESOLVED'))
) STRICT;

-- 6. 飞书多维表格双层幂等同步账本（传输层 client_token + 业务层 payload_sha256）
CREATE TABLE bitable_sync_map (
    table_alias TEXT NOT NULL,
    business_key TEXT NOT NULL,
    feishu_record_id TEXT,
    payload_sha256 TEXT NOT NULL,
    last_client_token TEXT,
    sync_status TEXT NOT NULL CHECK (sync_status IN ('PENDING', 'SYNCED', 'FAILED_PERM')),
    last_synced_utc TEXT NOT NULL,
    PRIMARY KEY (table_alias, business_key)
) STRICT;

-- 索引定义（兼顾范围聚合、跨表批次血缘与告警状态点查）
CREATE INDEX idx_qms_supplier_date ON qms_supplier_iqc (supplier_code, requested_date);
CREATE INDEX idx_qms_po_line ON qms_supplier_iqc (po_id, po_line_no);
CREATE INDEX idx_qms_lot ON qms_supplier_iqc (lot_id);

CREATE INDEX idx_mes_shift_line ON mes_work_orders (line_id, shift_date);
CREATE INDEX idx_mes_lot ON mes_work_orders (lot_id, material_lot_id);
CREATE INDEX idx_mes_defect ON mes_work_orders (shift_date, defect_code) WHERE defect_code IS NOT NULL;

CREATE INDEX idx_rma_lot ON rma_returns (lot_id);
CREATE INDEX idx_rma_region_open ON rma_returns (region, rma_open_ts_utc);
CREATE INDEX idx_rma_triage ON rma_returns (triage_status, root_cause_code);

CREATE INDEX idx_dq_batch_rule ON dq_quarantine (source_table, rule_id);
