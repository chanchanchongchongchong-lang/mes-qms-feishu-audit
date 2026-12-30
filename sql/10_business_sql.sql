-- 硬科技制造运营稽核 10 条工业严格口径 SQL（兼容 SQLite >= 3.37.0）
-- 覆盖：全版本周四锚点 ISO-8601 周 | FPY/Final Yield | OTD vs 严格 OTIF | 显式 ROWS 帕累托 Vital Few
--      | julianday 自然日产量加权 MA7 + 冷启动护栏 | 单一来源风险 | RMA->MES->QMS 血缘溯源 + NFF
--      | 区域 SLA 达标率 + 超时 Top-3 | 连续 3 日孤岛 | COPQ 归因 DENSE_RANK | Quarantine 有效率红线

-- [Q01] 产线 ISO 周度加权 FPY、Final Yield 与周环比（WoW）暴跌追踪（周四锚点公式兼容 SQLite <3.46）
WITH mes_iso AS (
    SELECT
        line_id,
        shift_date,
        date(shift_date, printf('%+d days', 3 - ((CAST(strftime('%w', shift_date) AS INTEGER) + 6) % 7))) AS thu_dt,
        input_qty,
        first_pass_qty,
        rework_pass_qty
    FROM mes_work_orders
),
weekly_yield AS (
    SELECT
        line_id,
        strftime('%Y', thu_dt) || '-W' || printf('%02d', ((CAST(strftime('%j', thu_dt) AS INTEGER) - 1) / 7) + 1) AS iso_week,
        SUM(input_qty) AS week_input_qty,
        1.0 * SUM(first_pass_qty) / NULLIF(SUM(input_qty), 0) AS fpy_rate,
        1.0 * SUM(first_pass_qty + rework_pass_qty) / NULLIF(SUM(input_qty), 0) AS final_yield_rate
    FROM mes_iso
    GROUP BY line_id, iso_week
    HAVING SUM(input_qty) >= 100
),
wow_calc AS (
    SELECT
        line_id,
        iso_week,
        week_input_qty,
        ROUND(fpy_rate * 100.0, 2) AS fpy_pct,
        ROUND(final_yield_rate * 100.0, 2) AS final_yield_pct,
        ROUND(LAG(fpy_rate) OVER (PARTITION BY line_id ORDER BY iso_week) * 100.0, 2) AS prev_fpy_pct,
        ROUND((fpy_rate - LAG(fpy_rate) OVER (PARTITION BY line_id ORDER BY iso_week)) * 100.0, 2) AS wow_diff_pp,
        ROUND(
            ((1.0 - fpy_rate) / NULLIF(1.0 - LAG(fpy_rate) OVER (PARTITION BY line_id ORDER BY iso_week), 0) - 1.0) * 100.0,
            1
        ) AS defect_rate_wow_pct
    FROM weekly_yield
)
SELECT *
FROM wow_calc
WHERE prev_fpy_pct IS NOT NULL
ORDER BY wow_diff_pp ASC, line_id ASC
LIMIT 10;

-- [Q02] 供应商履约三口径对照：承诺日 OTD vs. 原始需求日 OTD vs. 严格 OTIF（含分批尾数、在途逾期与 -2/+0 窗）
WITH po_line_agg AS (
    SELECT
        supplier_code,
        supplier_tier,
        po_id,
        po_line_no,
        MIN(requested_date) AS requested_date,
        MAX(promised_date) AS promised_date,
        MAX(receipt_date_local) AS final_receipt_date,
        MAX(ordered_qty) AS ordered_qty,
        SUM(received_qty) AS total_received_qty,
        SUM(CASE WHEN iqc_result = 'REJECT' THEN 1 ELSE 0 END) AS reject_lots,
        SUM(CASE WHEN actual_receipt_ts IS NULL THEN 1 ELSE 0 END) AS open_shipments
    FROM qms_supplier_iqc
    WHERE order_status NOT IN ('CUST_CANCELED', 'CUST_HOLD')
    GROUP BY supplier_code, supplier_tier, po_id, po_line_no
)
SELECT
    supplier_code,
    supplier_tier,
    COUNT(*) AS po_line_cnt,
    ROUND(100.0 * AVG(CASE WHEN open_shipments = 0 AND final_receipt_date <= promised_date THEN 1.0 ELSE 0.0 END), 2) AS promised_otd_pct,
    ROUND(100.0 * AVG(CASE WHEN open_shipments = 0 AND final_receipt_date <= requested_date THEN 1.0 ELSE 0.0 END), 2) AS requested_otd_pct,
    ROUND(100.0 * AVG(CASE
        WHEN open_shipments = 0
         AND final_receipt_date BETWEEN date(requested_date, '-2 days') AND requested_date
         AND total_received_qty >= ordered_qty
         AND reject_lots = 0
        THEN 1.0 ELSE 0.0 END), 2) AS strict_otif_pct,
    ROUND(
        100.0 * AVG(CASE WHEN open_shipments = 0 AND final_receipt_date <= promised_date THEN 1.0 ELSE 0.0 END)
        - 100.0 * AVG(CASE
            WHEN open_shipments = 0
             AND final_receipt_date BETWEEN date(requested_date, '-2 days') AND requested_date
             AND total_received_qty >= ordered_qty
             AND reject_lots = 0
            THEN 1.0 ELSE 0.0 END),
        2
    ) AS otd_otif_gap_pp,
    ROUND(AVG(CASE
        WHEN open_shipments = 0 AND final_receipt_date > requested_date
        THEN julianday(final_receipt_date) - julianday(requested_date)
        ELSE 0.0 END), 2) AS avg_delay_days
FROM po_line_agg
GROUP BY supplier_code, supplier_tier
ORDER BY strict_otif_pct ASC, otd_otif_gap_pp DESC;

-- [Q03] 产线不良缺陷 80/20 帕累托归因（显式 ROWS 防并列跳变 + 保留 UNCLASSIFIED + Vital Few 切点）
WITH defect_agg AS (
    SELECT
        COALESCE(NULLIF(defect_code, ''), 'UNCLASSIFIED') AS defect_bucket,
        SUM(input_qty - first_pass_qty) AS total_defects
    FROM mes_work_orders
    WHERE (input_qty - first_pass_qty) > 0
    GROUP BY COALESCE(NULLIF(defect_code, ''), 'UNCLASSIFIED')
),
pareto AS (
    SELECT
        defect_bucket,
        total_defects,
        SUM(total_defects) OVER () AS grand_total,
        SUM(total_defects) OVER (
            ORDER BY total_defects DESC, defect_bucket ASC
            ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
        ) AS running_total
    FROM defect_agg
),
pareto_pct AS (
    SELECT
        defect_bucket,
        total_defects,
        ROUND(100.0 * total_defects / NULLIF(grand_total, 0), 2) AS share_pct,
        ROUND(100.0 * running_total / NULLIF(grand_total, 0), 2) AS cumulative_pct
    FROM pareto
)
SELECT
    defect_bucket,
    total_defects,
    share_pct,
    cumulative_pct,
    CASE
        WHEN LAG(cumulative_pct, 1, 0.0) OVER (ORDER BY total_defects DESC, defect_bucket ASC) < 80.0
        THEN 'A_VITAL_FEW'
        ELSE 'B_LONG_TAIL'
    END AS pareto_class
FROM pareto_pct
ORDER BY total_defects DESC, defect_bucket ASC;

-- [Q04] 产线 FPY 7 日自然日产量加权滚动偏离预警（julianday 数值 RANGE 窗口 + 冷启动有效天数护栏）
WITH daily_line AS (
    SELECT
        line_id,
        shift_date,
        CAST(julianday(shift_date) AS INTEGER) AS jd,
        SUM(input_qty) AS day_input,
        SUM(first_pass_qty) AS day_fp,
        100.0 * SUM(first_pass_qty) / NULLIF(SUM(input_qty), 0) AS day_fpy_pct
    FROM mes_work_orders
    GROUP BY line_id, shift_date
),
rolling_7d AS (
    SELECT
        line_id,
        shift_date,
        day_input,
        ROUND(day_fpy_pct, 2) AS day_fpy_pct,
        COUNT(*) OVER w AS window_active_days,
        ROUND(100.0 * SUM(day_fp) OVER w / NULLIF(SUM(day_input) OVER w, 0), 2) AS ma7_weighted_fpy_pct
    FROM daily_line
    WINDOW w AS (
        PARTITION BY line_id
        ORDER BY jd
        RANGE BETWEEN 6 PRECEDING AND CURRENT ROW
    )
)
SELECT
    line_id,
    shift_date,
    day_input,
    window_active_days,
    day_fpy_pct,
    ma7_weighted_fpy_pct,
    ROUND(day_fpy_pct - ma7_weighted_fpy_pct, 2) AS deviation_pp
FROM rolling_7d
WHERE window_active_days >= 4
  AND day_input >= 100
  AND (day_fpy_pct - ma7_weighted_fpy_pct) <= -3.0
ORDER BY deviation_pp ASC, shift_date DESC;

-- [Q05] 单一来源“卡脖子”高危物料风险清单（近 30 天产线不良率 > 3% 或需求日延期率 > 15% 或 IQC 拒收）
WITH anchor AS (
    SELECT MAX(shift_date) AS latest_date FROM mes_work_orders
),
recent_single AS (
    SELECT
        q.material_code,
        q.material_category,
        q.supplier_code,
        q.supplier_tier,
        q.iqc_result,
        q.requested_date,
        q.receipt_date_local,
        m.input_qty,
        (m.input_qty - m.first_pass_qty) AS non_fp_qty
    FROM mes_work_orders m
    JOIN qms_supplier_iqc q ON m.material_lot_id = q.lot_id
    CROSS JOIN anchor
    WHERE q.is_single_source = 1
      AND (julianday(anchor.latest_date) - julianday(m.shift_date)) <= 30
)
SELECT
    material_code,
    material_category,
    supplier_code,
    supplier_tier,
    COUNT(*) AS wo_cnt,
    ROUND(100.0 * SUM(non_fp_qty) / NULLIF(SUM(input_qty), 0), 2) AS mes_non_fpy_pct,
    ROUND(100.0 * AVG(CASE WHEN receipt_date_local IS NULL OR receipt_date_local > requested_date THEN 1.0 ELSE 0.0 END), 2) AS req_delay_rate_pct,
    SUM(CASE WHEN iqc_result = 'REJECT' THEN 1 ELSE 0 END) AS iqc_reject_hits
FROM recent_single
GROUP BY material_code, material_category, supplier_code, supplier_tier
HAVING mes_non_fpy_pct > 3.0 OR req_delay_rate_pct > 15.0 OR iqc_reject_hits > 0
ORDER BY mes_non_fpy_pct DESC, req_delay_rate_pct DESC;

-- [Q06] 全球售后 RMA 客诉反向穿透溯源至隐性缺陷批次（RMA -> MES -> QMS 三表血缘 + NFF 剥离）
SELECT
    r.lot_id,
    m.shift_date,
    m.line_id,
    m.sku_code,
    q.supplier_code,
    q.material_code,
    ROUND(100.0 * m.first_pass_qty / NULLIF(m.input_qty, 0), 2) AS factory_fpy_pct,
    COUNT(r.rma_id) AS total_rma_cnt,
    SUM(r.nff_flag) AS nff_cnt,
    SUM(CASE WHEN r.nff_flag = 0 THEN 1 ELSE 0 END) AS confirmed_fail_cnt,
    ROUND(SUM(r.rma_cost_cny), 2) AS total_rma_cost_cny
FROM rma_returns r
JOIN mes_work_orders m ON r.lot_id = m.lot_id
JOIN qms_supplier_iqc q ON m.material_lot_id = q.lot_id
WHERE r.lot_id IS NOT NULL
  AND (1.0 * m.first_pass_qty / NULLIF(m.input_qty, 0)) >= 0.97
GROUP BY r.lot_id, m.shift_date, m.line_id, m.sku_code, q.supplier_code, q.material_code, m.first_pass_qty, m.input_qty
HAVING COUNT(r.rma_id) >= 3
ORDER BY confirmed_fail_cnt DESC, total_rma_cost_cny DESC
LIMIT 10;

-- [Q07] 全球各区域售后 SLA 达标率与各区超时最严重 Top-3 工单（补齐区域整体达标率）
WITH closed_rma AS (
    SELECT
        rma_id,
        region,
        sku_code,
        severity_level,
        sla_hours,
        ROUND((julianday(closed_ts_utc) - julianday(rma_open_ts_utc)) * 24.0, 2) AS actual_hours
    FROM rma_returns
    WHERE closed_ts_utc IS NOT NULL
),
region_sla AS (
    SELECT
        region,
        COUNT(*) AS region_total_tickets,
        ROUND(100.0 * AVG(CASE WHEN actual_hours <= sla_hours THEN 1.0 ELSE 0.0 END), 2) AS region_sla_rate_pct
    FROM closed_rma
    GROUP BY region
),
ranked_breach AS (
    SELECT
        c.region,
        s.region_total_tickets,
        s.region_sla_rate_pct,
        c.rma_id,
        c.sku_code,
        c.severity_level,
        c.sla_hours,
        c.actual_hours,
        ROUND(c.actual_hours - c.sla_hours, 2) AS overtime_hours,
        ROW_NUMBER() OVER (PARTITION BY c.region ORDER BY (c.actual_hours - c.sla_hours) DESC, c.rma_id ASC) AS rn
    FROM closed_rma c
    JOIN region_sla s ON c.region = s.region
    WHERE c.actual_hours > c.sla_hours
)
SELECT
    region,
    region_total_tickets,
    region_sla_rate_pct,
    rn AS region_top_rank,
    rma_id,
    sku_code,
    severity_level,
    sla_hours,
    actual_hours,
    overtime_hours
FROM ranked_breach
WHERE rn <= 3
ORDER BY region ASC, rn ASC;

-- [Q08] 识别“连续 3 个生产日”加权 FPY 低于 95% 的顽固异常产线（经典连续孤岛算法）
WITH daily_line AS (
    SELECT
        line_id,
        shift_date,
        ROUND(100.0 * SUM(first_pass_qty) / NULLIF(SUM(input_qty), 0), 2) AS day_fpy_pct,
        ROW_NUMBER() OVER (PARTITION BY line_id ORDER BY shift_date ASC) AS day_seq
    FROM mes_work_orders
    GROUP BY line_id, shift_date
),
low_fpy_days AS (
    SELECT
        line_id,
        shift_date,
        day_fpy_pct,
        day_seq - ROW_NUMBER() OVER (PARTITION BY line_id ORDER BY shift_date ASC) AS island_grp
    FROM daily_line
    WHERE day_fpy_pct < 95.0
)
SELECT
    line_id,
    MIN(shift_date) AS streak_start,
    MAX(shift_date) AS streak_end,
    COUNT(*) AS consecutive_prod_days,
    ROUND(MIN(day_fpy_pct), 2) AS min_fpy_pct
FROM low_fpy_days
GROUP BY line_id, island_grp
HAVING COUNT(*) >= 3
ORDER BY consecutive_prod_days DESC, streak_start DESC;

-- [Q09] 劣质质量成本（COPQ）按产品与假名化供应商归因排名（报废 + 返工折算 + 售后 RMA + DENSE_RANK）
WITH internal_copq AS (
    SELECT
        m.sku_code,
        q.supplier_code,
        ROUND(SUM(m.scrap_qty * q.unit_cost_cny), 2) AS scrap_cny,
        ROUND(SUM(m.rework_pass_qty * q.unit_cost_cny * 0.25), 2) AS rework_cny
    FROM mes_work_orders m
    JOIN qms_supplier_iqc q ON m.material_lot_id = q.lot_id
    GROUP BY m.sku_code, q.supplier_code
),
external_copq AS (
    SELECT
        m.sku_code,
        q.supplier_code,
        ROUND(SUM(r.rma_cost_cny), 2) AS warranty_cny
    FROM rma_returns r
    JOIN mes_work_orders m ON r.lot_id = m.lot_id
    JOIN qms_supplier_iqc q ON m.material_lot_id = q.lot_id
    WHERE r.lot_id IS NOT NULL
    GROUP BY m.sku_code, q.supplier_code
),
combined AS (
    SELECT
        i.sku_code,
        i.supplier_code,
        i.scrap_cny,
        i.rework_cny,
        COALESCE(e.warranty_cny, 0.0) AS warranty_cny,
        ROUND(i.scrap_cny + i.rework_cny + COALESCE(e.warranty_cny, 0.0), 2) AS total_copq_cny
    FROM internal_copq i
    LEFT JOIN external_copq e
      ON i.sku_code = e.sku_code AND i.supplier_code = e.supplier_code
)
SELECT
    DENSE_RANK() OVER (ORDER BY total_copq_cny DESC) AS copq_rank,
    sku_code,
    supplier_code,
    scrap_cny,
    rework_cny,
    warranty_cny,
    total_copq_cny
FROM combined
ORDER BY copq_rank ASC, sku_code ASC
LIMIT 10;

-- [Q10] Quarantine-First 数据质量隔离审计、有效率红线（<95% 抑制误报）与待 LLM 归因池统计
WITH table_clean AS (
    SELECT 'qms_supplier_iqc' AS source_table, COUNT(*) AS clean_rows,
           SUM(CASE WHEN iqc_result != 'PASS' AND (defect_code IS NULL OR defect_code = 'OTHER') THEN 1 ELSE 0 END) AS llm_candidate_rows
    FROM qms_supplier_iqc
    UNION ALL
    SELECT 'mes_work_orders', COUNT(*),
           SUM(CASE WHEN (input_qty - first_pass_qty) > 0 AND (defect_code IS NULL OR defect_code = 'OTHER') THEN 1 ELSE 0 END)
    FROM mes_work_orders
    UNION ALL
    SELECT 'rma_returns', COUNT(*),
           SUM(CASE WHEN root_cause_code IS NULL THEN 1 ELSE 0 END)
    FROM rma_returns
),
table_dq AS (
    SELECT
        source_table,
        COUNT(*) AS quarantined_rows,
        SUM(CASE WHEN severity = 'BLOCK' THEN 1 ELSE 0 END) AS blocked_rows
    FROM dq_quarantine
    GROUP BY source_table
)
SELECT
    c.source_table,
    c.clean_rows,
    COALESCE(d.quarantined_rows, 0) AS quarantined_rows,
    COALESCE(d.blocked_rows, 0) AS blocked_rows,
    ROUND(100.0 * c.clean_rows / NULLIF(c.clean_rows + COALESCE(d.quarantined_rows, 0), 0), 2) AS data_validity_pct,
    CASE
        WHEN 100.0 * c.clean_rows / NULLIF(c.clean_rows + COALESCE(d.quarantined_rows, 0), 0) < 95.0
        THEN 'DQ_DEGRADED(<95%)'
        ELSE 'HEALTHY(>=95%)'
    END AS dq_gate_status,
    c.llm_candidate_rows
FROM table_clean c
LEFT JOIN table_dq d ON c.source_table = d.source_table
ORDER BY data_validity_pct ASC;
