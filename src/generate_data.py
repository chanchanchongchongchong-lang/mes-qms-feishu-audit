#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
硬科技制造运营数据生成器（6 表 STRICT + WAL + Quarantine-First 架构）
- 固定随机种子 seed=2027，100% 中性合成数据，零真实企业名/真实员工信息
- 3 张核心业务表约 1,460 行（严守飞书基础版单表 2,000 行上限），外加隔离审计表 dq_quarantine
- 跨 2026/2027 跨年周边界（2026-10-15 ~ 2027-01-12，验证 ISO 周 2026-W53）与周末停产断档
- 完整演练 Quarantine-First ETL：违例记录写入 dq_quarantine（绝不静默丢弃），同时自检 SQLite STRICT 约束
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import random
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "sql" / "schema.sql"
DB_PATH = REPO_ROOT / "data" / "ops_demo1.db"
INGEST_BATCH_ID = "BATCH-20270112-001"
DEMO_PEPPER = os.getenv("DEMO_HMAC_PEPPER", "DEMO_SYNTHETIC_PEPPER_2027").encode("utf-8")


def pseudonymize(prefix: str, raw_value: str, length: int = 12) -> str:
    """带密钥 HMAC-SHA256 确定性假名化（保留跨表外键关联，抵御彩虹表逆推）。"""
    digest = hmac.new(DEMO_PEPPER, f"{prefix}:{raw_value.strip().upper()}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}_{digest[:length].upper()}"


def connect_sqlite(db_path: pathlib.Path) -> sqlite3.Connection:
    """统一 SQLite 连接工厂：校验版本 >= 3.37.0 并逐连接强启 WAL / NORMAL / foreign_keys / busy_timeout。"""
    if sqlite3.sqlite_version_info < (3, 37, 0):
        raise RuntimeError(f"需要 SQLite >= 3.37.0（支持 STRICT 表），当前版本: {sqlite3.sqlite_version}")
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA cache_size = -20000;")
    return conn


def utc_iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def project_shift_date(end_ts_utc: datetime, tz_offset_hours: int = 8, cutoff_hour: int = 8) -> str:
    """两步投影生成工厂班次业务日：先转东八区本地时间，再按早班 08:00 交班切日。"""
    local_dt = end_ts_utc + timedelta(hours=tz_offset_hours)
    business_dt = local_dt - timedelta(hours=cutoff_hour)
    return business_dt.strftime("%Y-%m-%d")


def quarantine_record(
    conn: sqlite3.Connection,
    source_table: str,
    business_key: str,
    rule_id: str,
    severity: str,
    payload: Dict[str, Any],
    detected_at: str,
) -> None:
    conn.execute(
        """
        INSERT INTO dq_quarantine (
            source_table, ingest_batch_id, business_key, rule_id, severity, raw_payload_json, detected_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source_table,
            INGEST_BATCH_ID,
            business_key,
            rule_id,
            severity,
            json.dumps(payload, ensure_ascii=False),
            detected_at,
        ),
    )


def verify_strict_engine_guard(conn: sqlite3.Connection) -> None:
    """内置自检：验证 SQLite STRICT 强类型与 CHECK 约束在引擎层生效。"""
    try:
        conn.execute(
            """
            INSERT INTO dq_quarantine (
                source_table, ingest_batch_id, business_key, rule_id, severity, raw_payload_json, detected_at_utc
            ) VALUES ('mes_work_orders', 'TEST', 'K1', 'DQ_TEST', 'INVALID_SEV', '{}', '2027-01-01T00:00:00Z')
            """
        )
        raise AssertionError("CHECK 约束未拦截非法 severity")
    except sqlite3.IntegrityError:
        pass


def main() -> int:
    rng = random.Random(2027)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    for ext in ("", "-wal", "-shm"):
        p = pathlib.Path(str(DB_PATH) + ext)
        if p.exists():
            p.unlink()

    conn = connect_sqlite(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    verify_strict_engine_guard(conn)

    now_utc = "2027-01-12T08:07:19Z"
    start_day = datetime(2026, 10, 15, tzinfo=timezone.utc)  # 90 天跨 2026/2027 年边界（2026-W53）

    # ------------------------------------------------------------------
    # 主数据池（100% 中性脱敏硬件型号与假名化供应商）
    # ------------------------------------------------------------------
    suppliers = [
        ("SUP_A01", "A", "ISO13485"),
        ("SUP_A02", "A", "IATF16949/AEC-Q100"),
        ("SUP_A03", "A", "ISO9001/ISO13485"),
        ("SUP_B04", "B", "IATF16949"),
        ("SUP_B05", "B", "ISO9001/IATF16949"),
        ("SUP_C06", "C", "ISO9001"),
        ("SUP_C07", "C", "ISO9001"),
        ("SUP_B08", "B", "IATF16949"),
    ]
    materials = [
        # (material_code, category, supplier_code, tier, cert, is_single_source, unit_cost_cny)
        ("MAT_OPT_01", "OPTICS", "SUP_C06", "C", "ISO9001", 1, 420.0),       # 单一来源高危 #1
        ("MAT_MCU_02", "AUTO_MCU", "SUP_B05", "B", "IATF16949", 1, 560.0),   # 单一来源高危 #2
        ("MAT_BMS_03", "BMS_CELL", "SUP_C07", "C", "ISO9001", 1, 310.0),     # 单一来源高危 #3
        ("MAT_CAT_04", "MED_CATHETER", "SUP_A01", "A", "ISO13485", 1, 490.0),
        ("MAT_OPT_05", "OPTICS", "SUP_A02", "A", "IATF16949/AEC-Q100", 0, 185.0),
        ("MAT_MCU_06", "AUTO_MCU", "SUP_A03", "A", "ISO9001/ISO13485", 0, 260.0),
        ("MAT_BMS_07", "BMS_CELL", "SUP_B04", "B", "IATF16949", 0, 145.0),
        ("MAT_CAT_08", "MED_CATHETER", "SUP_B08", "B", "IATF16949", 0, 210.0),
        ("MAT_OPT_09", "OPTICS", "SUP_A01", "A", "ISO13485", 0, 130.0),
        ("MAT_MCU_10", "AUTO_MCU", "SUP_B04", "B", "IATF16949", 0, 340.0),
        ("MAT_BMS_11", "BMS_CELL", "SUP_A03", "A", "ISO9001/ISO13485", 0, 195.0),
        ("MAT_CAT_12", "MED_CATHETER", "SUP_A02", "A", "IATF16949/AEC-Q100", 0, 280.0),
    ]

    lines = [
        ("PLANT_ALPHA", "LINE_A01", "PWR-M1"),
        ("PLANT_ALPHA", "LINE_A02", "LASER-P2"),
        ("PLANT_ALPHA", "LINE_A03", "AUDIO-X1"),
        ("PLANT_BETA", "LINE_B01", "SEMI-W9"),
        ("PLANT_BETA", "LINE_B02", "MED-C2"),
    ]
    stations = ["ST_SMT", "ST_AOI", "ST_ASSY", "ST_FCT"]
    std_defects = [
        "DEF_SOLDER_BRIDGE",   # 虚焊/连锡
        "DEF_COAT_SCRATCH",    # 镀膜划伤
        "DEF_CELL_IMBALANCE",  # 电芯压差异常
        "DEF_SEAL_LEAK",       # 气密性漏气
        "DEF_OPT_MISALIGN",    # 光轴偏移
    ]

    # ------------------------------------------------------------------
    # 1. 生成 QMS 供应商交付与来料质检表（约 260 条干净记录 + ~12 条隔离脏记录）
    # ------------------------------------------------------------------
    qms_lots: List[Dict[str, Any]] = []
    qms_clean_cnt = 0
    qms_dirty_cnt = 0
    po_seq = 1000

    for idx in range(230):
        po_seq += 1
        po_id = f"PO-2026-{po_seq:04d}"
        mat = materials[idx % len(materials)]
        mat_code, mat_cat, sup_code, sup_tier, cert, is_single, unit_cost = mat

        day_off = int(idx * 85 / 230)
        req_dt = start_day + timedelta(days=day_off)
        req_date = req_dt.strftime("%Y-%m-%d")

        # 供应商改期行为：C 级与高危单一来源经常将承诺日推后，制造 promised_OTD 虚高
        if sup_tier == "C" or mat_code in ("MAT_OPT_01", "MAT_MCU_02", "MAT_BMS_03"):
            push_days = rng.choice([0, 2, 3, 4, 5])
        else:
            push_days = rng.choice([0, 0, 0, 1])
        prom_dt = req_dt + timedelta(days=push_days)
        prom_date = prom_dt.strftime("%Y-%m-%d")

        # 约 10% 订单分为 2 批到货（验证按 po_id+po_line_no 尾批聚合）
        is_split = (idx % 10 == 0)
        order_qty = rng.choice([200, 300, 400, 500])

        # 约 3% 客户主动取消/暂停（OTD 分母必须剔除）
        if idx % 33 == 0:
            lot_id = f"LOT-QMS-{idx + 1:04d}-1"
            conn.execute(
                """
                INSERT INTO qms_supplier_iqc VALUES (
                    ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
                )
                """,
                (
                    f"IQC-{idx + 1:04d}-1", po_id, 1, 1, sup_code, sup_tier, mat_code, mat_cat,
                    is_single, unit_cost, cert, lot_id, req_date, prom_date,
                    None, None, order_qty, 0, 0, 0, "AQL_1.0", "PENDING", "CUST_CANCELED",
                    None, "客户排产变更主动取消", INGEST_BATCH_ID,
                ),
            )
            qms_clean_cnt += 1
            continue

        # 约 3% 到期未收货在途逾期（actual_receipt_ts IS NULL，必须保留在 OTD 分母）
        if idx % 31 == 0 and day_off < 75:
            lot_id = f"LOT-QMS-{idx + 1:04d}-1"
            conn.execute(
                """
                INSERT INTO qms_supplier_iqc VALUES (
                    ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
                )
                """,
                (
                    f"IQC-{idx + 1:04d}-1", po_id, 1, 1, sup_code, sup_tier, mat_code, mat_cat,
                    is_single, unit_cost, cert, lot_id, req_date, prom_date,
                    None, None, order_qty, 0, 0, 0, "AQL_1.0", "PENDING", "OPEN",
                    None, "在途未入库，已超原始需求日", INGEST_BATCH_ID,
                ),
            )
            qms_clean_cnt += 1
            continue

        shipments = [1, 2] if is_split else [1]
        for s_seq in shipments:
            lot_id = f"LOT-QMS-{idx + 1:04d}-{s_seq}"
            iqc_id = f"IQC-{idx + 1:04d}-{s_seq}"

            # 实际收货日：含早交超窗（-4天）、准时（-2..0天）、相对需求日迟交（+1..+6天）
            if is_split and s_seq == 2:
                # 分批尾数常迟交，检验按整行 MAX(receipt_date) 判定
                delta_days = rng.choice([2, 3, 5])
            elif sup_tier == "C" or mat_code in ("MAT_OPT_01", "MAT_MCU_02"):
                delta_days = rng.choice([-1, 0, 1, 2, 3, 5])
            elif idx % 17 == 0:
                delta_days = -4  # 早于 -2 天 JIT 容差窗（塞货积压仓容）
            else:
                delta_days = rng.choice([-2, -1, 0, 0, 0, 1])

            gr_dt = req_dt + timedelta(days=delta_days, hours=rng.randint(1, 10))
            gr_ts = utc_iso(gr_dt)
            gr_local = (gr_dt + timedelta(hours=8)).strftime("%Y-%m-%d")

            if is_split:
                recv_qty = order_qty // 2 if s_seq == 1 else (order_qty - order_qty // 2 - (10 if sup_tier == "C" else 0))
                order_status = "PARTIAL" if s_seq == 1 else ("RECEIVED" if recv_qty >= order_qty // 2 else "PARTIAL")
            else:
                shortfall = 15 if (sup_tier == "C" and rng.random() < 0.25) else 0
                recv_qty = max(1, order_qty - shortfall)
                order_status = "RECEIVED" if shortfall == 0 else "PARTIAL"

            insp_qty = min(recv_qty, max(20, int(recv_qty * 0.2)))
            high_risk_mat = mat_code in ("MAT_OPT_01", "MAT_MCU_02", "MAT_BMS_03") and day_off >= 45
            if high_risk_mat and rng.random() < 0.55:
                def_qty = rng.randint(max(2, int(insp_qty * 0.05)), max(4, int(insp_qty * 0.14)))
                iqc_res = rng.choice(["REJECT", "MRB_WAIVER", "SORTING"])
                d_code = rng.choice(std_defects[:3])
                note = f"来料抽检异常：{d_code}超AQL，联系质检员13800138000核验批次" if idx % 12 == 0 else "来料抽检超标，已挂隔离签"
            else:
                def_qty = rng.choice([0, 0, 0, 1])
                iqc_res = "PASS"
                d_code = None
                note = "IQC抽检合格，入良品仓"

            conn.execute(
                """
                INSERT INTO qms_supplier_iqc VALUES (
                    ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
                )
                """,
                (
                    iqc_id, po_id, 1, s_seq, sup_code, sup_tier, mat_code, mat_cat,
                    is_single, unit_cost, cert, lot_id, req_date, prom_date,
                    gr_ts, gr_local, order_qty, recv_qty, insp_qty, min(def_qty, insp_qty),
                    "AQL_1.0", iqc_res, order_status, d_code, note, INGEST_BATCH_ID,
                ),
            )
            qms_clean_cnt += 1
            qms_lots.append({
                "lot_id": lot_id,
                "mat_code": mat_code,
                "sup_code": sup_code,
                "unit_cost": unit_cost,
                "is_single": is_single,
                "req_date": req_date,
            })

    # 注入 12 条 QMS 违例脏记录 -> 进入 dq_quarantine（QMS 有效率 ~95.5%）
    for d_i in range(12):
        rule = ["DQ_001_NULL_REQUIRED", "DQ_002_TYPE_STRICT", "DQ_004_DUP_CONFLICT", "DQ_006_QTY_BALANCE"][d_i % 4]
        quarantine_record(
            conn,
            "qms_supplier_iqc",
            f"PO-DIRTY-{d_i + 1:03d}|1|1",
            rule,
            "BLOCK",
            {"po_id": f"PO-DIRTY-{d_i + 1:03d}", "ordered_qty": "N/A" if rule == "DQ_002_TYPE_STRICT" else 200, "defect_qty": 999 if rule == "DQ_006_QTY_BALANCE" else None},
            now_utc,
        )
        qms_dirty_cnt += 1

    # ------------------------------------------------------------------
    # 2. 生成 MES 产线执行与良率表（约 760 条干净记录 + ~30 条隔离脏记录）
    # ------------------------------------------------------------------
    mes_lots: List[Dict[str, Any]] = []
    mes_clean_cnt = 0
    mes_dirty_cnt = 0

    nonstd_mes_notes = [
        "夜班回流焊温区偏高偶发锡桥连锡，AOI复判待确认",
        "镜片边缘有轻微镀膜划伤痕，疑来料周转盒磨擦",
        "BMS电芯成组测试报压差超限，分容柜复测异常",
        "整机保压测试气密漏气，O型圈装配偏位",
        "光路标定光轴偏移超差，工装夹具松动",
        "偶发上电黑屏掉电重启，主板待FA深度定位（未知复合现象）",
        "低温老化后开机通信丢包且偶发蜂鸣异响，现场无法归类",
        "设备报错代码E-907，操作员简记：异常停机请找李工 13912345678 或发 qa_ops@example.com 核查机台 10.18.42.99",
    ]
    normal_mes_notes = [
        "首件巡检正常，AOI复判通过",
        "常规抽检合格，温区曲线稳定",
        "产线节拍正常，工艺参数在控",
    ]

    wo_counter = 0
    for day_off in range(90):
        cur_day = start_day + timedelta(days=day_off)
        weekday = cur_day.weekday()  # 0=Mon .. 6=Sun

        for plant_code, line_id, sku_code in lines:
            # LINE_A02 刻意在周日停产（验证自然日 julianday 窗口 vs 生产日 ROWS 窗口差异）
            if line_id == "LINE_A02" and weekday == 6:
                continue

            # 每天每条线生成 1~2 个工单（总计约 760 条）
            shifts_today = ["DAY", "NIGHT"] if (day_off % 4 != 0 or line_id in ("LINE_A01", "LINE_A02")) else ["DAY"]
            for sh in shifts_today:
                wo_counter += 1
                wo_id = f"WO-{cur_day.strftime('%y%m%d')}-{wo_counter:04d}"
                station = stations[wo_counter % len(stations)]
                prod_lot = f"PLOT-{cur_day.strftime('%y%m%d')}-{wo_counter:04d}"

                # 关联 QMS 来料批次（前 3 个单一来源高危料集中投放到近 30 天）
                if day_off >= 55 and wo_counter % 7 == 0:
                    cand_qms = [q for q in qms_lots if q["mat_code"] in ("MAT_OPT_01", "MAT_MCU_02", "MAT_BMS_03")]
                    q_ref = cand_qms[wo_counter % len(cand_qms)]
                else:
                    q_ref = qms_lots[wo_counter % len(qms_lots)]

                # UTC 时间戳：夜班刻意跨越东八区自然零点（UTC 22:30~23:40 = 本地次日 06:30~07:40 -> 归入前一日班次日！）
                if sh == "DAY":
                    start_dt = cur_day + timedelta(hours=1, minutes=rng.randint(0, 40))  # 09:00+ CST
                    end_dt = start_dt + timedelta(hours=rng.randint(3, 6))
                else:
                    start_dt = cur_day + timedelta(hours=14, minutes=rng.randint(0, 30))  # 22:00+ CST
                    end_dt = cur_day + timedelta(hours=23, minutes=rng.randint(10, 50))   # 次日 07:10~07:50 CST

                shift_date = project_shift_date(end_dt, tz_offset_hours=8, cutoff_hour=8)
                input_qty = rng.choice([120, 150, 180, 220, 260, 300])

                # 设定 FPY 基准与预埋异常
                fpy_target = rng.uniform(0.968, 0.992)
                if line_id == "LINE_A02" and 52 <= day_off <= 56:
                    # 连续 4+ 个生产日低 FPY（<93%），触发 Q04 自然日 MA7 偏离与 Q08 连续 3 日孤岛
                    fpy_target = rng.uniform(0.892, 0.924)
                elif line_id == "LINE_A01" and day_off >= 82:
                    # 末周 ISO 周环比暴跌 >= 3.0pp，同时触发 Q01 与 Q08
                    fpy_target = rng.uniform(0.928, 0.946)
                elif q_ref["mat_code"] in ("MAT_OPT_01", "MAT_MCU_02") and day_off >= 60:
                    fpy_target = rng.uniform(0.935, 0.958)

                fp_qty = int(round(input_qty * fpy_target))
                non_fp = max(0, input_qty - fp_qty)
                rework_qty = int(round(non_fp * rng.uniform(0.35, 0.65)))
                scrap_qty = max(0, non_fp - rework_qty)

                if non_fp == 0:
                    d_code: Optional[str] = None
                    desc = rng.choice(normal_mes_notes)
                else:
                    # 约 18% 不良记录缺标准缺陷码（NULL 或 OTHER），进入 L0-L2 非标归因漏斗
                    if wo_counter % 6 == 0:
                        d_code = None if wo_counter % 12 == 0 else "OTHER"
                        desc = nonstd_mes_notes[(wo_counter // 6) % len(nonstd_mes_notes)]
                    else:
                        # 帕累托倾斜分布：前 2 类占 ~68%，第 3 类占 ~16%（清晰构成 80/20 Vital Few）
                        d_code = rng.choices(std_defects, weights=[42, 26, 16, 10, 6], k=1)[0]
                        desc = rng.choice(normal_mes_notes)

                sn_hash = pseudonymize("SN", f"{sku_code}-{prod_lot}", length=16)

                conn.execute(
                    """
                    INSERT INTO mes_work_orders (
                        wo_id, station_code, lot_id, material_lot_id, sn_hash,
                        plant_code, line_id, sku_code, shift_code,
                        start_ts_utc, end_ts_utc, shift_date,
                        input_qty, first_pass_qty, rework_pass_qty, scrap_qty,
                        defect_code, defect_desc_raw, wo_status, ingest_batch_id, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        wo_id, station, prod_lot, q_ref["lot_id"], sn_hash,
                        plant_code, line_id, sku_code, sh,
                        utc_iso(start_dt), utc_iso(end_dt), shift_date,
                        input_qty, fp_qty, rework_qty, scrap_qty,
                        d_code, desc, "COMPLETED", INGEST_BATCH_ID, now_utc,
                    ),
                )
                mes_clean_cnt += 1
                mes_lots.append({
                    "lot_id": prod_lot,
                    "material_lot_id": q_ref["lot_id"],
                    "sn_hash": sn_hash,
                    "sku_code": sku_code,
                    "line_id": line_id,
                    "shift_date": shift_date,
                    "fpy": fp_qty / input_qty,
                    "input_qty": input_qty,
                })

    # 注入 40 条 MES 违例脏记录 -> 进入 dq_quarantine（MES 有效率 ~95.3% >= 95%）
    mes_dq_rules = [
        ("DQ_006_QTY_BALANCE", "BLOCK", {"reason": "first_pass + rework + scrap > input_qty", "input_qty": 150, "first_pass_qty": 148, "rework_pass_qty": 10, "scrap_qty": 5}),
        ("DQ_005_TS_INVERSION", "BLOCK", {"reason": "end_ts_utc < start_ts_utc", "start_ts_utc": "2026-12-01T10:00:00Z", "end_ts_utc": "2026-12-01T08:15:00Z"}),
        ("DQ_004_DUP_CONFLICT", "BLOCK", {"reason": "duplicate natural key with conflicting qty", "wo_id": "WO-261118-0312", "delta_qty": 14}),
        ("DQ_001_NULL_REQUIRED", "BLOCK", {"reason": "input_qty is NULL or pseudo-null 'N/A'", "input_qty": "N/A"}),
        ("DQ_003_DUP_EXACT", "INFO", {"reason": "idempotent exact re-delivery skipped", "sha256_match": True}),
    ]
    for m_i in range(40):
        rule_id, sev, payload = mes_dq_rules[m_i % len(mes_dq_rules)]
        quarantine_record(
            conn,
            "mes_work_orders",
            f"WO-DIRTY-{m_i + 1:03d}|ST_AOI|PLOT-ERR-{m_i + 1:03d}",
            rule_id,
            sev,
            payload,
            now_utc,
        )
        mes_dirty_cnt += 1

    # ------------------------------------------------------------------
    # 3. 生成 RMA 客诉退修与失效分析表（420 条干净记录 + 30 条隔离脏记录）
    #    刻意使 RMA 隔离率约 6.67%（有效率 93.33% < 95%），演示数据质量红线告警！
    # ------------------------------------------------------------------
    regions = ["CN", "NA", "EU", "JP"]
    channels = ["OEM", "DISTRIBUTOR", "DIRECT_B2B", "RETAIL"]
    severities = ["P0", "P1", "P2"]

    rma_symptoms = [
        # L0 规则词典可直出（覆盖约 85%）
        ("BMS over-voltage alarm after 15 cycles / 充电15次报电芯压差过压保护", "DEF_CELL_IMBALANCE", 0),
        ("Optical lens coating peeling / 湿热环境下光学镜片镀膜划伤起皮", "DEF_COAT_SCRATCH", 0),
        ("Intermittent power drop, suspected BGA虚焊 / 排线连锡松动", "DEF_SOLDER_BRIDGE", 0),
        ("Catheter seal pressure drop / 标定阶段气密漏气报警", "DEF_SEAL_LEAK", 0),
        ("Beam drift out of spec / 激光光轴偏移无法对焦", "DEF_OPT_MISALIGN", 0),
        ("User setup mistake, unit passes full bench retest / 开箱操作失误台架复测无故障(NFF)", "NFF_USER_SETUP", 1),
        # L1/L2 长尾非标文本（含复合症状、中英缩写与模拟 PII 测试串，约 15% 需送模型）
        ("偶发高温满载10分钟后无预警重启且风扇啸叫，固件日志为空，疑似多模块耦合异常", None, 0),
        ("Customer reports sporadic EMI noise on analog port + weird thermal drift; contact 13700137000 / client@example.com, claim ¥2400", None, 0),
        ("Intermittent boot hang after cold soak (-10C), passes warm retest twice — borderline NFF vs cold solder", None, 1),
    ]

    high_fpy_lots = [m for m in mes_lots if m["fpy"] >= 0.975][:5]
    rma_clean_cnt = 0
    rma_dirty_cnt = 0

    for r_idx in range(1, 421):
        rma_id = f"RMA-2026-{r_idx:04d}"
        region = regions[(r_idx - 1) % len(regions)]
        channel = channels[(r_idx - 1) % len(channels)]
        sev = rng.choices(severities, weights=[12, 38, 50], k=1)[0]
        sla_hours = 12 if sev == "P0" else (24 if sev == "P1" else 48)

        # 前 45 条集中命中 5 个出厂良率 >= 97.5% 的隐性缺陷批次（Q06 反向穿透溯源）
        if r_idx <= 45:
            m_ref = high_fpy_lots[(r_idx - 1) % len(high_fpy_lots)]
        else:
            m_ref = mes_lots[(r_idx * 7) % len(mes_lots)]

        base_dt = datetime.strptime(m_ref["shift_date"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        open_dt = base_dt + timedelta(days=rng.randint(3, 25), hours=rng.randint(1, 16))
        recv_dt = open_dt + timedelta(hours=rng.randint(2, 10))

        # 约 22% 超时，保证四大区域既有清晰 SLA 达标率（~75%–82%）又有 Top-3 超时工单
        if r_idx % 5 == 0:
            close_hours = sla_hours + rng.randint(6, 52)
        else:
            close_hours = rng.randint(4, max(6, sla_hours - 2))
        closed_dt = open_dt + timedelta(hours=close_hours)
        if closed_dt < recv_dt:
            closed_dt = recv_dt + timedelta(hours=2)

        # 15% 长尾复杂文本进入待 LLM 打标队列，其余由 L0 规则命中
        if r_idx % 7 == 0:
            sym, rc_code, nff = rma_symptoms[6 + (r_idx % 3)]
            rc_src = None
            llm_conf = None
            triage = "TRIAGING" if nff == 0 else "NFF"
        else:
            sym, rc_code, nff = rma_symptoms[r_idx % 6]
            rc_src = "RULE"
            llm_conf = None
            triage = "NFF" if nff == 1 else "CONFIRMED_FAIL"

        lot_val: Optional[str] = None if (r_idx % 38 == 0 and r_idx > 45) else m_ref["lot_id"]
        disp = "RETURN_AS_IS" if nff == 1 else rng.choice(["REPAIR", "REPLACE", "SCRAP"])
        car_8d = f"8D-2026-{r_idx:03d}" if sev == "P0" else None
        rma_cost = round(rng.uniform(120.0, 280.0), 2) if nff == 1 else round(rng.uniform(350.0, 3200.0), 2)

        conn.execute(
            """
            INSERT INTO rma_returns VALUES (
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
            )
            """,
            (
                rma_id, m_ref["sn_hash"], lot_val, m_ref["sku_code"], region, channel,
                sev, sla_hours, utc_iso(open_dt), utc_iso(recv_dt), utc_iso(closed_dt),
                1 if r_idx % 9 != 0 else 0, sym, triage, nff,
                rc_code, rc_src, llm_conf, disp, car_8d, rma_cost, INGEST_BATCH_ID,
            ),
        )
        rma_clean_cnt += 1

    # 注入 38 条 RMA 违例脏记录 -> 进入 dq_quarantine（RMA 有效率 ~91.7% < 95%，触发 DQ_DEGRADED）
    rma_dq_rules = [
        ("DQ_005_TS_INVERSION", "BLOCK", {"reason": "closed_ts_utc < received_ts_utc (negative SLA)", "delta_hours": -4}),
        ("DQ_005_TS_INVERSION", "BLOCK", {"reason": "rma_open_ts_utc earlier than production shift_date", "delta_days": -5}),
        ("DQ_001_NULL_REQUIRED", "BLOCK", {"reason": "missing sn_hash and symptom_raw", "sn_hash": None}),
        ("DQ_003_DUP_EXACT", "INFO", {"reason": "duplicate warranty claim within 7d window", "dup_count": 2}),
    ]
    for q_i in range(38):
        rule_id, sev, payload = rma_dq_rules[q_i % len(rma_dq_rules)]
        quarantine_record(
            conn,
            "rma_returns",
            f"RMA-DIRTY-{q_i + 1:03d}",
            rule_id,
            sev,
            payload,
            now_utc,
        )
        rma_dirty_cnt += 1

    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    conn.execute("PRAGMA optimize;")

    total_clean = qms_clean_cnt + mes_clean_cnt + rma_clean_cnt
    total_dirty = qms_dirty_cnt + mes_dirty_cnt + rma_dirty_cnt
    total_ingested = total_clean + total_dirty
    dirty_pct = total_dirty / total_ingested * 100.0

    print(f"DB_READY: data/{DB_PATH.name} (SQLite {sqlite3.sqlite_version}, WAL + STRICT)")
    print(f"CLEAN_ROWS: qms={qms_clean_cnt}, mes={mes_clean_cnt}, rma={rma_clean_cnt}, total_clean={total_clean} (<= 1500)")
    print(f"QUARANTINE_ROWS: qms={qms_dirty_cnt}, mes={mes_dirty_cnt}, rma={rma_dirty_cnt}, total_quarantined={total_dirty}")
    print(f"OVERALL_DIRTY_RATE: {total_dirty}/{total_ingested} ({dirty_pct:.2f}%)")
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
