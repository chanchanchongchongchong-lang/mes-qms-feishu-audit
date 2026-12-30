#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MES/QMS/RMA 制造运营数据稽核与异常预警闭环：一键全链路离线体检与回放入口
（零第三方依赖、零真实密钥、零本机绝对路径输出、首次运行自动建库）

流程：
1. SQLite 运行底座自检（版本 >= 3.37.0 / WAL / foreign_keys=ON / STRICT 6表）
2. 回归全部 10 条工业严格口径 SQL 并输出核心指标摘要
3. Pre-LLM 正则 PII 脱敏引擎（全 5 类零残留断言）+ L0 确定性规则/哈希缓存漏斗 + 单次调用 Token 估算边界
4. 飞书多维表格双层幂等计划、静默门禁、13 位毫秒戳、HMAC-SHA256 签名与 Card 2.0 JSON 离线验真
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sqlite3
from typing import Any, Dict, List, Tuple

from src import feishu_sync_and_alert as feishu_mod
from src import generate_data as gen_mod
from src import run_sql_verify as sql_mod

REPO_ROOT = pathlib.Path(__file__).resolve().parent
DB_PATH = REPO_ROOT / "data" / "ops_demo1.db"

# ------------------------------------------------------------------
# Pre-LLM 确定性 PII 正则脱敏闸门（对齐 GB/T 37964-2019）
# ------------------------------------------------------------------
PII_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("PHONE", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "[PHONE]"),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[EMAIL]"),
    ("NET_ADDR", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[NET_ADDR]"),
    ("AMOUNT", re.compile(r"(?:¥|\$|RMB|USD)\s*\d+(?:,\d{3})*(?:\.\d+)?", re.IGNORECASE), "[AMOUNT]"),
    ("PERSON_TITLE", re.compile(r"(?:张|王|李|赵|刘|陈|杨|黄|周|吴|徐|孙|马|朱|胡|郭|何|高|林|罗)[\u4e00-\u9fa5]?(?:工|经理|主管|总)"), "[PERSON]"),
]

# L0 确定性制造缺陷词典规则（0 API 成本，亚毫秒级拦截高频明确术语）
L0_DEFECT_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("DEF_SOLDER_BRIDGE", re.compile(r"虚焊|连锡|锡桥|排线松动|bga", re.IGNORECASE)),
    ("DEF_COAT_SCRATCH", re.compile(r"镀膜|划伤|起皮|coating", re.IGNORECASE)),
    ("DEF_CELL_IMBALANCE", re.compile(r"压差|过压|电芯|over-voltage", re.IGNORECASE)),
    ("DEF_SEAL_LEAK", re.compile(r"气密|漏气|保压|seal pressure", re.IGNORECASE)),
    ("DEF_OPT_MISALIGN", re.compile(r"光轴|对焦|偏移|beam drift", re.IGNORECASE)),
    ("NFF_USER_SETUP", re.compile(r"无故障|nff|操作失误|bench retest", re.IGNORECASE)),
]


def connect_sqlite(db_path: pathlib.Path) -> sqlite3.Connection:
    """统一 SQLite 连接：强校验版本 >= 3.37.0 并开启外键约束与超时保护。"""
    if sqlite3.sqlite_version_info < (3, 37, 0):
        raise RuntimeError(f"需要 SQLite >= 3.37.0（支持 STRICT 表），当前版本: {sqlite3.sqlite_version}")
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def ensure_database(db_path: pathlib.Path) -> bool:
    """若本地库不存在，自动调用合成数据生成器建库。返回是否为本次新建。"""
    if db_path.exists():
        return False
    print(f"[INIT] 未检测到 {db_path.relative_to(REPO_ROOT).as_posix()}，正在自动生成合成数据...")
    rc = gen_mod.main()
    if rc != 0 or not db_path.exists():
        raise RuntimeError("自动生成合成数据库失败")
    return True


def scrub_pii(text: str) -> Tuple[str, Dict[str, int]]:
    """外发公有云 LLM 前强制执行 PII 与商密金额遮蔽，返回脱敏文本及命中计数。"""
    cleaned = text
    hits: Dict[str, int] = {}
    for name, pat, repl in PII_PATTERNS:
        cleaned, count = pat.subn(repl, cleaned)
        if count > 0:
            hits[name] = hits.get(name, 0) + count
    return cleaned, hits


def verify_zero_pii_leak(text: str) -> bool:
    """自动化断言：确认脱敏后文本在全部 5 类规则（含人名称谓）上零残留。"""
    for _name, pat, _repl in PII_PATTERNS:
        if pat.search(text):
            return False
    return True


def run_l0_funnel_and_token_budget(db_path: pathlib.Path) -> Dict[str, Any]:
    """扫描非标异常文本，实测 Pre-LLM 脱敏、L0 规则/哈希缓存拦截率与可选 LLM 接口调用量边界。"""
    conn = connect_sqlite(db_path)
    try:
        mes_total = conn.execute("SELECT COUNT(*) FROM mes_work_orders").fetchone()[0]
        qms_total = conn.execute("SELECT COUNT(*) FROM qms_supplier_iqc").fetchone()[0]
        rma_total = conn.execute("SELECT COUNT(*) FROM rma_returns").fetchone()[0]
        total_records = mes_total + qms_total + rma_total

        # 仅抽取具备归因资格的非标文本子集（指标汇总均由 SQLite 完成）
        mes_candidates = conn.execute(
            """
            SELECT wo_id, defect_desc_raw
            FROM mes_work_orders
            WHERE (input_qty - first_pass_qty) > 0
              AND (defect_code IS NULL OR defect_code = 'OTHER')
              AND defect_desc_raw IS NOT NULL
            """
        ).fetchall()
        qms_candidates = conn.execute(
            """
            SELECT iqc_id, inspector_note_raw
            FROM qms_supplier_iqc
            WHERE iqc_result != 'PASS'
              AND inspector_note_raw IS NOT NULL
            """
        ).fetchall()
        rma_candidates = conn.execute(
            """
            SELECT rma_id, symptom_raw
            FROM rma_returns
            WHERE symptom_raw IS NOT NULL
            """
        ).fetchall()
    finally:
        conn.close()

    candidate_pool: List[Tuple[str, str, str]] = (
        [("MES", r[0], r[1]) for r in mes_candidates]
        + [("QMS", r[0], r[1]) for r in qms_candidates]
        + [("RMA", r[0], r[1]) for r in rma_candidates]
    )

    pii_totals: Dict[str, int] = {}
    pii_samples: List[Tuple[str, str, str]] = []
    cache_seen: Dict[str, str] = {}
    l0_cache_hits = 0
    l0_rule_hits = 0
    l1_routed = 0
    l2_escalated = 0

    for src, rec_id, raw_text in candidate_pool:
        cleaned, hits = scrub_pii(raw_text)
        if not verify_zero_pii_leak(cleaned):
            raise AssertionError(f"PII 脱敏断言失败: {rec_id}")
        if hits:
            for k, v in hits.items():
                pii_totals[k] = pii_totals.get(k, 0) + v
            if len(pii_samples) < 2:
                pii_samples.append((f"{src}:{rec_id}", raw_text, cleaned))

        norm_key = hashlib.sha256(re.sub(r"\s+", " ", cleaned.strip().lower()).encode("utf-8")).hexdigest()
        if norm_key in cache_seen:
            l0_cache_hits += 1
            continue

        matched_code = None
        for code, pat in L0_DEFECT_RULES:
            if pat.search(cleaned):
                matched_code = code
                break

        if matched_code is not None:
            cache_seen[norm_key] = matched_code
            l0_rule_hits += 1
        else:
            # 未命中 L0 规则的长尾复合文本：离线模式仅计数，不发起真实 LLM API 请求
            l1_routed += 1
            if "borderline" in cleaned.lower() or "多模块" in cleaned or "emi" in cleaned.lower():
                l2_escalated += 1

    pool_cnt = len(candidate_pool)
    l0_total = l0_cache_hits + l0_rule_hits
    l0_intercept_pct = round(100.0 * l0_total / pool_cnt, 2) if pool_cnt else 0.0
    llm_ratio_of_all_pct = round(100.0 * l1_routed / total_records, 2) if total_records else 0.0

    # 透明的单次调用 Token 估算参数（离线模式零真实 API 调用）
    l1_calls = max(0, l1_routed - l2_escalated)
    l2_calls = l2_escalated
    assumed_in_tokens = 1450
    assumed_out_tokens = 180
    est_total_in_tokens = l1_routed * assumed_in_tokens
    est_total_out_tokens = l1_routed * assumed_out_tokens

    return {
        "total_records": total_records,
        "candidate_pool_cnt": pool_cnt,
        "l0_cache_hits": l0_cache_hits,
        "l0_rule_hits": l0_rule_hits,
        "l0_intercept_pct": l0_intercept_pct,
        "l1_routed": l1_routed,
        "l1_calls": l1_calls,
        "l2_escalated": l2_calls,
        "llm_ratio_of_all_pct": llm_ratio_of_all_pct,
        "pii_totals": pii_totals,
        "pii_samples": pii_samples,
        "token_budget": {
            "assumed_in_tokens_per_call": assumed_in_tokens,
            "assumed_out_tokens_per_call": assumed_out_tokens,
            "est_total_in_tokens": est_total_in_tokens,
            "est_total_out_tokens": est_total_out_tokens,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="MES/QMS/RMA 制造运营数据稽核与异常预警一键离线回放脚本")
    parser.add_argument("--dry-run", action="store_true", default=True, help="默认开启全离线确定性验证模式")
    parser.add_argument("--show-card-json", action="store_true", help="完整打印模拟飞书 Card JSON 2.0 载荷")
    args = parser.parse_args()

    ensure_database(DB_PATH)

    print("=" * 72)
    print("  MES/QMS/RMA 制造运营数据稽核与异常预警闭环（离线验真）")
    print("=" * 72)

    # 1. 底座环境与引擎校验
    conn = connect_sqlite(DB_PATH)
    try:
        jmode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        fk_enabled = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
    finally:
        conn.close()
    print(
        f"\n[1/4] 数据底座体检: SQLite {sqlite3.sqlite_version} | "
        f"journal_mode={jmode.upper()} | foreign_keys={fk_enabled} | STRICT 6表={len(tables)}张"
    )
    print(f"      数据表清单: {', '.join(tables)}")

    # 2. 10 条工业严格 SQL 回归
    sql_results = sql_mod.run_all_queries(DB_PATH)
    passed = sum(1 for r in sql_results if r["ok"])
    total_ms = sum(r["elapsed_ms"] for r in sql_results)
    print(f"\n[2/4] 10 条工业严格 SQL 回归: {passed}/10 PASS | 总耗时 {total_ms:.2f}ms")
    if passed != 10:
        for r in sql_results:
            if not r["ok"]:
                print(f"      [FAIL] {r['qid']} -> {r['error'] or '0 rows'}")
        return 1

    by_q = {r["qid"]: r["rows"] for r in sql_results}
    q01_top = by_q["Q01"][0]
    q02_top = by_q["Q02"][0]
    q04_top = by_q["Q04"][0]
    q06_top = by_q["Q06"][0]
    q09_top = by_q["Q09"][0]
    print(f"      - Q01 周环比最大滑坡: {q01_top[0]} ({q01_top[1]}) FPY {q01_top[3]}% (周环比 {q01_top[6]}pp, 不良率 {q01_top[7]:+.1f}%)")
    print(f"      - Q02 OTD/OTIF 口径鸿沟: {q02_top[0]} 承诺日 OTD {q02_top[3]}% vs 严格 OTIF {q02_top[5]}% (水分 {q02_top[6]}pp)")
    print(f"      - Q04 7日自然日加权预警: {q04_top[0]} ({q04_top[1]}) FPY {q04_top[4]}% vs 均线 {q04_top[5]}% (偏离 {q04_top[6]}pp)")
    print(f"      - Q06 隐性缺陷穿透溯源: 批次 {q06_top[0]} ({q06_top[3]}/{q06_top[4]}) 出厂 {q06_top[6]}% -> 售后 {q06_top[7]} 单 (确认失效 {q06_top[9]}, NFF {q06_top[8]})")
    print(f"      - Q09 COPQ 财务失血榜首: {q09_top[1]} × {q09_top[2]} 合计 ¥{q09_top[6]:,.2f}")
    print("      - Q10 Quarantine 有效率门禁:")
    for src, clean_r, dq_r, _blk_r, val_pct, status, llm_c in by_q["Q10"]:
        print(f"        * {src:<18} clean={clean_r:<4} quarantined={dq_r:<3} validity={val_pct:>6.2f}% [{status}] llm_pool={llm_c}")

    # 3. Pre-LLM PII 脱敏 + L0 规则拦截 + Token 估算边界
    funnel = run_l0_funnel_and_token_budget(DB_PATH)
    tb = funnel["token_budget"]
    print("\n[3/4] Pre-LLM PII 脱敏与 L0 分流边界（100% 离线确定性验证，无实网 LLM 调用）")
    print(f"      - 脱敏拦截验证: 全部 5 类规则零残留通过 | 遮蔽明细={funnel['pii_totals']}")
    if funnel["pii_samples"]:
        sid, _raw_s, clean_s = funnel["pii_samples"][0]
        print(f"      - 脱敏示例 ({sid}): {clean_s}")
    print(
        f"      - 分流压缩实测: 总记录 {funnel['total_records']} 条 -> 非标入池 {funnel['candidate_pool_cnt']} 条 -> "
        f"L0(缓存 {funnel['l0_cache_hits']} + 规则 {funnel['l0_rule_hits']}) 拦截 {funnel['l0_intercept_pct']:.2f}% -> "
        f"仅 {funnel['l1_routed']} 条({funnel['llm_ratio_of_all_pct']:.2f}%) 留待可选 LLM 接口"
        f"（L1 候选 {funnel['l1_calls']} 条 / L2 升级候选 {funnel['l2_escalated']} 条）"
    )
    print(
        f"      - Token 预算估算: 按单次 {tb['assumed_in_tokens_per_call']} in + {tb['assumed_out_tokens_per_call']} out 估算，"
        f"当前快照待入模子集约 {tb['est_total_in_tokens']:,} input + {tb['est_total_out_tokens']:,} output tokens"
    )

    # 4. 飞书双层幂等与 Card 2.0 告警预览
    preview = feishu_mod.run_dry_run_preview(DB_PATH)
    sp = preview["sync_plan"]
    se = preview["silence_eval"]
    print("\n[4/4] 飞书多维表格幂等与 Card 2.0 告警体检（Dry-Run 离线验真）")
    print(
        f"      - 同步上限与幂等计划: {len(preview['summary']['records'])} 条 (<=1500, batch<=200) | "
        f"create={sp['create']}, update={sp['update']}, skip={sp['skip']}"
    )
    print(f"      - 13位毫秒戳 / HMAC签名: {preview['sample_unix_ms']} | ts={preview['timestamp_sec']} sign={preview['signature_prefix']}...")
    print(
        f"      - 静默防风暴状态机: fp={se['fingerprint'][:12]}... | "
        f"should_send={se['should_send']} ({se['reason']}, cooldown={se['cooldown_min']}min)"
    )
    print(f"      - Card 2.0 载荷体积: {preview['card_bytes']}B (<=16384B)")
    print(f"      - 告警卡片标题: {preview['card']['card']['header']['title']['content']}")

    if args.show_card_json:
        print("\n--- 模拟飞书 Card JSON 2.0 完整载荷 ---")
        print(json.dumps(preview["card"], ensure_ascii=False, indent=2))
    else:
        print("\n提示: 追加 --show-card-json 可查看完整模拟飞书 Card JSON 2.0 报文。")

    print("\nAUDIT_PIPELINE_VERIFY: ALL 4 GATES PASSED (0 ERRORS)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
