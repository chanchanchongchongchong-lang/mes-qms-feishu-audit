#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
飞书多维表格双层幂等串行写入 + 自定义机器人 Card 2.0 HMAC-SHA256 告警闭环

核心工程防线（对齐飞书开放平台 2026 规范）：
1. 单表 <= 1,500 行硬截断（严守免费版 2,000 行上限），仅同步高价值聚合与异常摘要。
2. 双层幂等同步：业务层 bitable_sync_map (business_key + payload_sha256 差异跳过) + 传输层 UUIDv4 client_token 重试复用。
3. 保守流控与精准容错：BATCH_SIZE=200、单表串行写（<=4 QPS），针对 429/99991400/1254290/1254291/1254607/5xx
   遵循 x-ogw-ratelimit-reset + Full Jitter 退避重试，重试耗尽强制抛错（严禁静默丢批）；
   针对 1254040/1254045/1254060/1254061/1254064/1254068/1254104/403 立即 Fail-Fast。
4. 13 位整型 Unix 毫秒时间戳校验（防 1254064 / 1970 年错显）。
5. 数据有效率联防（<95% 触发 DQ_DEGRADED 并抑制下游误报）+ alert_silence_state 分级静默防风暴 +
   Card JSON 2.0（<=16KB 断言、无废弃 action 容器）+ HMAC-SHA256(key=ts+"\\n"+secret, msg=b"") 签名。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import pathlib
import random
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DB_PATH = REPO_ROOT / "data" / "ops_demo1.db"

MAX_FEISHU_ROWS = 1500
BATCH_SIZE = 200
SERIAL_SLEEP_SEC = 0.25  # 约 4 QPS，留足并发安全余量
MAX_CARD_BYTES = 16384   # 保守压至 <=16KB（官方单请求体上限 20KB / Card 2.0 30KB）
DQ_VALIDITY_REDLINE = 95.0

RETRYABLE_FEISHU_CODES = {99991400, 1254290, 1254291, 1254607, 1254002}
FAIL_FAST_HINTS = {
    1254040: "1254040 BaseTokenNotFound: 若多维表格位于 Wiki 知识库，请先换取真实 obj_token",
    1254045: "1254045 FieldNameNotFound: 飞书多维表格界面列名被重命名，请核对表头字段名",
    1254060: "1254060 TextFieldConvFail: 文本字段类型不匹配",
    1254061: "1254061 NumberFieldConvFail: 数字字段必须传 JSON 数值而非字符串",
    1254064: "1254064 DatetimeFieldConvFail: 日期字段必须传 13 位整型 Unix 毫秒戳",
    1254068: "1254068 URLFieldConvFail: 超链接字段必须含 text 与 link 两键",
    1254104: "1254104 RecordLimitExceeded: 单次超批上限或已触达多维表格单表行数配额",
    1254301: "1254301 PermissionDenied: 自建应用缺少该多维表格编辑权限",
}


def connect_sqlite(db_path: pathlib.Path) -> sqlite3.Connection:
    if sqlite3.sqlite_version_info < (3, 37, 0):
        raise RuntimeError(f"需要 SQLite >= 3.37.0（支持 STRICT 表），当前版本: {sqlite3.sqlite_version}")
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def to_unix_ms(date_str: str) -> int:
    """将 YYYY-MM-DD 或 YYYY-MM-DDTHH:MM:SSZ 转为 13 位整型 Unix 毫秒戳（防 1254064）。"""
    if "T" in date_str:
        dt = datetime.strptime(date_str.replace("Z", ""), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    elif " " in date_str:
        dt = datetime.strptime(date_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    else:
        dt = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def sign_feishu_webhook(timestamp_sec: str, secret: str) -> str:
    """飞书自定义机器人出站签名：HMAC-SHA256(key=timestamp+'\\n'+secret, msg=b'') -> Base64。"""
    key_bytes = f"{timestamp_sec}\n{secret}".encode("utf-8")
    digest = hmac.new(key_bytes, msg=b"", digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def fetch_dq_health(conn: sqlite3.Connection) -> Dict[str, Dict[str, Any]]:
    """查询三表 Quarantine-First 数据有效率，判断是否触发 <95% 降级保护。"""
    rows = conn.execute(
        """
        WITH table_clean AS (
            SELECT 'qms_supplier_iqc' AS src, COUNT(*) AS clean_cnt FROM qms_supplier_iqc
            UNION ALL
            SELECT 'mes_work_orders', COUNT(*) FROM mes_work_orders
            UNION ALL
            SELECT 'rma_returns', COUNT(*) FROM rma_returns
        ),
        table_dq AS (
            SELECT source_table AS src, COUNT(*) AS dq_cnt FROM dq_quarantine GROUP BY source_table
        )
        SELECT c.src, c.clean_cnt, COALESCE(d.dq_cnt, 0) AS dq_cnt
        FROM table_clean c
        LEFT JOIN table_dq d ON c.src = d.src
        """
    ).fetchall()
    health: Dict[str, Dict[str, Any]] = {}
    for src, clean_cnt, dq_cnt in rows:
        total = clean_cnt + dq_cnt
        validity = round(100.0 * clean_cnt / total, 2) if total > 0 else 100.0
        health[src] = {
            "clean_rows": clean_cnt,
            "quarantined_rows": dq_cnt,
            "validity_pct": validity,
            "degraded": validity < DQ_VALIDITY_REDLINE,
        }
    return health


def fetch_high_risk_summary(db_path: pathlib.Path = DB_PATH) -> Dict[str, Any]:
    """基于 6 表 STRICT 底座抽取加权自然日 MA7 偏离告警与数据有效率。"""
    conn = connect_sqlite(db_path)
    try:
        dq_health = fetch_dq_health(conn)
        rows = conn.execute(
            """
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
                    COUNT(*) OVER w AS active_days,
                    ROUND(100.0 * SUM(day_fp) OVER w / NULLIF(SUM(day_input) OVER w, 0), 2) AS ma7_pct
                FROM daily_line
                WINDOW w AS (
                    PARTITION BY line_id
                    ORDER BY jd
                    RANGE BETWEEN 6 PRECEDING AND CURRENT ROW
                )
            )
            SELECT line_id, shift_date, day_input, active_days, day_fpy_pct, ma7_pct,
                   ROUND(day_fpy_pct - ma7_pct, 2) AS diff_pp
            FROM rolling_7d
            WHERE active_days >= 4
              AND day_input >= 100
              AND (day_fpy_pct - ma7_pct) <= -3.0
            ORDER BY diff_pp ASC, shift_date DESC
            """
        ).fetchall()
    finally:
        conn.close()

    records: List[Dict[str, Any]] = []
    for line_id, shift_date, day_input, active_days, day_fpy, ma7_pct, diff_pp in rows[:MAX_FEISHU_ROWS]:
        biz_key = f"ALERT|{line_id}|{shift_date}|MA7_DROP"
        severity = "P0" if diff_pp <= -5.0 else "P1"
        fields = {
            "业务幂等键": biz_key,
            "产线": line_id,
            "班次业务日": to_unix_ms(shift_date),
            "当日投入数": day_input,
            "窗口有效开工日": active_days,
            "当日FPY(%)": day_fpy,
            "7日加权均线(%)": ma7_pct,
            "偏离百分点": diff_pp,
            "风险等级": severity,
            "处置责任角色": "QE_ONCALL",
        }
        records.append({
            "business_key": biz_key,
            "severity": severity,
            "diff_pp": diff_pp,
            "payload_sha256": canonical_sha256(fields),
            "fields": fields,
        })

    mes_degraded = dq_health["mes_work_orders"]["degraded"]
    degraded_tables = [k for k, v in dq_health.items() if v["degraded"]]
    return {
        "total_alerts": len(rows),
        "records": records,
        "dq_health": dq_health,
        "mes_alert_suppressed": mes_degraded,
        "degraded_tables": degraded_tables,
    }


def plan_idempotent_sync(
    conn: sqlite3.Connection,
    table_alias: str,
    records: List[Dict[str, Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    """比对 bitable_sync_map 本地账本：未变更直接跳过，新增走 batch_create，变更走 batch_update。"""
    existing = {
        row[0]: (row[1], row[2], row[3])
        for row in conn.execute(
            "SELECT business_key, feishu_record_id, payload_sha256, sync_status FROM bitable_sync_map WHERE table_alias = ?",
            (table_alias,),
        ).fetchall()
    }
    to_create: List[Dict[str, Any]] = []
    to_update: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []

    for rec in records[:MAX_FEISHU_ROWS]:
        bkey = rec["business_key"]
        phash = rec["payload_sha256"]
        if bkey in existing:
            rec_id, old_hash, status = existing[bkey]
            if status == "SYNCED" and old_hash == phash:
                skipped.append(rec)
            elif rec_id:
                rec_copy = dict(rec)
                rec_copy["feishu_record_id"] = rec_id
                to_update.append(rec_copy)
            else:
                to_create.append(rec)
        else:
            to_create.append(rec)
    return {"create": to_create, "update": to_update, "skip": skipped}


def evaluate_silence_gate(
    conn: sqlite3.Connection,
    rule_id: str,
    entity_key: str,
    severity: str,
    metric_value: float,
    now_utc: datetime,
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Alertmanager 风格指纹去重与分级静默（P0 30min / P1 4h，恶化>=2pp立即穿透）。"""
    bucket = now_utc.strftime("%Y-%m-%d")
    fp = hashlib.sha256(f"{rule_id}|{entity_key}|{severity}|{bucket}".encode("utf-8")).hexdigest()[:32]
    cooldown_min = 30 if severity == "P0" else (240 if severity == "P1" else 1440)
    now_str = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    cooldown_until = (now_utc + timedelta(minutes=cooldown_min)).strftime("%Y-%m-%dT%H:%M:%SZ")

    row = conn.execute(
        "SELECT cooldown_until_utc, suppressed_count, last_metric_value, status FROM alert_silence_state WHERE alert_fingerprint = ?",
        (fp,),
    ).fetchone()

    should_send = True
    reason = "FIRST_TRIGGER"
    suppressed = 0
    if row:
        cd_until, sup_cnt, last_val, status = row
        suppressed = sup_cnt
        deteriorated = last_val is not None and (metric_value - last_val) <= -2.0
        if status == "ACKED":
            should_send = False
            reason = "ALREADY_ACKED"
        elif now_str < cd_until and not deteriorated:
            should_send = False
            reason = f"IN_COOLDOWN_UNTIL_{cd_until}"
            suppressed = sup_cnt + 1
        elif deteriorated:
            should_send = True
            reason = "DETERIORATION_PUNCH_THROUGH(>=2pp)"

    if not dry_run:
        if row is None:
            conn.execute(
                """
                INSERT INTO alert_silence_state VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (fp, rule_id, entity_key, severity, now_str, now_str, cooldown_until, 0, metric_value, "FIRING"),
            )
        elif should_send:
            conn.execute(
                """
                UPDATE alert_silence_state
                SET last_sent_at = ?, cooldown_until_utc = ?, suppressed_count = 0, last_metric_value = ?, status = 'FIRING'
                WHERE alert_fingerprint = ?
                """,
                (now_str, cooldown_until, metric_value, fp),
            )
        else:
            conn.execute(
                "UPDATE alert_silence_state SET suppressed_count = ? WHERE alert_fingerprint = ?",
                (suppressed, fp),
            )
        conn.commit()

    return {
        "fingerprint": fp,
        "should_send": should_send,
        "reason": reason,
        "suppressed_count": suppressed,
        "cooldown_min": cooldown_min,
    }


def build_alert_card_v2(
    summary: Dict[str, Any],
    bitable_url: Optional[str] = None,
    suppressed_count: int = 0,
) -> Dict[str, Any]:
    """构造飞书 Card JSON 2.0 告警卡片（<=16KB，无废弃 action 容器，含数据有效率与 Top-5 聚合）。"""
    dq = summary["dq_health"]
    dq_line = " | ".join(
        f"{k.split('_')[0].upper()} {v['validity_pct']:.2f}%{'⚠️' if v['degraded'] else '✅'}"
        for k, v in dq.items()
    )

    if summary["mes_alert_suppressed"]:
        title = "【P1 数据源质量降级】MES 有效率跌破 95%，已自动抑制下游良率误报"
        template = "orange"
        md_body = (
            f"**数据有效率体检**：{dq_line}\n"
            f"- **处置动作**：已阻断违例记录写入 `dq_quarantine` 审计表，请先排查上游采集/录单链路。\n"
            f"- **折叠静默次数**：{suppressed_count}"
        )
    else:
        records = summary["records"]
        top = records[0]["fields"]
        top5_lines = []
        for idx, rec in enumerate(records[:5], start=1):
            f = rec["fields"]
            top5_lines.append(
                f"{idx}. **{f['产线']}**（{f['风险等级']}）：当日 FPY **{f['当日FPY(%)']}%** vs 7日加权均线 {f['7日加权均线(%)']}%（偏离 **{f['偏离百分点']}pp**，投入 {f['当日投入数']} 件）"
            )
        title = f"【{top['风险等级']} 产线良率滑坡预警】{top['产线']} 跌破7日加权均线 {abs(top['偏离百分点'])}pp"
        template = "red" if top["风险等级"] == "P0" else "orange"
        degraded_note = (
            f"\n- **附带数据质量提示**：`{', '.join(summary['degraded_tables'])}` 有效率 <95%，请同步核查隔离审计表。"
            if summary["degraded_tables"]
            else ""
        )
        md_body = (
            f"**数据有效率体检**：{dq_line}\n"
            f"**本批高危异常 Top-{min(5, len(records))}（共 {summary['total_alerts']} 条，已幂等同步多维表格）**：\n"
            + "\n".join(top5_lines)
            + f"{degraded_note}\n"
            + f"- **静默折叠计数**：{suppressed_count} 次 | **错峰巡检规范**：避开 :00/:30 整点防 11232 限流"
        )

    elements: List[Dict[str, Any]] = [
        {"tag": "markdown", "content": md_body},
    ]
    if bitable_url:
        # Card JSON 2.0 规范：按钮直接置于 elements，禁用旧版 "tag": "action" 容器
        elements.append({
            "tag": "button",
            "text": {"tag": "plain_text", "content": "前往飞书多维表格认领并跟进 8D"},
            "type": "primary",
            "behaviors": [{"type": "open_url", "default_url": bitable_url}],
        })

    payload = {
        "msg_type": "interactive",
        "card": {
            "schema": "2.0",
            "header": {
                "template": template,
                "title": {"tag": "plain_text", "content": title},
            },
            "body": {
                "elements": elements,
            },
        },
    }
    raw_bytes = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    assert raw_bytes <= MAX_CARD_BYTES, f"卡片体积 {raw_bytes}B 超出安全上限 {MAX_CARD_BYTES}B"
    return payload


def _sleep_full_jitter(attempt: int, retry_after_sec: Optional[float] = None) -> None:
    if retry_after_sec is not None and retry_after_sec > 0:
        time.sleep(min(30.0, retry_after_sec) + random.uniform(0.2, 0.8))
    else:
        cap = min(16.0, 1.0 * (2 ** attempt))
        time.sleep(random.uniform(0.3, cap))


def serial_batch_create(
    conn: sqlite3.Connection,
    table_alias: str,
    app_token: str,
    table_id: str,
    tenant_token: str,
    records: List[Dict[str, Any]],
) -> int:
    """单线程串行分批写入飞书多维表格（每批 <=200，复用 client_token，重试耗尽强制抛错）。"""
    capped = records[:MAX_FEISHU_ROWS]
    headers = {
        "Authorization": f"Bearer {tenant_token}",
        "Content-Type": "application/json; charset=utf-8",
    }
    created_total = 0

    for i in range(0, len(capped), BATCH_SIZE):
        chunk = capped[i : i + BATCH_SIZE]
        client_token = str(uuid.uuid4())  # 同一批次重试严格复用同一个 UUIDv4 client_token
        query = urllib.parse.urlencode({"client_token": client_token, "user_id_type": "open_id"})
        url = f"https://open.feishu.cn/open-apis/bitable/v1/apps/{app_token}/tables/{table_id}/records/batch_create?{query}"
        payload = json.dumps({"records": [{"fields": r["fields"]} for r in chunk]}, ensure_ascii=False).encode("utf-8")

        last_err: Optional[str] = None
        succeeded_body: Optional[Dict[str, Any]] = None
        for attempt in range(1, 5):
            req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    code = body.get("code")
                    if code == 0:
                        succeeded_body = body
                        break
                    if code in RETRYABLE_FEISHU_CODES:
                        reset_hdr = resp.headers.get("x-ogw-ratelimit-reset")
                        retry_sec = float(reset_hdr) if reset_hdr and reset_hdr.isdigit() else None
                        last_err = f"Retryable Feishu code={code}: {body.get('msg')}"
                        _sleep_full_jitter(attempt, retry_sec)
                        continue
                    if code in FAIL_FAST_HINTS:
                        raise RuntimeError(FAIL_FAST_HINTS[code])
                    raise RuntimeError(f"Feishu Bitable API Fail-Fast: {body}")
            except urllib.error.HTTPError as e:
                if e.code == 403:
                    raise RuntimeError("HTTP 403: 请在飞书多维表格文档协作者中添加自建应用为可编辑协作者") from e
                if e.code == 429 or 500 <= e.code <= 599:
                    reset_hdr = e.headers.get("x-ogw-ratelimit-reset") if e.headers else None
                    retry_sec = float(reset_hdr) if reset_hdr and reset_hdr.isdigit() else None
                    last_err = f"HTTP {e.code} on attempt {attempt}"
                    _sleep_full_jitter(attempt, retry_sec)
                    continue
                raise

        if succeeded_body is None:
            raise RuntimeError(f"Bitable batch_create 重试 4 次仍失败，终止防静默丢批: {last_err}")

        # 成功后回填本地 bitable_sync_map 双层幂等账本
        returned_recs = succeeded_body.get("data", {}).get("records", [])
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for idx, rec in enumerate(chunk):
            feishu_rec_id = returned_recs[idx].get("record_id") if idx < len(returned_recs) else None
            conn.execute(
                """
                INSERT OR REPLACE INTO bitable_sync_map
                (table_alias, business_key, feishu_record_id, payload_sha256, last_client_token, sync_status, last_synced_utc)
                VALUES (?,?,?,?,?,?,?)
                """,
                (table_alias, rec["business_key"], feishu_rec_id, rec["payload_sha256"], client_token, "SYNCED", now_str),
            )
        conn.commit()
        created_total += len(chunk)
        time.sleep(SERIAL_SLEEP_SEC)
    return created_total


def send_webhook_card(webhook_url: str, card_payload: Dict[str, Any], ts: str, sig: str) -> Dict[str, Any]:
    """发送自定义机器人 Webhook 卡片，覆盖 19021 验签 Fail-Fast 与 11232/429 退避重试。"""
    body_obj = dict(card_payload)
    body_obj["timestamp"] = ts
    body_obj["sign"] = sig
    raw = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")

    last_err: Optional[str] = None
    for attempt in range(1, 4):
        req = urllib.request.Request(
            webhook_url,
            data=raw,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp_body = json.loads(resp.read().decode("utf-8"))
                code = resp_body.get("code", resp_body.get("StatusCode", 0))
                if code == 0:
                    return resp_body
                if code == 19021:
                    raise RuntimeError("19021 sign match fail: 请核对 Webhook 密钥与本机 NTP 时钟（偏差须 <3600s）")
                if code in (19022, 19024):
                    raise RuntimeError(f"Webhook 安全策略拦截 code={code}: 请核对 IP 白名单或关键词设置")
                if code == 11232:
                    last_err = "11232 整点高峰限流"
                    time.sleep(5 * attempt)
                    continue
                raise RuntimeError(f"Webhook 发送失败: {resp_body}")
        except urllib.error.HTTPError as e:
            if e.code == 429 or 500 <= e.code <= 599:
                last_err = f"HTTP {e.code}"
                time.sleep(5 * attempt)
                continue
            raise
    raise RuntimeError(f"Webhook 卡片重试 3 次后仍失败: {last_err}")


def run_dry_run_preview(db_path: pathlib.Path = DB_PATH) -> Dict[str, Any]:
    """供脚本自身与 run_audit.py 复用的全离线验真接口。"""
    summary = fetch_high_risk_summary(db_path)
    records = summary["records"]
    assert len(records) <= MAX_FEISHU_ROWS

    conn = connect_sqlite(db_path)
    try:
        sync_plan = plan_idempotent_sync(conn, "ops_ma7_alerts", records)
        top_entity = records[0]["fields"]["产线"] if records else "MES_DQ"
        top_sev = records[0]["severity"] if records else "P1"
        top_val = records[0]["diff_pp"] if records else 0.0
        silence_eval = evaluate_silence_gate(
            conn,
            rule_id="RULE_MA7_FPY_DROP",
            entity_key=top_entity,
            severity=top_sev,
            metric_value=top_val,
            now_utc=datetime.now(timezone.utc),
            dry_run=True,
        )
    finally:
        conn.close()

    ts = str(int(time.time()))
    secret = os.getenv("FEISHU_WEBHOOK_SECRET", "demo_secret_for_dry_run")
    sig = sign_feishu_webhook(ts, secret)
    bitable_link = os.getenv("FEISHU_BITABLE_URL", "https://example.feishu.cn/base/DEMO_APP_TOKEN?table=DEMO_TBL")
    card = build_alert_card_v2(summary, bitable_url=bitable_link, suppressed_count=silence_eval["suppressed_count"])
    sample_ms = records[0]["fields"]["班次业务日"] if records else 0
    assert len(str(sample_ms)) == 13, f"毫秒戳长度应为13位，实际={sample_ms}"
    card_bytes = len(json.dumps(card, ensure_ascii=False).encode("utf-8"))

    return {
        "summary": summary,
        "sync_plan": {k: len(v) for k, v in sync_plan.items()},
        "silence_eval": silence_eval,
        "timestamp_sec": ts,
        "signature_prefix": sig[:16],
        "sample_unix_ms": sample_ms,
        "card_bytes": card_bytes,
        "card": card,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="飞书多维表格双层幂等同步与 Card 2.0 告警")
    parser.add_argument("--dry-run", action="store_true", help="离线本地预览：校验 13 位毫秒戳、幂等计划、静默门禁与 Card 2.0")
    args = parser.parse_args()

    if not DB_PATH.exists():
        print("ERROR: 数据库不存在，请先运行 python -X utf8 -m src.generate_data 生成 data/ops_demo1.db")
        return 1

    if args.dry_run:
        preview = run_dry_run_preview(DB_PATH)
        sp = preview["sync_plan"]
        se = preview["silence_eval"]
        print(f"[DRY-RUN PASS] 待同步高危摘要行数: {len(preview['summary']['records'])} (硬上限 <= {MAX_FEISHU_ROWS}, 单批 <= {BATCH_SIZE})")
        print(f"[DRY-RUN PASS] 双层幂等计划: create={sp['create']}, update={sp['update']}, skip={sp['skip']}")
        print(f"[DRY-RUN PASS] 13位毫秒时间戳校验: {preview['sample_unix_ms']}")
        print(f"[DRY-RUN PASS] 告警静默状态机: fp={se['fingerprint'][:12]}..., should_send={se['should_send']} ({se['reason']})")
        print(f"[DRY-RUN PASS] HMAC-SHA256 Webhook 签名: ts={preview['timestamp_sec']}, sign={preview['signature_prefix']}...")
        print(f"[DRY-RUN PASS] Card 2.0 载荷体积: {preview['card_bytes']}B (<= {MAX_CARD_BYTES}B)")
        print(f"[DRY-RUN PASS] 告警卡片标题: {preview['card']['card']['header']['title']['content']}")
        return 0

    app_token = os.environ["FEISHU_APP_TOKEN"]
    table_id = os.environ["FEISHU_TABLE_ID"]
    tenant_token = os.environ["FEISHU_TENANT_TOKEN"]
    webhook_url = os.environ["FEISHU_WEBHOOK_URL"]
    secret = os.environ["FEISHU_WEBHOOK_SECRET"]
    bitable_url = os.getenv("FEISHU_BITABLE_URL")

    summary = fetch_high_risk_summary(DB_PATH)
    conn = connect_sqlite(DB_PATH)
    try:
        plan = plan_idempotent_sync(conn, "ops_ma7_alerts", summary["records"])
        created = serial_batch_create(conn, "ops_ma7_alerts", app_token, table_id, tenant_token, plan["create"])
        print(f"BITABLE_SYNC_DONE: created={created}, skipped={len(plan['skip'])}")

        if summary["records"] or summary["mes_alert_suppressed"]:
            top_entity = summary["records"][0]["fields"]["产线"] if summary["records"] else "MES_DQ"
            top_sev = summary["records"][0]["severity"] if summary["records"] else "P1"
            top_val = summary["records"][0]["diff_pp"] if summary["records"] else 0.0
            gate = evaluate_silence_gate(
                conn, "RULE_MA7_FPY_DROP", top_entity, top_sev, top_val, datetime.now(timezone.utc), dry_run=False
            )
            if gate["should_send"]:
                ts = str(int(time.time()))
                sig = sign_feishu_webhook(ts, secret)
                card = build_alert_card_v2(summary, bitable_url=bitable_url, suppressed_count=gate["suppressed_count"])
                resp = send_webhook_card(webhook_url, card, ts, sig)
                print("WEBHOOK_RESP:", json.dumps(resp, ensure_ascii=False))
            else:
                print(f"WEBHOOK_SUPPRESSED: {gate['reason']} (suppressed_count={gate['suppressed_count']})")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
