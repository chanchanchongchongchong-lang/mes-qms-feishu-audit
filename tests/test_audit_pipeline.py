#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit & integration tests for mes-qms-feishu-audit (stdlib unittest)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import run_audit
from src import feishu_sync_and_alert as feishu_mod
from src import generate_data as gen_mod
from src import run_sql_verify as sql_mod


class AuditPipelineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.tmp_root = pathlib.Path(cls._tmpdir.name)
        cls.db_path = cls.tmp_root / "ops_test.db"

        cls._orig_gen_db = gen_mod.DB_PATH
        gen_mod.DB_PATH = cls.db_path
        try:
            rc = gen_mod.main()
        finally:
            gen_mod.DB_PATH = cls._orig_gen_db
        if rc != 0 or not cls.db_path.exists():
            raise RuntimeError("Failed to generate test SQLite database")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def test_sqlite_version_and_foreign_keys_enabled(self) -> None:
        self.assertGreaterEqual(sqlite3.sqlite_version_info, (3, 37, 0))
        for factory in (gen_mod.connect_sqlite, feishu_mod.connect_sqlite, run_audit.connect_sqlite):
            conn = factory(self.db_path)
            try:
                fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
                self.assertEqual(fk, 1)
            finally:
                conn.close()

    def test_database_generation_quarantine_and_dq_degraded_gate(self) -> None:
        conn = run_audit.connect_sqlite(self.db_path)
        try:
            tables = {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            self.assertEqual(
                tables,
                {
                    "qms_supplier_iqc",
                    "mes_work_orders",
                    "rma_returns",
                    "dq_quarantine",
                    "alert_silence_state",
                    "bitable_sync_map",
                },
            )
            dq_cnt = conn.execute("SELECT COUNT(*) FROM dq_quarantine").fetchone()[0]
            self.assertEqual(dq_cnt, 90)
            health = feishu_mod.fetch_dq_health(conn)
            self.assertTrue(health["rma_returns"]["degraded"])
            self.assertLess(health["rma_returns"]["validity_pct"], 95.0)
            self.assertFalse(health["mes_work_orders"]["degraded"])
            self.assertFalse(health["qms_supplier_iqc"]["degraded"])
        finally:
            conn.close()

    def test_all_10_business_sql_queries_pass(self) -> None:
        results = sql_mod.run_all_queries(self.db_path)
        self.assertEqual(len(results), 10)
        for item in results:
            self.assertIsNone(item["error"], f"{item['qid']} error: {item['error']}")
            self.assertTrue(item["ok"], f"{item['qid']} returned 0 rows")

    def test_pii_masking_covers_all_5_types_including_person_title(self) -> None:
        raw = (
            "请联系张工 13812345678 或发邮件至 ops.lead@example.com，"
            "检查机台 192.168.10.25，预估返工费用 ¥12,345.50；"
            "抄送李经理。"
        )
        cleaned, hits = run_audit.scrub_pii(raw)
        self.assertEqual(set(hits.keys()), {"PHONE", "EMAIL", "NET_ADDR", "AMOUNT", "PERSON_TITLE"})
        self.assertEqual(hits["PERSON_TITLE"], 2)
        self.assertNotIn("张工", cleaned)
        self.assertNotIn("李经理", cleaned)
        self.assertNotIn("13812345678", cleaned)
        self.assertNotIn("ops.lead@example.com", cleaned)
        self.assertNotIn("192.168.10.25", cleaned)
        self.assertNotIn("12,345.50", cleaned)
        self.assertTrue(run_audit.verify_zero_pii_leak(cleaned))
        # Verify PERSON_TITLE leak is actually detected (not skipped)
        self.assertFalse(run_audit.verify_zero_pii_leak("异常停机请找王主管处理"))

    def test_feishu_hmac_signing_and_silence_idempotency(self) -> None:
        ts = "1700000000"
        secret = "unit_test_secret"
        expected = base64.b64encode(
            hmac.new(f"{ts}\n{secret}".encode("utf-8"), msg=b"", digestmod=hashlib.sha256).digest()
        ).decode("utf-8")
        self.assertEqual(feishu_mod.sign_feishu_webhook(ts, secret), expected)

        preview = feishu_mod.run_dry_run_preview(self.db_path)
        self.assertLessEqual(preview["card_bytes"], feishu_mod.MAX_CARD_BYTES)
        self.assertEqual(len(str(preview["sample_unix_ms"])), 13)
        self.assertTrue(preview["silence_eval"]["should_send"])
        self.assertEqual(preview["silence_eval"]["reason"], "FIRST_TRIGGER")

        # Exercise silence cooldown persistence on a temporary DB connection
        conn = feishu_mod.connect_sqlite(self.db_path)
        try:
            now_utc = datetime(2027, 1, 12, 8, 0, 0, tzinfo=timezone.utc)
            first = feishu_mod.evaluate_silence_gate(
                conn, "RULE_TEST", "LINE_A02", "P1", -5.0, now_utc, dry_run=False
            )
            self.assertTrue(first["should_send"])
            second = feishu_mod.evaluate_silence_gate(
                conn, "RULE_TEST", "LINE_A02", "P1", -5.0, now_utc, dry_run=False
            )
            self.assertFalse(second["should_send"])
        finally:
            conn.close()

    def test_run_audit_dry_run_exit_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(REPO_ROOT / "run_audit.py"), "--dry-run"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
        self.assertIn("AUDIT_PIPELINE_VERIFY: ALL 4 GATES PASSED (0 ERRORS)", proc.stdout)


if __name__ == "__main__":
    unittest.main()
