#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
10 条工业严格口径 SQL 逐条验真脚本
- 自动开启 SQLite WAL / foreign_keys / busy_timeout
- 解析 sql/10_business_sql.sql 中的 [Q01]..[Q10]
- 全部执行通过且每条至少命中 1 行业务结果才返回 0
"""

from __future__ import annotations

import pathlib
import re
import sqlite3
import sys
import time
from typing import Any, Dict, List, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DB_PATH = REPO_ROOT / "data" / "ops_demo1.db"
SQL_PATH = REPO_ROOT / "sql" / "10_business_sql.sql"


def split_queries(sql_text: str) -> List[Tuple[str, str, str]]:
    pattern = re.compile(r"^--\s*\[(Q\d{2})\]\s*(.+)$", re.MULTILINE)
    matches = list(pattern.finditer(sql_text))
    queries: List[Tuple[str, str, str]] = []
    for idx, m in enumerate(matches):
        qid = m.group(1)
        title = m.group(2).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(sql_text)
        stmt = sql_text[start:end].strip()
        queries.append((qid, title, stmt))
    return queries


def run_all_queries(db_path: pathlib.Path = DB_PATH, sql_path: pathlib.Path = SQL_PATH) -> List[Dict[str, Any]]:
    """供脚本与 run_audit.py 复用的核心验真函数。"""
    if sqlite3.sqlite_version_info < (3, 37, 0):
        raise RuntimeError(f"需要 SQLite >= 3.37.0（支持 STRICT 表），当前版本: {sqlite3.sqlite_version}")
    queries = split_queries(sql_path.read_text(encoding="utf-8"))
    if len(queries) != 10:
        raise RuntimeError(f"期望 10 条 SQL，实际解析到 {len(queries)} 条")

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    results: List[Dict[str, Any]] = []
    try:
        for qid, title, stmt in queries:
            t0 = time.perf_counter()
            try:
                cur = conn.execute(stmt)
                rows = cur.fetchall()
                cols = [d[0] for d in cur.description] if cur.description else []
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                results.append({
                    "qid": qid,
                    "title": title,
                    "ok": len(rows) > 0,
                    "row_count": len(rows),
                    "elapsed_ms": elapsed_ms,
                    "cols": cols,
                    "rows": rows,
                    "error": None,
                })
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                results.append({
                    "qid": qid,
                    "title": title,
                    "ok": False,
                    "row_count": 0,
                    "elapsed_ms": elapsed_ms,
                    "cols": [],
                    "rows": [],
                    "error": str(exc),
                })
    finally:
        conn.close()
    return results


def main() -> int:
    if not DB_PATH.exists():
        print("ERROR: 数据库不存在，请先运行 python -X utf8 -m src.generate_data 生成 data/ops_demo1.db")
        return 1

    results = run_all_queries()
    passed = 0
    for item in results:
        if item["error"]:
            print(f"[ERROR] {item['qid']} {item['title']} -> {item['error']}")
            continue
        if not item["ok"]:
            print(f"[FAIL] {item['qid']} {item['title']} -> 0 行命中 ({item['elapsed_ms']:.2f}ms)")
            continue
        passed += 1
        print(f"[PASS] {item['qid']} {item['title']} -> {item['row_count']} 行 ({item['elapsed_ms']:.2f}ms)")
        print(f"       cols={item['cols']}")
        for sample in item["rows"][:2]:
            print(f"       sample={sample}")

    print(f"\nSQL_VERIFY_SUMMARY: {passed}/10 PASS (SQLite {sqlite3.sqlite_version})")
    return 0 if passed == 10 else 1


if __name__ == "__main__":
    sys.exit(main())
