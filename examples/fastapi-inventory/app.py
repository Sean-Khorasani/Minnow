#!/usr/bin/env python3
"""FastAPI + SQLite inventory API for the Minnow sample.

Real database app: SQLite schema with foreign keys, transactional stock
adjustments recorded in an audit table, Pydantic validation and REST CRUD.
The C webserver is the front door (:8086) and proxies /api to this service
(127.0.0.1:4002). Run with:

    uvicorn app:app --app-dir examples/fastapi-inventory --host 127.0.0.1 --port 4002
"""
from __future__ import annotations

import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Iterator

from fastapi import Depends, FastAPI, HTTPException, Query, Response, status
from pydantic import BaseModel, Field, field_validator

HERE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("INVENTORY_DB", HERE / "data" / "inventory.db"))
SKU_RE = re.compile(r"^[A-Z0-9][A-Z0-9._-]{1,31}$")

app = FastAPI(
    title="Parts Bin API",
    version="1.0.0",
    description="SQLite-backed electronics inventory demo for Minnow.",
)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Sync FastAPI endpoints and their dependencies may run on different
    # threadpool threads; every request owns its connection, so cross-thread
    # use is safe.
    conn = sqlite3.connect(DB_PATH, timeout=5, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sku           TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    category      TEXT NOT NULL,
    quantity      INTEGER NOT NULL DEFAULT 0 CHECK(quantity >= 0),
    reorder_level INTEGER NOT NULL DEFAULT 5 CHECK(reorder_level >= 0),
    unit_price    REAL NOT NULL DEFAULT 0 CHECK(unit_price >= 0),
    updated_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS movements (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id     INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    delta       INTEGER NOT NULL,
    reason      TEXT NOT NULL,
    stock_after INTEGER NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_movements_item ON movements(item_id, id DESC);
"""

SEED_ITEMS = [
    ("RPI5-8G", "Raspberry Pi 5 (8 GB)", "Boards", 14, 6, 79.00),
    ("ESP32-S3", "ESP32-S3 DevKitC-1", "Boards", 3, 10, 12.50),
    ("BME280", "BME280 Environmental Sensor", "Sensors", 42, 15, 6.75),
    ("VL53L0X", "VL53L0X Time-of-Flight Sensor", "Sensors", 9, 12, 8.90),
    ("USB-C-1M", "USB-C 100 W Braided Cable 1 m", "Cables", 75, 25, 4.25),
    ("QWIIC-50", "Qwiic Bus Cable 50 mm", "Cables", 4, 20, 1.60),
    ("PSU-5V3A", "5 V 3 A USB-C Power Supply", "Power", 21, 8, 9.95),
    ("LIPO-2000", "LiPo Battery 2000 mAh", "Power", 11, 10, 11.00),
    ("ENC-AL-100", "Extruded Aluminium Enclosure", "Enclosures", 17, 5, 14.50),
    ("DIN-RAIL", "DIN Rail Mounting Bracket", "Enclosures", 2, 8, 3.20),
]


def init_db() -> None:
    with connect() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(SCHEMA)
        if db.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
            stamp = utcnow()
            for sku, name, category, qty, reorder, price in SEED_ITEMS:
                cur = db.execute(
                    "INSERT INTO items (sku, name, category, quantity, reorder_level,"
                    " unit_price, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (sku, name, category, qty, reorder, price, stamp),
                )
                db.execute(
                    "INSERT INTO movements (item_id, delta, reason, stock_after, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (cur.lastrowid, qty, "initial stock", qty, stamp),
                )


def get_db() -> Iterator[sqlite3.Connection]:
    db = connect()
    try:
        yield db
    finally:
        db.close()


Db = Annotated[sqlite3.Connection, Depends(get_db)]


# ---------- schemas -------------------------------------------------------


class ItemBase(BaseModel):
    sku: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=1, max_length=80)
    category: str = Field(min_length=1, max_length=40)
    reorder_level: int = Field(default=5, ge=0, le=1_000_000)
    unit_price: float = Field(default=0, ge=0, le=10_000_000)

    @field_validator("sku", mode="before")
    @classmethod
    def clean_sku(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.strip().upper()
            if not SKU_RE.match(value):
                raise ValueError("SKU must be 2-32 chars: A-Z, 0-9, dot, underscore or dash")
        return value

    @field_validator("name", "category", mode="before")
    @classmethod
    def trim_text(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class ItemCreate(ItemBase):
    quantity: int = Field(default=0, ge=0, le=1_000_000)


class ItemUpdate(BaseModel):
    sku: str | None = Field(default=None, min_length=2, max_length=32)
    name: str | None = Field(default=None, min_length=1, max_length=80)
    category: str | None = Field(default=None, min_length=1, max_length=40)
    quantity: int | None = Field(default=None, ge=0, le=1_000_000)
    reorder_level: int | None = Field(default=None, ge=0, le=1_000_000)
    unit_price: float | None = Field(default=None, ge=0, le=10_000_000)

    @field_validator("sku", mode="before")
    @classmethod
    def clean_sku(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.strip().upper()
            if not SKU_RE.match(value):
                raise ValueError("SKU must be 2-32 chars: A-Z, 0-9, dot, underscore or dash")
        return value

    @field_validator("name", "category", mode="before")
    @classmethod
    def trim_text(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class Adjustment(BaseModel):
    delta: int = Field(ge=-100_000, le=100_000)
    reason: str = Field(default="manual adjustment", max_length=80)

    @field_validator("delta")
    @classmethod
    def nonzero(cls, value: int) -> int:
        if value == 0:
            raise ValueError("delta must not be zero")
        return value

    @field_validator("reason", mode="before")
    @classmethod
    def clean_reason(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.strip()
            return value or "manual adjustment"
        return value


# ---------- helpers -------------------------------------------------------


def item_json(row: sqlite3.Row) -> dict:
    item = dict(row)
    item["low_stock"] = item["quantity"] <= item["reorder_level"]
    item["unit_price"] = round(float(item["unit_price"]), 2)
    item["inventory_value"] = round(item["quantity"] * item["unit_price"], 2)
    return item


def get_item_or_404(db: sqlite3.Connection, item_id: int) -> sqlite3.Row:
    row = db.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Item {item_id} not found")
    return row


# ---------- routes --------------------------------------------------------


@app.on_event("startup")
def startup() -> None:
    init_db()


@app.get("/api/health")
def health(db: Db) -> dict:
    count = db.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    return {"status": "ok", "engine": "fastapi", "db": "sqlite", "items": count, "time": utcnow()}


@app.get("/api/items")
def list_items(
    db: Db,
    q: str | None = Query(default=None, max_length=80),
    category: str | None = Query(default=None, max_length=40),
    low_stock: bool = Query(default=False),
) -> dict:
    clauses: list[str] = []
    params: list[object] = []
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(name LIKE ? COLLATE NOCASE OR sku LIKE ? COLLATE NOCASE OR category LIKE ? COLLATE NOCASE)")
        params.extend([like, like, like])
    if category and category.strip():
        clauses.append("category = ? COLLATE NOCASE")
        params.append(category.strip())
    if low_stock:
        clauses.append("quantity <= reorder_level")
    sql = "SELECT * FROM items"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY (quantity <= reorder_level) DESC, name COLLATE NOCASE"
    rows = db.execute(sql, params).fetchall()
    return {"items": [item_json(r) for r in rows], "total": len(rows)}


@app.get("/api/stats")
def stats(db: Db) -> dict:
    rows = db.execute("SELECT * FROM items").fetchall()
    total_items = len(rows)
    total_units = sum(int(r["quantity"]) for r in rows)
    inventory_value = round(sum(r["quantity"] * r["unit_price"] for r in rows), 2)
    low_stock_count = sum(1 for r in rows if r["quantity"] <= r["reorder_level"])
    out_of_stock = sum(1 for r in rows if r["quantity"] == 0)
    categories = [
        {
            "category": r["category"],
            "items": int(r["items"]),
            "units": int(r["units"]),
            "value": round(float(r["value"]), 2),
        }
        for r in db.execute(
            "SELECT category, COUNT(*) AS items, COALESCE(SUM(quantity), 0) AS units,"
            " COALESCE(SUM(quantity * unit_price), 0) AS value"
            " FROM items GROUP BY category ORDER BY value DESC, category COLLATE NOCASE"
        ).fetchall()
    ]
    return {
        "total_items": total_items,
        "total_units": total_units,
        "inventory_value": inventory_value,
        "low_stock_count": low_stock_count,
        "out_of_stock": out_of_stock,
        "categories": categories,
        "generated_at": utcnow(),
    }


@app.get("/api/movements")
def movements(db: Db, limit: int = Query(default=12, ge=1, le=100)) -> dict:
    rows = db.execute(
        "SELECT m.id, m.item_id, m.delta, m.reason, m.stock_after, m.created_at,"
        " i.name AS item_name, i.sku AS sku"
        " FROM movements m JOIN items i ON i.id = m.item_id"
        " ORDER BY m.id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {"movements": [dict(r) for r in rows]}


@app.post("/api/items", status_code=status.HTTP_201_CREATED)
def create_item(payload: ItemCreate, db: Db) -> dict:
    stamp = utcnow()
    try:
        with db:
            cur = db.execute(
                "INSERT INTO items (sku, name, category, quantity, reorder_level,"
                " unit_price, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    payload.sku,
                    payload.name,
                    payload.category,
                    payload.quantity,
                    payload.reorder_level,
                    payload.unit_price,
                    stamp,
                ),
            )
            item_id = int(cur.lastrowid)
            if payload.quantity:
                db.execute(
                    "INSERT INTO movements (item_id, delta, reason, stock_after, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (item_id, payload.quantity, "initial stock", payload.quantity, stamp),
                )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail=f"SKU {payload.sku} already exists") from exc
    return item_json(get_item_or_404(db, item_id))


@app.put("/api/items/{item_id}")
def update_item(item_id: int, payload: ItemUpdate, db: Db) -> dict:
    existing = get_item_or_404(db, item_id)
    fields = payload.model_dump(exclude_unset=True)
    if not fields:
        return item_json(existing)
    new_quantity = fields.pop("quantity", None)
    stamp = utcnow()
    sets: list[str] = []
    params: list[object] = []
    for key in ("sku", "name", "category", "reorder_level", "unit_price"):
        if key in fields and fields[key] is not None:
            sets.append(f"{key} = ?")
            params.append(fields[key])
    if new_quantity is not None:
        sets.append("quantity = ?")
        params.append(new_quantity)
    sets.append("updated_at = ?")
    params.append(stamp)
    params.append(item_id)
    try:
        with db:
            db.execute(f"UPDATE items SET {', '.join(sets)} WHERE id = ?", params)
            if new_quantity is not None and new_quantity != existing["quantity"]:
                db.execute(
                    "INSERT INTO movements (item_id, delta, reason, stock_after, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (
                        item_id,
                        new_quantity - existing["quantity"],
                        "manual edit",
                        new_quantity,
                        stamp,
                    ),
                )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail=f"SKU {fields.get('sku')} already exists") from exc
    return item_json(get_item_or_404(db, item_id))


@app.post("/api/items/{item_id}/adjust")
def adjust_stock(item_id: int, payload: Adjustment, db: Db) -> dict:
    stamp = utcnow()
    try:
        db.execute("BEGIN IMMEDIATE")
        row = get_item_or_404(db, item_id)
        after = int(row["quantity"]) + payload.delta
        if after < 0:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Only {row['quantity']} in stock; cannot remove {-payload.delta}",
            )
        db.execute(
            "UPDATE items SET quantity = ?, updated_at = ? WHERE id = ?",
            (after, stamp, item_id),
        )
        db.execute(
            "INSERT INTO movements (item_id, delta, reason, stock_after, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (item_id, payload.delta, payload.reason, after, stamp),
        )
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise
    return item_json(get_item_or_404(db, item_id))


@app.delete("/api/items/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_item(item_id: int, db: Db) -> Response:
    with db:
        cur = db.execute("DELETE FROM items WHERE id = ?", (item_id,))
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail=f"Item {item_id} not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
