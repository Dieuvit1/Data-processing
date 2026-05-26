from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
from io import StringIO
from pathlib import Path

import pandas as pd
from airflow.sdk import Asset, DAG
from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.providers.http.operators.http import HttpOperator
from airflow.providers.standard.operators.bash import BashOperator
from airflow.providers.standard.operators.python import PythonOperator

WORKDIR = Path("/opt/airflow/tmp/intrusion")
LATEST_LOGS_PATH = WORKDIR / "latest_intrusion_logs.json"
LATEST_IPS_PATH = WORKDIR / "latest_intrusion_source_ips.json"
COUNTRY_INVENTORY_PATH = WORKDIR / "ip_country_inventory.json"

DBIP_COLUMNS = ["ip_start_range", "ip_end_range", "country_code"]
LOG_COLUMNS = [
    "source_ip",
    "port",
    "request_type",
    "protocol",
    "payload_size",
    "user_agent",
    "status",
    "intrusion",
    "scan_type",
]
IPV4_PATTERN = r"^\d{1,3}(?:\.\d{1,3}){3}$"

intrusion_ip_dataset = Asset("x-dpre854://intrusion/source-ip-inventory")
intrusion_country_dataset = Asset("x-dpre854://intrusion/ip-country-inventory")


def _response_to_text(response):
    return response.text


def _ensure_text(payload):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, (list, tuple)):
        return "\n".join(str(item) for item in payload)
    return str(payload)


def _records_to_df(payload):
    text = _ensure_text(payload)
    if not text:
        return pd.DataFrame()
    return pd.read_json(StringIO(text), orient="records")


def _load_json_file(path: Path):
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json_file(path: Path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _normalize_column_name(column_name):
    return str(column_name).strip().lower().replace(" ", "_")


def _ipv4_to_int(ip_value):
    try:
        ip_obj = ipaddress.ip_address(str(ip_value).strip())
    except ValueError:
        return None
    if ip_obj.version != 4:
        return None
    return int(ip_obj)


def _build_event_hash(row):
    fingerprint = "|".join("" if pd.isna(value) else str(value) for value in row)
    return hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()


def _sql_literal(value):
    if value is None or pd.isna(value):
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else str(value)
    return "'" + str(value).replace("'", "''") + "'"


def normalize_intrusion_log(ti):
    raw_csv = _ensure_text(ti.xcom_pull(task_ids="extract_pub_log"))
    df = pd.read_csv(StringIO(raw_csv))
    df.columns = [_normalize_column_name(column_name) for column_name in df.columns]

    rename_map = {
        "sourceip": "source_ip",
        "source_ip": "source_ip",
        "destinationip": "destination_ip",
        "destination_ip": "destination_ip",
        "requesttype": "request_type",
        "request_type": "request_type",
        "payloadsize": "payload_size",
        "payload_size": "payload_size",
        "useragent": "user_agent",
        "user_agent": "user_agent",
        "scantype": "scan_type",
        "scan_type": "scan_type",
    }
    df = df.rename(columns=rename_map)

    for column in LOG_COLUMNS:
        if column not in df.columns:
            df[column] = None

    df = df[LOG_COLUMNS].copy()
    df["source_ip"] = df["source_ip"].astype(str).str.strip()
    df["source_ip_int"] = df["source_ip"].map(_ipv4_to_int)
    df = df.dropna(subset=["source_ip_int"]).copy()
    df["source_ip_int"] = df["source_ip_int"].astype("int64")
    df["port"] = pd.to_numeric(df["port"], errors="coerce").astype("Int64")
    df["payload_size"] = pd.to_numeric(df["payload_size"], errors="coerce").astype("Int64")

    for column in ["request_type", "protocol", "user_agent", "status", "intrusion", "scan_type"]:
        df[column] = df[column].where(df[column].notna(), None)

    df["event_hash"] = df[
        [
            "source_ip",
            "port",
            "request_type",
            "protocol",
            "payload_size",
            "user_agent",
            "status",
            "intrusion",
            "scan_type",
        ]
    ].apply(_build_event_hash, axis=1)
    return df[["event_hash", *LOG_COLUMNS, "source_ip_int"]].to_json(orient="records")


def persist_intrusion_log_snapshot(ti):
    events_df = _records_to_df(ti.xcom_pull(task_ids="normalize_intrusion_log"))
    payload = events_df.to_dict(orient="records")
    _write_json_file(LATEST_LOGS_PATH, payload)
    return str(LATEST_LOGS_PATH)


def extract_source_ip_inventory(ti):
    events_df = _records_to_df(ti.xcom_pull(task_ids="normalize_intrusion_log"))
    if events_df.empty:
        payload = []
    else:
        payload = (
            events_df[["source_ip", "source_ip_int"]]
            .drop_duplicates()
            .sort_values("source_ip_int")
            .to_dict(orient="records")
        )
    _write_json_file(LATEST_IPS_PATH, payload)
    return {"path": str(LATEST_IPS_PATH), "count": len(payload)}


def transform_dbip_ipv4(ti):
    raw_csv = _ensure_text(ti.xcom_pull(task_ids="extract_dbip"))
    df = pd.read_csv(
        StringIO(raw_csv),
        names=DBIP_COLUMNS,
        header=None,
    )
    if not df.empty and df.iloc[0]["ip_start_range"] == "ip_start_range":
        df = df.iloc[1:].copy()

    mask = df["ip_start_range"].astype(str).str.fullmatch(IPV4_PATTERN) & df[
        "ip_end_range"
    ].astype(str).str.fullmatch(IPV4_PATTERN)
    df = df.loc[mask, DBIP_COLUMNS].copy()
    df["ip_start_int"] = df["ip_start_range"].map(_ipv4_to_int)
    df["ip_end_int"] = df["ip_end_range"].map(_ipv4_to_int)
    df["country_code"] = df["country_code"].astype(str).str.strip().str.upper()
    df = df.dropna(subset=["ip_start_int", "ip_end_int", "country_code"])
    df = df[df["ip_start_int"] <= df["ip_end_int"]].copy()
    df["ip_start_int"] = df["ip_start_int"].astype("int64")
    df["ip_end_int"] = df["ip_end_int"].astype("int64")
    return df.sort_values("ip_start_int").to_json(orient="records")


def refresh_country_inventory(ti):
    dbip_df = _records_to_df(ti.xcom_pull(task_ids="filter_dbip_ipv4"))
    ip_inventory = pd.DataFrame(_load_json_file(LATEST_IPS_PATH))
    existing_inventory = pd.DataFrame(_load_json_file(COUNTRY_INVENTORY_PATH))

    if ip_inventory.empty:
        _write_json_file(COUNTRY_INVENTORY_PATH, [])
        return {"path": str(COUNTRY_INVENTORY_PATH), "new_ips": 0, "total_ips": 0}

    if not existing_inventory.empty:
        merged_df = ip_inventory.merge(
            existing_inventory[["source_ip"]],
            on="source_ip",
            how="left",
            indicator=True,
        )
        missing_ips_df = ip_inventory.loc[merged_df["_merge"] == "left_only"].copy()
    else:
        missing_ips_df = ip_inventory.copy()

    if not missing_ips_df.empty:
        missing_ips_df = missing_ips_df.sort_values("source_ip_int")
        dbip_df = dbip_df.sort_values("ip_start_int")
        country_match_df = pd.merge_asof(
            missing_ips_df,
            dbip_df[["ip_start_int", "ip_end_int", "country_code"]],
            left_on="source_ip_int",
            right_on="ip_start_int",
            direction="backward",
        )
        valid_match = country_match_df["ip_end_int"].notna() & (
            country_match_df["source_ip_int"] <= country_match_df["ip_end_int"]
        )
        country_match_df["country_code"] = country_match_df["country_code"].where(
            valid_match, "ZZ"
        )
        country_match_df["country_code"] = country_match_df["country_code"].fillna("ZZ")
        country_match_df = country_match_df[
            ["source_ip", "source_ip_int", "country_code"]
        ].copy()
    else:
        country_match_df = pd.DataFrame(columns=["source_ip", "source_ip_int", "country_code"])

    full_inventory_df = pd.concat([existing_inventory, country_match_df], ignore_index=True)
    if not full_inventory_df.empty:
        full_inventory_df = (
            full_inventory_df.drop_duplicates(subset=["source_ip"], keep="first")
            .sort_values("source_ip_int")
            .reset_index(drop=True)
        )

    _write_json_file(COUNTRY_INVENTORY_PATH, full_inventory_df.to_dict(orient="records"))
    return {
        "path": str(COUNTRY_INVENTORY_PATH),
        "new_ips": len(country_match_df),
        "total_ips": len(full_inventory_df),
    }


def build_inventory_sql():
    inventory_df = pd.DataFrame(_load_json_file(COUNTRY_INVENTORY_PATH))
    if inventory_df.empty:
        return "SELECT 1;"

    values_sql = ",\n".join(
        "("
        + ", ".join(
            [
                _sql_literal(row["source_ip"]),
                _sql_literal(row["source_ip_int"]),
                _sql_literal(row["country_code"]),
            ]
        )
        + ")"
        for _, row in inventory_df.iterrows()
    )

    return f"""
    INSERT INTO ip_country_inventory (
        source_ip,
        source_ip_int,
        country_code
    ) VALUES
    {values_sql}
    ON CONFLICT (source_ip) DO UPDATE
    SET
        source_ip_int = EXCLUDED.source_ip_int,
        country_code = EXCLUDED.country_code;
    """


def build_fact_sql():
    logs_df = pd.DataFrame(_load_json_file(LATEST_LOGS_PATH))
    inventory_df = pd.DataFrame(_load_json_file(COUNTRY_INVENTORY_PATH))

    if logs_df.empty or inventory_df.empty:
        return "SELECT 1;"

    enriched_df = logs_df.merge(
        inventory_df[["source_ip", "country_code"]],
        on="source_ip",
        how="left",
    )
    enriched_df["country_code"] = enriched_df["country_code"].fillna("ZZ")

    values_sql = ",\n".join(
        "("
        + ", ".join(
            [
                _sql_literal(row["event_hash"]),
                _sql_literal(row["source_ip"]),
                _sql_literal(row["country_code"]),
                _sql_literal(row["port"]),
                _sql_literal(row["request_type"]),
                _sql_literal(row["protocol"]),
                _sql_literal(row["payload_size"]),
                _sql_literal(row["user_agent"]),
                _sql_literal(row["status"]),
                _sql_literal(row["intrusion"]),
                _sql_literal(row["scan_type"]),
            ]
        )
        + ")"
        for _, row in enriched_df.iterrows()
    )

    return f"""
    INSERT INTO fact_intrusion_log_v2 (
        event_hash,
        source_ip,
        country_code,
        port,
        request_type,
        protocol,
        payload_size,
        user_agent,
        status,
        intrusion_label,
        scan_type
    ) VALUES
    {values_sql}
    ON CONFLICT (event_hash) DO NOTHING;
    """


with DAG(
    dag_id="dag_intrusion_log",
    start_date=dt.datetime(2026, 1, 1),
    schedule=None,
    catchup=False,
    is_paused_upon_creation=False,
    tags=["tp", "intrusion", "dataset"],
):
    prepare_workspace = BashOperator(
        task_id="prepare_workspace",
        bash_command="mkdir -p /opt/airflow/tmp/intrusion",
    )
    extract_pub_log = HttpOperator(
        task_id="extract_pub_log",
        method="GET",
        endpoint="/public_network_logs.csv",
        http_conn_id="httpdata_nginx_intrusion",
        response_filter=_response_to_text,
        log_response=False,
    )
    normalize_log_task = PythonOperator(
        task_id="normalize_intrusion_log",
        python_callable=normalize_intrusion_log,
    )
    persist_log_snapshot = PythonOperator(
        task_id="persist_intrusion_log_snapshot",
        python_callable=persist_intrusion_log_snapshot,
    )
    extract_ip_inventory = PythonOperator(
        task_id="extract_source_ip_inventory",
        python_callable=extract_source_ip_inventory,
        outlets=[intrusion_ip_dataset],
    )

    prepare_workspace >> extract_pub_log >> normalize_log_task
    normalize_log_task >> [persist_log_snapshot, extract_ip_inventory]


with DAG(
    dag_id="dag_intrusion_pays",
    start_date=dt.datetime(2026, 1, 1),
    schedule=intrusion_ip_dataset,
    catchup=False,
    is_paused_upon_creation=False,
    tags=["tp", "intrusion", "dataset"],
):
    prepare_workspace = BashOperator(
        task_id="prepare_workspace",
        bash_command="mkdir -p /opt/airflow/tmp/intrusion",
    )
    extract_dbip = HttpOperator(
        task_id="extract_dbip",
        method="GET",
        endpoint="/dbip-country-lite-2026-01.csv",
        http_conn_id="httpdata_apache_intrusion",
        response_filter=_response_to_text,
        log_response=False,
    )
    filter_dbip_ipv4 = PythonOperator(
        task_id="filter_dbip_ipv4",
        python_callable=transform_dbip_ipv4,
    )
    refresh_country_inventory_task = PythonOperator(
        task_id="refresh_country_inventory",
        python_callable=refresh_country_inventory,
        outlets=[intrusion_country_dataset],
    )

    prepare_workspace >> extract_dbip >> filter_dbip_ipv4 >> refresh_country_inventory_task


with DAG(
    dag_id="dag_intrusion_db",
    start_date=dt.datetime(2026, 1, 1),
    schedule=intrusion_country_dataset,
    catchup=False,
    is_paused_upon_creation=False,
    tags=["tp", "intrusion", "dataset"],
):
    prepare_workspace = BashOperator(
        task_id="prepare_workspace",
        bash_command="mkdir -p /opt/airflow/tmp/intrusion",
    )
    create_tables = SQLExecuteQueryOperator(
        task_id="create_tables",
        conn_id="datawarehouse",
        sql="""
        CREATE TABLE IF NOT EXISTS ip_country_inventory (
            source_ip TEXT PRIMARY KEY,
            source_ip_int BIGINT NOT NULL,
            country_code TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS fact_intrusion_log_v2 (
            event_hash TEXT PRIMARY KEY,
            source_ip TEXT NOT NULL,
            country_code TEXT NOT NULL,
            port INTEGER,
            request_type TEXT,
            protocol TEXT,
            payload_size BIGINT,
            user_agent TEXT,
            status TEXT,
            intrusion_label TEXT,
            scan_type TEXT
        );
        """,
    )
    build_inventory_sql_task = PythonOperator(
        task_id="build_inventory_sql",
        python_callable=build_inventory_sql,
    )
    load_inventory = SQLExecuteQueryOperator(
        task_id="load_inventory",
        conn_id="datawarehouse",
        sql="{{ ti.xcom_pull(task_ids='build_inventory_sql') }}",
    )
    build_fact_sql_task = PythonOperator(
        task_id="build_fact_sql",
        python_callable=build_fact_sql,
    )
    load_fact = SQLExecuteQueryOperator(
        task_id="load_fact",
        conn_id="datawarehouse",
        sql="{{ ti.xcom_pull(task_ids='build_fact_sql') }}",
    )

    prepare_workspace >> create_tables
    prepare_workspace >> build_inventory_sql_task
    prepare_workspace >> build_fact_sql_task
    [create_tables, build_inventory_sql_task] >> load_inventory
    [create_tables, build_fact_sql_task, load_inventory] >> load_fact
