from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
from io import StringIO

import pandas as pd
from airflow.sdk import DAG
from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.providers.http.operators.http import HttpOperator
from airflow.providers.standard.operators.bash import BashOperator
from airflow.providers.standard.operators.python import PythonOperator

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
FACT_COLUMNS = ["event_hash", *LOG_COLUMNS, "country_code"]
IPV4_PATTERN = r"^\d{1,3}(?:\.\d{1,3}){3}$"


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


def transform_intrusion_log(ti):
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

    # Vertical filtering: remove destination_ip and keep the useful columns only.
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


def map_ip_country(ti):
    dbip_df = _records_to_df(ti.xcom_pull(task_ids="filter_ipv4"))
    log_df = _records_to_df(ti.xcom_pull(task_ids="filter_remove_col"))

    if log_df.empty:
        empty_df = pd.DataFrame(columns=FACT_COLUMNS)
        return empty_df.to_json(orient="records")

    dbip_df = dbip_df.sort_values("ip_start_int")
    log_df = log_df.sort_values("source_ip_int")

    enriched_df = pd.merge_asof(
        log_df,
        dbip_df[["ip_start_int", "ip_end_int", "country_code"]],
        left_on="source_ip_int",
        right_on="ip_start_int",
        direction="backward",
    )
    valid_match = enriched_df["ip_end_int"].notna() & (
        enriched_df["source_ip_int"] <= enriched_df["ip_end_int"]
    )
    enriched_df["country_code"] = enriched_df["country_code"].where(valid_match, "ZZ")
    enriched_df["country_code"] = enriched_df["country_code"].fillna("ZZ")
    return enriched_df[FACT_COLUMNS].to_json(orient="records")


def extract_dimensions(ti):
    enriched_df = _records_to_df(ti.xcom_pull(task_ids="map_ip_country"))
    dimensions = {
        "countries": sorted(enriched_df["country_code"].dropna().astype(str).unique().tolist()),
        "request_types": sorted(
            enriched_df["request_type"].dropna().astype(str).unique().tolist()
        ),
        "statuses": sorted(enriched_df["status"].dropna().astype(str).unique().tolist()),
        "intrusions": sorted(
            enriched_df["intrusion"].dropna().astype(str).unique().tolist()
        ),
        "scan_types": sorted(
            enriched_df["scan_type"].dropna().astype(str).unique().tolist()
        ),
    }
    return json.dumps(dimensions)


def build_dimension_sql(ti):
    dimensions = json.loads(ti.xcom_pull(task_ids="extract_dimensions"))
    sql_statements = []
    dimension_specs = [
        ("dim_country", "country_code", dimensions.get("countries", [])),
        ("dim_request_type", "request_type", dimensions.get("request_types", [])),
        ("dim_status", "status", dimensions.get("statuses", [])),
        ("dim_intrusion", "intrusion_label", dimensions.get("intrusions", [])),
        ("dim_scan_type", "scan_type", dimensions.get("scan_types", [])),
    ]

    for table_name, column_name, values in dimension_specs:
        if not values:
            continue
        values_sql = ",\n".join(f"({_sql_literal(value)})" for value in values)
        sql_statements.append(
            f"INSERT INTO {table_name} ({column_name}) VALUES\n"
            f"{values_sql}\n"
            "ON CONFLICT DO NOTHING;"
        )

    return "\n".join(sql_statements) or "SELECT 1;"


def build_fact_sql(ti):
    enriched_df = _records_to_df(ti.xcom_pull(task_ids="map_ip_country"))
    if enriched_df.empty:
        return "SELECT 1;"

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
    INSERT INTO fact_intrusion_log (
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
    dag_id="intrusion",
    start_date=dt.datetime(2026, 1, 1),
    schedule=None,
    catchup=False,
    is_paused_upon_creation=False,
    tags=["tp", "intrusion", "etl"],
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
    extract_pub_log = HttpOperator(
        task_id="extract_pub_log",
        method="GET",
        endpoint="/public_network_logs.csv",
        http_conn_id="httpdata_nginx_intrusion",
        response_filter=_response_to_text,
        log_response=False,
    )

    filter_ipv4 = PythonOperator(
        task_id="filter_ipv4",
        python_callable=transform_dbip_ipv4,
    )
    filter_remove_col = PythonOperator(
        task_id="filter_remove_col",
        python_callable=transform_intrusion_log,
    )
    map_ip_country_task = PythonOperator(
        task_id="map_ip_country",
        python_callable=map_ip_country,
    )
    extract_dimensions_task = PythonOperator(
        task_id="extract_dimensions",
        python_callable=extract_dimensions,
    )
    build_dimension_sql_task = PythonOperator(
        task_id="build_dimension_sql",
        python_callable=build_dimension_sql,
    )
    build_fact_sql_task = PythonOperator(
        task_id="build_fact_sql",
        python_callable=build_fact_sql,
    )

    create_tables = SQLExecuteQueryOperator(
        task_id="create_tables",
        conn_id="datawarehouse",
        sql="""
        CREATE TABLE IF NOT EXISTS dim_country (
            country_code TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_request_type (
            request_type TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_status (
            status TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_intrusion (
            intrusion_label TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_scan_type (
            scan_type TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS fact_intrusion_log (
            event_hash TEXT PRIMARY KEY,
            source_ip TEXT NOT NULL,
            country_code TEXT REFERENCES dim_country(country_code),
            port INTEGER,
            request_type TEXT REFERENCES dim_request_type(request_type),
            protocol TEXT,
            payload_size BIGINT,
            user_agent TEXT,
            status TEXT REFERENCES dim_status(status),
            intrusion_label TEXT REFERENCES dim_intrusion(intrusion_label),
            scan_type TEXT REFERENCES dim_scan_type(scan_type)
        );
        """,
    )

    load_dimensions = SQLExecuteQueryOperator(
        task_id="load_dimensions",
        conn_id="datawarehouse",
        sql="{{ ti.xcom_pull(task_ids='build_dimension_sql') }}",
    )
    load_fact = SQLExecuteQueryOperator(
        task_id="load_fact",
        conn_id="datawarehouse",
        sql="{{ ti.xcom_pull(task_ids='build_fact_sql') }}",
    )

    prepare_workspace >> create_tables
    prepare_workspace >> [extract_dbip, extract_pub_log]
    extract_dbip >> filter_ipv4
    extract_pub_log >> filter_remove_col
    [filter_ipv4, filter_remove_col] >> map_ip_country_task
    map_ip_country_task >> [extract_dimensions_task, build_fact_sql_task]
    extract_dimensions_task >> build_dimension_sql_task
    [create_tables, build_dimension_sql_task] >> load_dimensions
    [create_tables, build_fact_sql_task, load_dimensions] >> load_fact
