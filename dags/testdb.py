from airflow.sdk import DAG
from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator


with DAG(dag_id='testdb'):
    SQLExecuteQueryOperator(
        task_id='display_system_tables',
        conn_id='testdb',
        sql='SELECT tablename FROM pg_tables')