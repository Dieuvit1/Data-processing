from airflow.sdk import DAG
from airflow.providers.standard.operators.empty import EmptyOperator

with DAG(dag_id='intrusion'):
    extract_dbip = EmptyOperator(task_id='extract_dbip')
    extract_pub_log = EmptyOperator(task_id='extract_oub_log')
    filter_ipv4 = EmptyOperator(task_id='filter_ipv4')
    convert_into_ipv4 = EmptyOperator(task_id='convert_into_ipv4')
    filter_remove_col = EmptyOperator(task_id='filter_remove_col')
    convert_into_ipv4_pub = EmptyOperator(task_id='convert_into_ipv4_pub')
    map_ip_country = EmptyOperator(task_id='map_ip_country')
    load = EmptyOperator(task_id='load')
    
    extract_dbip >> filter_ipv4 >> convert_into_ipv4
    extract_pub_log >> filter_remove_col >> convert_into_ipv4_pub
    [convert_into_ipv4, convert_into_ipv4_pub] >> map_ip_country >> load