from airflow.sdk import DAG
from airflow.providers.standard.operators.empty import EmptyOperator

with DAG(dag_id='emptytask'):
    transform = EmptyOperator(task_id='transform')
    load = EmptyOperator(task_id='load')
    extract_csv_1 = EmptyOperator(task_id='extract_csv_1')
    extract_csv_2 = EmptyOperator(task_id='extract_csv_2')
    
    [extract_csv_1, extract_csv_2] >> transform >> load

with DAG(dag_id='emptytask2'):
    transform = EmptyOperator(task_id='transform')
    load = EmptyOperator(task_id='load')
    extract = EmptyOperator(task_id='extract')
    
    extract.set_downstream(transform)
    load.set_upstream(transform)
    
#    extract >> transform >> load
