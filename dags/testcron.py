from airflow.sdk import DAG
from airflow.providers.standard.operators.empty import EmptyOperator
import datetime

# Cron ?
# * * * * * ?

with DAG(
        dag_id='test_schedule_cron',
        schedule='0 * * * *',
        start_date=datetime.datetime(2026, 3, 1),
        is_paused_upon_creation=False,
        catchup=True):
    t = EmptyOperator(task_id='t1')
    
with DAG(
        dag_id='test_schedule_timedelta',
        schedule=datetime.timedelta(seconds=10),
        start_date=datetime.datetime(2026,3,1),
        is_paused_upon_creation=False,
        catchup=False
):
    EmptyOperator(task_id='t1')