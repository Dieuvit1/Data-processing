# dag import
from airflow.sdk import DAG
from airflow.providers.standard.operators.python import PythonOperator
from airflow.providers.http.operators.http import HttpOperator
from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
import random
import datetime

# see PythonOperator https://airflow.apache.org/docs/apache-airflow-providers-standard/stable/operators/python.html#howto-operator-pythonoperator

def extract_random_num(ti):
    random.seed(100)
    result = random.randint(1, 100)
    print(result)
    ti.xcom_push(key='random_num', value=result)
    return result

def transform_data_sum(ti):
    # get xcom data from ext1
    # get xcom data from ext2
    # get xcom data from ext3
    random_num_array = ti.xcom_pull(key='return_value', task_ids=[f'extract_rnd_{i}' for i in range(1, 4)])
    # sum data from 3 tasks
    result = sum(map(int, random_num_array))
    # save/push result to xcom space
    ti.xcom_push(key='random_sum', value=result)
    print(f'transformation en cours: {result}')

def extract_first_field(response):
    return response.text.split(',')[0]

def extract_second_field(response):
    return response.text.split(',')[1]
    

with DAG(dag_id='httpetlpython', schedule=datetime.timedelta(seconds=30)):
    # 3 tasks extraction PythonOperator qui recuperent un entier aleatoire entre 1 et 100
    ext1 = HttpOperator(task_id='extract_rnd_1',
                        http_conn_id='httpdatanumbers',
                        endpoint='/numbers.csv',
                        method='GET',
                        response_filter=extract_first_field,
                        log_response=True)
    # HttpOperator to get the second field
    ext2 = HttpOperator(task_id='extract_rnd_2',
                        http_conn_id='httpdatanumbers',
                        endpoint='/numbers.csv',
                        method='GET',
                        response_filter=extract_second_field,
                        log_response=True)
    ext3 = PythonOperator(task_id='extract_rnd_3', python_callable=extract_random_num)
    # 1 tache de transformation PythonOperator qui affiche le message transformation en cours
    # sum 3 values from ext[1,2,3] and store in xcom key result_sum
    transform = PythonOperator(task_id='transformation', python_callable=transform_data_sum)
    # 1 tache de chargement PythonOperator qui affiche le message chargement en cours
    # display the result_sum
    load_create_table = SQLExecuteQueryOperator(
        task_id='load_create_table',
        conn_id='datawarehouse',
        sql="""
            CREATE TABLE IF NOT EXISTS result_sum(value INT);
        """
    )
    load_insert_data = SQLExecuteQueryOperator(
        task_id='load_insert_data',
        conn_id='datawarehouse',
        sql="""
            INSERT INTO result_sum(value) VALUES ({{ task_instance.xcom_pull(key='random_sum', task_ids='transformation') }});
        """
    )    
    [ext1, ext2, ext3] >> transform >> load_create_table >> load_insert_data
    
    