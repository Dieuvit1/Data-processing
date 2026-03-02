# dag import

# see PythonOperator https://airflow.apache.org/docs/apache-airflow-providers-standard/stable/operators/python.html#howto-operator-pythonoperator

with DAG():
    ...
    # 3 tasks extraction PythonOperator qui recuperent un entier aleatoire entre 1 et 100
    # 1 tache de transformation PythonOperator qui affiche le message transformation en cours
    # 1 tache de chargement PythonOperator qui affiche le message chargement en cours
    