# Como ejecutar el código

1. Crear venv(en VS Code con Windows + Shift + P)
2. Ejecutar en la terminal de VSCODE: pip install -r requirements.txt
3. Ejecutar en la misma terminal flask db init
4. Ejecutar en la terminal flask db migrate
5. Ejecutar flask db upgrade
6. Ejecutar flask run

# Consideraciones

Para poder inicializar el programa de una forma más rápida, se decidió hardcodear en el código las claves PIN de las CAs.**Somos conscientes de que no es una buena práctica y que no se debe hacer así en despkiegue** Se realizó para simplificar el arranque del programa.

Las pruebas se han realizado a través de la interfaz del programa y modificando los datos de forma manual en DB Browser SQLite. En consecuencia, no se ha adjuntado ningún script de ejecución de pruebas.