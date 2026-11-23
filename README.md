# Como ejecutar el código

1. Ejecutar en la terminal de VSCODE: pip install -r requirements.txt
2. Ejecutar en la misma terminal flask db init
3. Ejecutar en la terminal flask db migrate
4. Ejecutar en la terminal generar_urna.py -> python generar_urna.py
 - Para el generar urna se pedirá una contraseña que se utiliza para cifrar la clave de la urna. Se debe introducir dos veces
 5. Iniciar la web ejecutando en la terminal flask run y acceder en el buscador a la dirección indicada.
 6. Crear un usuario
 7. Ejecutar Control C y ejecutar lo siguiente en la terminal de VSCode. Esto se hace para poder establecer a un usuario como administrador y que por lo tanto, pueda hacer el reccuento de votos.
 ```python
    flask shell
    from app import db
    import sqlalchemy as sa
    u = db.session.scalar(sa.select(Usuario).where(Usuario.username == "usuario_creado"))
    u.es_admin = True
    db.session.commit()
    exit()
```
8. Volver a iniciar la aplicación y proceder a realizar votos
 6. Cuando se quiera cerrar una votación hay que iniciar sesión con la contraseña de administrador


# TO-DOS

- Revisar si hay alguna forma de no pasar passphrase