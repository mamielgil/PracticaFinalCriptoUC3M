# Como ejecutar el código

1. Ejecutar en la terminal de VSCODE: pip install -r requirements.txt
2. Ejecutar en la misma terminal flask db init
3. Ejecutar en la terminal flask db migrate
4. Ejecutar flask db upgrade
5. Ejecutar flask run


# Algoritmos usados
   Autenticación usuarios en la página: PBKDFHMAC-SHA3-256

   Cifrado mensajes: ECDH P-256, HKDF-SHA256 y AESGCM


# TO-DOS
0. CAMBIAR CODIGO PARA QUE USERS TAMBIEN TENGAN EN SU DIRECTORIO LA CLAVE PUBLICA DE SU CERTIFICADO
1. Implementar más CAs además del CA_root
2. Proteger claves privadas de forma segura -> cifrandolas con contraseña del usuario
3. Mirar como users pueden actualizar su interfaz del mensaje al recibir uno o enviar el suyo si tienen que usar la privada y tal
4. MIRAR COMO HACER MEJORES LOGS
5. Hacer tests


# Opcionales

1. Mirar como hacer que un usuario lea mensajes de un user que no tiene añadido
2. Meter borrado de contactos
3. Mejorar styling envio mensajes

