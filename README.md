# Como ejecutar el código

1. Ejecutar en la terminal de VSCODE: pip install -r requirements.txt
2. Ejecutar en la misma terminal flask db init
3. Ejecutar en la terminal flask db migrate
4. Ejecutar flask db upgrade
5. Ejecutar flask run


# Algoritmos usados
   Autenticación usuarios en la página: PBKDF2-HMAC-SHA3-256

   Cifrado mensajes: ECDH P-256, HKDF-SHA256 y AESGCM

# TO-DOS

1. Proteger claves privadas de una forma segura
2. Implementar CAs para poder vincular clave a una identidad -> CAMBIAR USERS PARA QUE ENVIEN CSR PARA EMISION CERTIFICADO
3. Mirar como hacer que un usuario lea mensajes de un user que no tiene añadido
4. Hacer tests
5. MIRAR COMO HACER MEJORES LOGS
6. Meter borrado de contactos
7. Mejorar styling envio mensajes

