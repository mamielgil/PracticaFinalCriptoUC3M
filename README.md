# Como ejecutar el código

1. Ejecutar en la terminal de VSCODE: pip install -r requirements.txt
2. Ejecutar en la misma terminal flask db init
3. Ejecutar en la terminal flask db migrate
4. Ejecutar flask db upgrade
5. Ejecutar flask run


# Algoritmos usados
    1. Para autenticar a los usuarios, se calcula un resumen de la contraseña del usuario mediante el algoritmo PBKDF2HMAC y se utiliza
    dentro de este el SHA3_256.

    2. Para enviar mensajes se utilizará Diffie-Hellman primero para generar una clave común entre usuario enviar y destino y luego se cifra con AES-GCM.

    3. Se cumple con AES-GCM anterior. Es AES-GCM se ha utilizado unos aad que se calculan a partir de un contador asociado a cada chat para evitar que un atacante pueda reinsertar comentarios repetidos sin
    que el sistema se percate.(Tendrían mismo contador)

    4. Para firmar se generan claves de firma las cuales, asumimos que la pública se guarda en la bbdd y la privada se crea en una carpeta que el usuario tiene guardada de forma segura en su dispositivo

# Si da tiempo

1. Meter borrado de contactos
2. MIRAR COMO HACER MEJORES LOGS
3. Mirar si añadir salt para generar clave cifrado AES-GCM
4. Mejorar styling envio mensajes