# Como ejecutar el código

1. Crear venv(en VS Code con Windows + Shift + P)
2. Ejecutar en la terminal de VSCODE: pip install -r requirements.txt
3. Ejecutar en la misma terminal flask db init
4. Ejecutar en la terminal flask db migrate
5. Ejecutar flask db upgrade
6. Ejecutar flask run


# Algoritmos usados
   ## Esquema criptográfico y algoritmos utilizados

- **Autenticación y derivación de clave de contraseña:** `PBKDF2-HMAC-SHA3-256` con *salt* aleatorio de 16 bytes (`os.urandom`), `600.000` iteraciones y salida de 32 bytes (256 bits) para derivar/verificar contraseñas (incluyendo *salt* falso ante usuarios inexistentes para igualar tiempos de respuesta).

- **PKI y certificados X.509 (`CA_root`):** entidad certificadora raíz con clave privada `ECDSA` sobre la curva `SECP256R1` (P-256, 256 bits). Las peticiones de firma de certificado (CSR) se firman con `SHA-256` y los certificados X.509 emitidos y verificados por la CA usan `ECDSA` con `SHA-256` (comprobando firma de la CA, emisor, vigencia y `Common Name`).

- **Firma digital e intercambio de claves (`ECDH` + `ECDSA`):** cada usuario genera pares de claves sobre `SECP256R1` (256 bits). La clave pública Diffie-Hellman (`ECDH`) se firma con la clave privada de firma del usuario mediante `ECDSA` con `SHA3-256`, y el receptor verifica el certificado X.509, el `CN` y dicha firma antes de calcular el secreto compartido `ECDH`.

- **Derivación de clave simétrica:** `HKDF-SHA3-256` sobre el secreto compartido `ECDH` para derivar una clave simétrica de 32 bytes (256 bits).

- **Cifrado, integridad y autenticidad de mensajes:** `AES-256-GCM` (clave de 256 bits y *nonce* aleatorio de 12 bytes / 96 bits por mensaje con `os.urandom`), incorporando datos asociados autenticados (`AAD`) con `id_user_origen`, `id_user_destino` y `contador` secuencial único por conversación. Si falla la verificación AEAD (`InvalidTag`) o la firma, el mensaje se rechaza y no se muestra como válido.

- **Almacenamiento y aleatoriedad:** uso de `os.urandom` para *salts*, *nonces* y números de serie; almacenamiento de certificados y claves públicas/firmas en base de datos, y ficheros PEM de usuario y de la CA en sus respectivos directorios locales.

# TO-DOS

1. Proteger claves privadas de forma segura -> cifrandolas con contraseña del usuario -> cambiar al escribir la 
clave privada en vez de poner NOEncryption() cambiarlo a Encription(password_new.encode("utf-8)). Se puede pedir al
principio y guardarla en una variable global y ya tenerla todo el rato accesible(PEDIR UN PIN). Mirar si es necesario
almacenar o solamente con el serialize da error y no es necesario guardarla. Utilizar un TTL para la caducidad de la contra
Flags de admin_required y user_required

2. Hacer tests


# Opcionales

1. Mirar como hacer que un usuario lea mensajes de un user que no tiene añadido
2. Meter borrado de contactos

# Uso IA

Se ha utilizado la IA para entender como elaborar certificados X509 en Python.
Además se ha utilizado para modificar el CSS de los .html para que se vean más bonitos