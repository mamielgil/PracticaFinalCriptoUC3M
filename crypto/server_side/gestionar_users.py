''' Este módulo es el encargado de realizar el registro y autenticación de los usuarios'''
from app import db, BASE_DIR, logger
from app.models import Usuario
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
import os
from cryptography.exceptions import InvalidKey
from crypto.server_side.validators import validar_password, MAX_PASSWORD, validar_pin
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from cryptography import x509
from crypto.CA_side.SubCA import SubCA

# {username: {"firma": clave_privada_firma, "dh": clave_privada_dh}}
CLAVES_PRIV_DESCIFRADAS = {}

MSG_LOGIN_ERROR = "Nombre de usuario o contraseña incorrectos"
SALT_FALSO = os.urandom(16)   # para igualar tiempos si el usuario no existe
CLIENT_BASE_PATH = BASE_DIR / 'client_data'

def calcular_PBKDF(salt):
    kdf = PBKDF2HMAC(
        algorithm= hashes.SHA3_256(),
        length=32,
        salt=salt,
        iterations=600000
    )
    return kdf

def generar_firmas_y_csr(nombre_usuario, pin):
    # Generamos la clave privada del usuario
    clave_privada_user = ec.generate_private_key(ec.SECP256R1())

    # Creamos la carpeta del usuario que simula su privada almacenada en su ordenador de forma segura
    user_dir = CLIENT_BASE_PATH / str(nombre_usuario)
    user_dir.mkdir(parents= True, exist_ok = True)
    pem_bytes = clave_privada_user.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(str(pin).encode("utf-8"))
    )
    # Guardamos la privada en la carpeta del user
    ruta_privada = user_dir / "sign_private_key.pem"
    ruta_privada.write_bytes(pem_bytes)

    # Ahora realizamos la petición de emisión de certificado CSR a la entidad de certificación CA

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UC3M-Alumni"),
            x509.NameAttribute(NameOID.COMMON_NAME, str(nombre_usuario))
        ]))
    ).sign(clave_privada_user,hashes.SHA256())

    csr_pem = csr.public_bytes(serialization.Encoding.PEM)
    # Devolvemos la clave privada generada y la petición de emisión de certificado que se tendrá que enviar a la CA
    return csr_pem, clave_privada_user



def generar_claves_dh(username, firma_privada, pin):
    clave_privada = ec.generate_private_key(ec.SECP256R1())
    # Asumimos que el usuario la va a guardar en su directorio de forma segura
    user_dir = CLIENT_BASE_PATH / str(username)
    user_dir.mkdir(parents=True, exist_ok=True)
    pem_bytes = clave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8, # Usamos este estándar para almacenar la clave en un archivo en dicho directorio
        encryption_algorithm=serialization.BestAvailableEncryption(pin.encode("utf-8"))
    )
    # Obtenemos el directorio y guardamos la privada en dicho archivo
    key_file = user_dir / "dh_private_key.pem"
    key_file.write_bytes(pem_bytes)

    # Ahora obtenemos la pública y la pasamos para que se realice la inserción de la misma
    publica = clave_privada.public_key()
    pub_bytes = publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    firma_pub = firma_privada.sign(pub_bytes, ec.ECDSA(hashes.SHA3_256()))
    return pub_bytes, firma_pub

def crear_usuario(usuario, password, pin):
    salt = os.urandom(16)
    kdf = calcular_PBKDF(salt)
    password_hash = kdf.derive(password.encode("utf-8"))
    logger.info("Calculo de KDF con algoritmo: PBKDF2-HMAC-SHA3-256, length = 32, Iteraciones 600000")

    csr_pem, firma_privada = generar_firmas_y_csr(usuario, pin)
    logger.info("Generación claves de firma con curva SECP256R1, firma de la clave pública(CSR) con SHA_256, utilizando la privada.")
    logger.info("Emisión de petición CSR para emisión de certificado por parte de CA")

    # Llamamos al SubCa que va a firmar el certificado
    ca= SubCA.singleton()
    ok, cert_usuario_pem = ca.emitir_certificado(csr_pem)
    

    if not ok:
        logger.warning("No se pudo realizar la emisión del certificado X.509 con el algoritmo ECDSA(SECP256R1) + SHA-256")
        return (False, "Error al emitir el certificado")

    # Aunque se escriba en la bbdd, simulamos que el user se mantiene una copia de su certificado en la bbdd
    logger.info("La CA validó el CSR enviado y emitió el certificado")
    cert_path = CLIENT_BASE_PATH / str(usuario) / "certificado.pem"
    cert_path.write_bytes(cert_usuario_pem)

    dh_pub_bytes, dh_firma_pub = generar_claves_dh(usuario, firma_privada, pin)
    # Una vez que tenemos el salt y el hash de la clave, podemos crear el nuevo usuario en la bbdd
    nuevo_user = Usuario(
        username=usuario,
        password_hash=password_hash, 
        password_salt=salt,
        certificado=cert_usuario_pem,
        dh_publica= dh_pub_bytes,
        dh_firma = dh_firma_pub
        )
    logger.info("Creación de par de claves para cifrado y descifrado de mensajes con curva SECP256R1 y firma de SHA3_256 de clave pública DH con firma privada del usuario ")
    try:
        db.session.add(nuevo_user)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return (False, "Ese nombre de usuario ya existe")
    return (True, "Usuario creado y certificado emitido por la SubCa + creación de par de claves con ECDH + PBKDF2HMAC")

def comprobar_usuario(query_user, password):
    salt = query_user.password_salt
    hash_guardado = query_user.password_hash
    kdf = calcular_PBKDF(salt)
    try:
        kdf.verify(password.encode("utf-8"), hash_guardado)
        logger.info("Verificación de la contraseña con el algoritmo PBKDF2-HMAC-SHA3_256, length = 32 y con 600000 iteraciones")
        return True
    except InvalidKey:
        logger.warning("La verificación con el algoritmo PBKFD2-HMAC-SHA3_256, length = 32 y  con 600000 iteraciones fue insatisfactoria/incorrecta")
        return False

def gestionar_registro(usuario, password,pin):

    usuario = usuario.strip()

    if not (3 <= len(usuario) <= 32 and '.' not in usuario and '/' not in usuario and '\\' not in usuario):
        return (False, "El nombre de usuario debe tener entre 3 y 32 caracteres")
    
    ok, errores = validar_password(password)
    if not ok:
        return (False, "La contraseña debe " + ", ".join(errores))
    #Esta función comprueba si el usuario ya existe y sino se crea
    query = sa.select(Usuario.id).where(Usuario.username==usuario)
    existe = db.session.scalar(query)

    if existe is not None:
        return (False, "Ese nombre de usuario ya existe")

    # Por último, tenemos que comprobar la validez del PIN introducido
    ok,errores = validar_pin(pin)
    if not ok:
        return (False, "El PIN debe" + ",".join(errores))

    # En este caso, podemos proceder a crear el usuario porque no existe
    return crear_usuario(usuario, password, pin)

def gestionar_login(usuario, password, pin):
    usuario = usuario.strip()
    # Esta función verifica las credenciales en la pantalla de login
    if not usuario or not password or len(password) > MAX_PASSWORD or not validar_pin(pin)[0]:
        return (False, MSG_LOGIN_ERROR, None)

    # Primer buscamos si el usuario existe
    #Esta parte comprueba si el usuario ya existe y sino se crea
    query = sa.select(Usuario).where(Usuario.username==usuario)
    user = db.session.scalar(query)

    if user is None:
        # Usamos un salt falso para que si la contraseña es incorrecta tarde el mismo tiempo
        kdf = calcular_PBKDF(SALT_FALSO)
        kdf.derive(password.encode("utf-8"))
        logger.warning("Utilización de salt falso con algoritmo PBKDF2-HMAC-SHA3_256 con length= 32 tras contraseña incorrecta por parte del user")
        return (False, MSG_LOGIN_ERROR, None)

    # Podemos proceder a crear el usuario 
    if not comprobar_usuario(user, password):
        return (False, MSG_LOGIN_ERROR, None)

    claves = cargar_privadas_usuario(user.username, pin)
    if claves is None:
        return (False, MSG_LOGIN_ERROR, None)

    CLAVES_PRIV_DESCIFRADAS[user.username] = claves


    logger.info("Login correcto con algoritmo  PBKDF2-HMAC-SHA3_256, length=32 y 600000 iteraciones")
    return (True, "Sesión iniciada", user)

def cargar_privadas_usuario(username, pin):
    user_dir = CLIENT_BASE_PATH / username
    try:
        firma = serialization.load_pem_private_key(
            (user_dir / "sign_private_key.pem").read_bytes(), password= pin.encode("utf-8"))

        dh = serialization.load_pem_private_key(
            (user_dir / "dh_private_key.pem").read_bytes(), password=pin.encode("utf8"))

    except (OSError,ValueError, TypeError, UnsupportedAlgorithm):
        logger.warning("No se pudieron obtener las claves privadas")
        return None

    return {"firma": firma, "dh": dh}


def cerrar_sesion(username):
    CLAVES_PRIV_DESCIFRADAS.pop(username, None)