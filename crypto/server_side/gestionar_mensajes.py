'''Este módulo se encarga de obtener los mensajes de un chat con un usuario y también el proceso de envío de mensajes'''
import os
from pathlib import Path
import sqlalchemy as sa
from sqlalchemy.exc import SQLAlchemyError, IntegrityError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography import x509
from cryptography.x509.oid import NameOID
from app import db, BASE_DIR, logger
from app.models import Usuario, Mensaje
from crypto.CA_side.CA_root import CA_root

MSG_ERROR = "Hubo un error"
MSG_ERROR_ENVIO = "Hubo un error durante el envío"
MSG_VACIO = "El mensaje no puede estar vacío"
MSG_OK_RECIBIR = "Se recuperaron mensajes descifrando con ECDH + AESGCM"
MSG_OK_ENVIO = "Enviado mensaje cifrado con ECDH + AES-GCM"
TEXTO_NO_DISPONIBLE = "[mensaje no disponible]"

CLIENTE_DIR = BASE_DIR / 'client_data'

def recibir_mensajes(current_user, usuario_chat):
    # Devuelve la conversación completa (enviados + recibidos) entre current_user y usuario_chat
    usuario_chat_id = db.session.scalar(
        sa.select(Usuario.id).where(Usuario.username == usuario_chat)
    )
    if usuario_chat_id is None:
        return (False, [], MSG_ERROR)

    # Obtenemos los mensajes enviados y recibidos, ordenados por id para que salgan en orden temporal
    query = (
        sa.select(Mensaje)
        .where(
            sa.or_(
                sa.and_(Mensaje.id_user_origen == current_user.id,
                        Mensaje.id_user_destino == usuario_chat_id),
                sa.and_(Mensaje.id_user_origen == usuario_chat_id,
                        Mensaje.id_user_destino == current_user.id),
            )
        )
        .order_by(Mensaje.id)
    )
    mensajes_cifrados = db.session.scalars(query).all()
    return descifrar_mensajes(mensajes_cifrados, current_user, usuario_chat)


def construir_aad(id_origen, id_destino, contador) -> bytes:
    # AAD simétrico: emisor y receptor lo reconstruyen igual a partir de la fila de la BD
    return f"{id_origen}->{id_destino}#{contador}".encode("utf-8")


def calcular_secreto_compartido(clave_privada, clave_publica) -> bytes:
    return clave_privada.exchange(ec.ECDH(), clave_publica)


def preparar_aesgcm(current_user, otro_usuario):
    # Devuelve un AESGCM listo para usar con la clave compartida, o None si algo falla.
    ok, clave_priv = obtener_privada(current_user)
    if not ok:
        return None

    clave_pub = verificar_y_cargar_dh_publica(otro_usuario)
    if clave_pub is None:
        return None

    try:
        secreto = calcular_secreto_compartido(clave_priv, clave_pub)
    except (ValueError, TypeError):
        logger.warning("Falló el acuerdo de clave ECDH con ECDH(SECP256R1) con clave de 256 bits")
        return None

    return AESGCM(derivar_clave_aes(secreto))


def descifrar_mensajes(mensajes_cifrados, current_user, usuario_chat):
    aesgcm = preparar_aesgcm(current_user, usuario_chat)
    if aesgcm is None:
        return (False, [], MSG_ERROR)

    resultado = []
    for mensaje in mensajes_cifrados:
        propio = (mensaje.id_user_origen == current_user.id)
        try:
            aad = construir_aad(mensaje.id_user_origen, mensaje.id_user_destino, mensaje.contador)
            texto = aesgcm.decrypt(
                bytes(mensaje.nonce), bytes(mensaje.ciphertext), aad
            ).decode("utf-8")
        except (InvalidTag, UnicodeDecodeError, ValueError, TypeError):
            logger.warning("Fallo de integridad en el mensaje cifrado con AESGCM (256 bits)")
            # Un mensaje corrupto no bloquea toda la conversación
            texto = TEXTO_NO_DISPONIBLE
        resultado.append({"propio": propio, "texto": texto})

    return (True, resultado, MSG_OK_RECIBIR)


def obtener_privada(current_user):
    # Simulamos que el usuario la obtiene de su carpeta personal
    usuario = current_user.username

    if not (3 <= len(usuario) <= 32 and '.' not in usuario and '/' not in usuario and '\\' not in usuario):
        return (False, None)

    ruta_priv_cliente = CLIENTE_DIR / usuario / "dh_private_key.pem"
    try:
        priv_bytes = ruta_priv_cliente.read_bytes()
        return (True, serialization.load_pem_private_key(priv_bytes, password=None))
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        logger.warning("Carga de clave privada con ECDH(SECP256R1) con clave 256 bits no se pudo realizar")
        return (False, None)


def verificar_y_cargar_dh_publica(username):
    query = sa.select(Usuario.dh_publica, Usuario.dh_firma, Usuario.certificado).where(
        Usuario.username == username
    )
    resultado = db.session.execute(query).first()

    if not resultado:
        logger.warning("Verificación de clave pública DH con algoritmo ECDSA(SECP256R1) + SHA3_256 no se pudo realizar")
        return None

    dh_pub_bytes, dh_firma_bytes, certificado_bytes = resultado

    if not dh_pub_bytes or not dh_firma_bytes or not certificado_bytes:
        logger.warning("La verificación del certificado X.509 para DH, para DH se usaron algoritmo ECDSA(SECP256R1) + SHA3_256 con clave 256 bits no se pudo realizar")
        return None

    dh_pub_bytes = a_bytes_pem(dh_pub_bytes)
    certificado_bytes = a_bytes_pem(certificado_bytes)
    dh_firma_bytes = bytes(dh_firma_bytes)

    # Verificamos que el certificado del destinatario fue firmado por nuestra CA
    ca= CA_root.singleton()
    es_valido, _ = ca.verificar_certificado(certificado_bytes)
    if not es_valido:
        logger.warning("El certificado no pertenece a ninguna CA de confianza")
        return None

    try:
        cert = x509.load_pem_x509_certificate(certificado_bytes)

        # Verificar que el certificado realmente pertenece al usuario
        cn_attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not cn_attributes or cn_attributes[0].value != username:
            logger.warning("La identidad del certificado X.509 no corresponde a la del usuario")
            return None
        
        certificado_pub = cert.public_key()

        # Se verifica clave Diffie-Hellman pública que fue firmada por la firma_privada del user.
        # Para ello se coge la clave pública asociada al certificado del user y se utiliza para deshacer la firma y comprobar si coincide con la clave dh
        certificado_pub.verify(dh_firma_bytes, dh_pub_bytes, ec.ECDSA(hashes.SHA3_256()))
        logger.info("Verificación firma clave DH fue correcta, se usó ECDSA(SECP256R1) + SHA3_256 con clave de 256 bits")
        return serialization.load_pem_public_key(dh_pub_bytes)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        logger.warning("La verificación de la firma DH fue incorrecta(firma inválida), se usó ECDSA(SECP256R1) con SHA3_256 con clave de 256 bits")
        return None


def derivar_clave_aes(dh_shared_key):
    logger.info("Derivando clave simétrica AES-GCM a partir del HKDF con SHA3_256")
    return HKDF(
        algorithm=hashes.SHA3_256(),
        length=32,
        salt=None,
        info=b"chat-ecdh-aes-256-gcm",
    ).derive(dh_shared_key)


def a_bytes_pem(valor) -> bytes:
    if isinstance(valor, str):
        return valor.encode("utf-8")
    return bytes(valor)


def enviar_mensajes(current_user, usuario_destino, mensaje_a_enviar):
    if not mensaje_a_enviar or not mensaje_a_enviar.strip():
        return (False, MSG_VACIO)

    usuario_destino_id = db.session.scalar(
        sa.select(Usuario.id).where(Usuario.username == usuario_destino)
    )
    if usuario_destino_id is None:
        return (False, MSG_ERROR)

    aesgcm = preparar_aesgcm(current_user, usuario_destino)
    if aesgcm is None:
        logger.warning("Cifrado mensaje AEAD con algoritmo ECDH(SECP256R1) + HKDF-SHA3_256 con AES_GCM sufrió un error")
        return (False, MSG_ERROR_ENVIO)

    try:
        contador = siguiente_contador(current_user.id, usuario_destino_id)
        nonce = os.urandom(12)

        aad = construir_aad(current_user.id, usuario_destino_id, contador)
        ciphertext = aesgcm.encrypt(nonce, mensaje_a_enviar.encode("utf-8"), aad)

        db.session.add(Mensaje(
            id_user_origen=current_user.id,
            id_user_destino=usuario_destino_id,
            nonce=nonce,
            ciphertext=ciphertext,
            contador=contador
        ))
        db.session.commit()
    except IntegrityError:
            db.session.rollback()
            logger.warning("Integridad de los mensajes no fue cumplida, AES_256_GCM con nonce 96 bits")
            return (False, MSG_ERROR)
    
    except (ValueError, TypeError, SQLAlchemyError):
        db.session.rollback()
        return (False, MSG_ERROR)
    
    logger.info("Cifrado autenticado del mensaje con algoritmo AES_GCM_256 con clave de 256 bits, nonce de 96 bits")
    return (True, MSG_OK_ENVIO)

def siguiente_contador(id_origen, id_destino):
    ultimo = db.session.scalar(
        sa.select(sa.func.max(Mensaje.contador)).where(
            Mensaje.id_user_origen == id_origen,
            Mensaje.id_user_destino == id_destino

        )
    )
    if ultimo == None:
        return 0
    else:
        return ultimo + 1