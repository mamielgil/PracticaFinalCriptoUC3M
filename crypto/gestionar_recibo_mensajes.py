'''Este módulo se encarga de obtener los mensajes de un chat con un usuario y también el proceso de envío de mensajes'''
from app import db
import sqlalchemy as sa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag
from pathlib import Path
from app.models import Usuario, Mensaje

def recibir_mensajes(current_user,usuario_chat):
    # Esta función obtiene todos los mensajes destinados a current_user y enviados por usuario_chat
    query_destino_id = sa.select(Usuario.id).where(Usuario.username == usuario_chat)
    usuario_chat_id = db.session.scalar(query_destino_id)

    if not usuario_chat_id:
        return (False, [] ,"Hubo un error")


    # Recibimos mensajes que el usuario con el que abrimos el chat nos envio
    query = sa.select(Mensaje).where(Mensaje.id_user_origen==usuario_chat_id, Mensaje.id_user_destino==current_user.id)
    mensajes_cifrados = db.session.scalars(query).all()
    ok, mensajes_descifrados, mensaje_resultado = descifrar_mensajes(mensajes_cifrados,current_user,usuario_chat)
    return ok, mensajes_descifrados, mensaje_resultado

def descifrar_mensajes(mensajes_cifrados, current_user, usuario_chat):
    # Esta función reciben los mensajes cifrados que se enviaron a un usuario y lo descifran para mostrarselos a él posteriormente
    # Primero el usuario utiliza de su carpeta segura la clave privada (aquí se simula cogiendola de su carpeta)
    ok, clave_priv_dh_current_user = obtener_privada(current_user)

    if not ok:
        return (False, [], "Hubo un error")

    clave_pub_dh_chat = verificar_y_cargar_dh_publica(usuario_chat)
    if clave_pub_dh_chat is None:
        return (False, [], "Hubo un error")

    try:
        dh_shared_key = clave_priv_dh_current_user.exchange(clave_pub_dh_chat)

    except (ValueError, TypeError):
        return (False, [], "Hubo un error")

    descifrar_key = derivar_clave_aes(dh_shared_key)
    aesgcm = AESGCM(descifrar_key)

    mensajes_descifrados = []
    for mensaje in mensajes_cifrados:
        try:
            nonce = bytes(mensaje.nonce)
            ciphertext = bytes(mensaje.ciphertext)
            texto_claro = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
            mensajes_descifrados.append(texto_claro.decode("utf-8"))
        except (InvalidTag, UnicodeDecodeError, ValueError, TypeError):
            return (False, [],"Hubo un error")

    return( True, mensajes_descifrados, "Se recuperaron mensajes descifrando con ECDH + AESGCM")

def obtener_privada(current_user):
    # Simulamos que el usuario la obtiene de su carpeta
    usuario = current_user.username

    if not (3 <= len(usuario) <= 32 and '.' not in usuario and '/' not in usuario and '\\' not in usuario):
            return (False, "Hubo un error")
    
    ruta_priv_cliente = Path("client_data") / current_user.username /  "dh_private_key.pem"
    try:
        priv_bytes = ruta_priv_cliente.read_bytes()
        return (True, serialization.load_pem_private_key(priv_bytes, password=None))

    except (OSError, ValueError):
        return (False, "Hubo un error")


def verificar_y_cargar_dh_publica(usuario_destino):
    query= sa.select(Usuario.dh_publica, Usuario.dh_firma, Usuario.firma_publica).where(Usuario.username==usuario_destino)
    resultado = db.session.execute(query).first()

    if not resultado:
        return None
    
    dh_pub_bytes, dh_firma_bytes, firma_pub_bytes = resultado

    if not dh_pub_bytes or not dh_firma_bytes or not firma_pub_bytes:
        return None

    dh_pub_bytes = a_bytes_pem(dh_pub_bytes)
    firma_pub_bytes = a_bytes_pem(firma_pub_bytes)
    dh_firma_bytes = bytes(dh_firma_bytes)

    try:
        clave_firma_pub = serialization.load_pem_public_key(firma_pub_bytes)
        clave_firma_pub.verify(dh_firma_bytes, dh_pub_bytes, ec.ECDSA(hashes.SHA3_256))
        return serialization.load_pem_public_key(dh_pub_bytes)
    except (InvalidSignature, ValueError, TypeError):
        return None

def derivar_clave_aes(dh_shared_key):
    # Obtenemos la clave para el descifradi
    return HKDF(
        algorithm= hashes.SHA256(),
        length=32,
        salt=None,
        info=b"chat-ecdh-aes-256-gcm"
    ).derive(dh_shared_key)

def a_bytes_pem(valor) -> bytes:
    if isinstance(valor, str):
        return valor.encode("utf-8")
    return bytes(valor)