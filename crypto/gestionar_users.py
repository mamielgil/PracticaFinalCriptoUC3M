''' Este módulo es el encargado de realizar el registro y autenticación de los usuarios'''
from app import db
from app.models import Usuario
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
import os
from cryptography.exceptions import InvalidKey
from crypto.validators import validar_password, MAX_PASSWORD
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

MSG_LOGIN_ERROR = "Nombre de usuario o contraseña incorrectos"
SALT_FALSO = os.urandom(16)   # para igualar tiempos si el usuario no existe

def calcular_PBKDF(salt):
    kdf = PBKDF2HMAC(
        algorithm= hashes.SHA3_256(),
        length=32,
        salt=salt,
        iterations=600000
    )
    return kdf


def crear_usuario(usuario,password):
    salt = os.urandom(16)
    kdf = calcular_PBKDF(salt)
    password_hash = kdf.derive(password.encode("utf-8"))

    # Una vez que tenemos el salt y el hash de la clave, podemos crear el nuevo usuario en la bbdd
    nuevo_user = Usuario(
        username=usuario,
        password_hash=password_hash, 
        password_salt=salt,
        )
    try:
        db.session.add(nuevo_user)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return (False, "Ese nombre de usuario ya existe")
    return (True, "Usuario creado!")

def comprobar_usuario(query_user, password):
    salt = query_user.password_salt
    hash_guardado = query_user.password_hash
    kdf = calcular_PBKDF(salt)
    try:
        kdf.verify(password.encode("utf-8"), hash_guardado)
        return True
    except InvalidKey:
        return False

def gestionar_registro(usuario, password):

    usuario = usuario.strip()

    if not (3 <= len(usuario) <= 64):
        return (False, "El nombre de usuario debe tener entre 3 y 64 caracteres")
    
    ok, errores = validar_password(password)
    if not ok:
        return (False, "La contraseña debe " + ", ".join(errores))

    #Esta función comprueba si el usuario ya existe y sino se crea
    query = sa.select(Usuario.id).where(Usuario.username==usuario)
    existe = db.session.scalar(query)

    if existe is not None:
        return (False, "Ese nombre de usuario ya existe")

    # En este caso, podemos proceder a crear el usuario porque no existe
    return crear_usuario(usuario, password)

def gestionar_login(usuario, password):
    usuario = usuario.strip()
    # Esta función verifica las credenciales en la pantalla de login
    if not usuario or not password or len(password) > MAX_PASSWORD:
        return (False, MSG_LOGIN_ERROR, None)

    # Primer buscamos si el usuario existe
    #Esta parte comprueba si el usuario ya existe y sino se crea
    query = sa.select(Usuario).where(Usuario.username==usuario)
    user = db.session.scalar(query)

    if user is None:
        # Usamos un salt falso para que si la contraseña es incorrecta tarde el mismo tiempo
        kdf = calcular_PBKDF(SALT_FALSO)
        kdf.derive(password.encode("utf-8"))
        return (False, MSG_LOGIN_ERROR, None)

    # Podemos proceder a crear el usuario 
    if not comprobar_usuario(user, password):
        return (False, MSG_LOGIN_ERROR, None)

    return (True, "Sesión iniciada", user)