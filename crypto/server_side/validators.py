import string
import re

CHARS_ESPECIALES = "@#-_%"
MIN_PASSWORD = 6
MAX_PASSWORD = 128
USERNAME_RE = re.compile(r"[a-z0-9_]{3,32}")

def normalizar_username(username: str) -> str:
    return username.strip().lower()

def validar_username(username: str):
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        return False, ["tener entre 3 y 32 caracteres: letras minúsculas, números o guion bajo"]
    return True, []

def validar_password(password: str) -> tuple[bool, list[str]]:
    errores = []
    if not (MIN_PASSWORD <= len(password) <= MAX_PASSWORD):
        errores.append(f"tener entre {MIN_PASSWORD} y {MAX_PASSWORD} caracteres")
    if not any(c.isupper() for c in password):
        errores.append("incluir una mayúscula")
    if not any(c in string.digits for c in password):
        errores.append("incluir un número")
    if not any(c in CHARS_ESPECIALES for c in password):
        errores.append(f"incluir un carácter especial de este conjunto: {CHARS_ESPECIALES}")
    return len(errores) == 0, errores

def validar_pin(pin:str):
    if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{4}",pin):
        return False, ["tener exactamente 4 dígitos numéricos"]

    return True, []

def normalizar_username(username):
    return username.strip().lower()

def validar_username(username):
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        return False, ["tener entre 3 y 32 caracteres: letras minúsculas, números o _"]
    return True, []