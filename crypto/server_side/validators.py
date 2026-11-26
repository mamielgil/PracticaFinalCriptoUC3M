import string
import re

CHARS_ESPECIALES = "@#-_%"
MIN_PASSWORD = 6
MAX_PASSWORD = 128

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
        return False, "tener exactamente 4 dígitos numéricos"

    return True, []