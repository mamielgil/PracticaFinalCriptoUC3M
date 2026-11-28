'''Este módulo se encarga de permitir el hecho de añadir contactos y borrarlos'''
from app import db
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from app.models import Usuario, Contacto
from crypto.server_side.validators import normalizar_username, validar_username

def add_contacto(usuario_actual, usuario_add):
    ''' Esta función permite añadir un usuario a la tabla Contactos'''

    nombre = normalizar_username(usuario_add)
    ok, errores = validar_username(nombre)
    if not ok:
        return (False, "El nombre de usuaroi debe " + ", ".join(errores))

    # Primero hay que comprobar que el usuario no se intente añadir a sí mismo
    if nombre == usuario_actual.username:
        return (False, "No te puedes añadir a ti mismo")

    # Segundo hay que comprobar que el usuario a añadir exista
    query = sa.select(Usuario).where(Usuario.username==nombre)
    resultado = db.session.scalar(query)
    if not resultado:
        return (False, "El usuario a añadir no existe")
    # Si existe el usuario procedemos a añadirlo
    nuevo_contacto = Contacto(
        user_id_who_added= usuario_actual.id,
        user_id_was_added = resultado.id
    )
    db.session.add(nuevo_contacto)
    try:
        # Añadimos el usuario y guardamos los cambios
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return( False, "Ya tienes a este usuario como contacto")

    return (True, "Usuario añadido")

def recuperar_contactos(usuario_actual):

    # Buscamos en la tabla contacto todos los contactos que hayamos añadido nosotros y unimos con la tabla usuarios para obtener los usernames de estos contactos añadidos
    query = (sa.select(Usuario.username).join(Contacto, Contacto.user_id_was_added == Usuario.id).where(Contacto.user_id_who_added== usuario_actual.id).order_by(Usuario.username))
    resultado = db.session.scalars(query).all()
    return resultado