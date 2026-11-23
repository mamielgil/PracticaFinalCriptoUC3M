'''Este módulo se encarga de permitir el hecho de añadir contactos y borrarlos'''
from app import db
import sqlalchemy as sa
from app.models import Usuario, Contacto

def add_contacto(usuario_actual, usuario_add):
    ''' Esta función permite añadir un usuario a la tabla Contactos'''

    # Primero hay que comprobar que el usuario no se intente añadir a sí mismo
    if usuario_actual == usuario_add:
        return (-1, "No te puedes añadir a ti mismo")

    # Segundo hay que comprobar que el usuario a añadir exista
    query = sa.select(Usuario).where(Usuario.username==usuario_add)
    resultado = db.session.scalar(query)
    if not resultado:
        return (-1, "El usuario a añadir no existe")
    # Si existe el usuario procedemos a añadirlo
    nuevo_contacto = Contacto(
        user_id_who_added= usuario_actual,
        user_id_was_added = usuario_add
    )
    # Añadimos el usuario y guardamos los cambios
    db.session.add(nuevo_contacto)
    db.session.commit()

    return (0, "Usuario añadido")
