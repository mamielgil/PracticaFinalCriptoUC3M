'''Este módulo se encarga de obtener los mensajes de un chat con un usuario y también el proceso de envío de mensajes'''
from app import db
import sqlalchemy as sa
from app.models import Mensaje

def recibir_mensajes(current_user,usuario_destino):
    # Esta función obtiene todos los mensajes destinados a current_user y enviados por usuario_destino
    query = sa.select(Mensaje).where(id_user_origen=current_user,id_user_destino=usuario_destino)
    mensajes_cifrados = db.session.scalars(query).all()
    mensajes_descifrados = descifrar_mensajes(mensajes_cifrados)
    return mensajes_descifrados

def descifrar_mensajes(mensajes_cifrados):
    # Esta función reciben los mensajes cifrados que se enviaron a un usuario y lo descifran para mostrarselos a él posteriormente
    return