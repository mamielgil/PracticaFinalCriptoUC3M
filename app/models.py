import sqlalchemy as sa
import sqlalchemy.orm as so
from app import db, login
from flask_login import UserMixin

# Esto define la tabla usuario para la aplicación 
class Usuario(UserMixin, db.Model):
    id:so.Mapped[int] = so.mapped_column(primary_key=True)
    username:so.Mapped[str] = so.mapped_column(sa.String(64), index= True, unique = True)
    password_hash: so.Mapped[bytes] = so.mapped_column(sa.LargeBinary)
    password_salt:so.Mapped[bytes] = so.mapped_column(sa.LargeBinary(16))

    certificado:so.Mapped[bytes] = so.mapped_column(sa.LargeBinary)

    # Se van a crear un par de claves para hacer diffie Hellman con el destinatario y así obtener un secreto compartido para cifrar todos los mensajes entre ellos
    dh_publica:so.Mapped[bytes]= so.mapped_column(sa.LargeBinary(256))
    # Esta columna guarda la dh_publica firmada por la privada del user para que cualquier persona pueda comprobar que la dh_publica coincide con la de la firma
    dh_firma:so.Mapped[bytes] = so.mapped_column(sa.LargeBinary(256))

    def __repr__(self):
        return '<Usuario {}>'.format(self.username)

@login.user_loader
def load_user(id):
    # Función que recupera el usuario a partir de la cookie generada por Flask-Login
    return db.session.get(Usuario, int(id))

class Contacto(db.Model):
    id:so.Mapped[int]= so.mapped_column(primary_key=True)
    user_id_who_added:so.Mapped[int] = so.mapped_column(sa.Integer,sa.ForeignKey("usuario.id",ondelete="CASCADE"),nullable=False)
    user_id_was_added:so.Mapped[int]= so.mapped_column(sa.Integer, sa.ForeignKey("usuario.id", ondelete="CASCADE"), nullable=False)
    __table_args__ = (sa.UniqueConstraint("user_id_who_added", "user_id_was_added"),)

class Mensaje(db.Model):
    id:so.Mapped[int] = so.mapped_column(primary_key=True)
    id_user_origen:so.Mapped[int] = so.mapped_column(sa.Integer, sa.ForeignKey("usuario.id",ondelete="CASCADE"), nullable=False)
    id_user_destino:so.Mapped[int] = so.mapped_column(sa.Integer, sa.ForeignKey("usuario.id",ondelete="CASCADE"),nullable = False)
    # Se almacena mensaje cifrado por clave común entre usuario destino y usuario origen
    ciphertext:so.Mapped[bytes] = so.mapped_column(sa.LargeBinary)
    nonce:so.Mapped[bytes] = so.mapped_column(sa.LargeBinary(12))
    contador:so.Mapped[int]= so.mapped_column(sa.Integer)
    __table_args__ = (sa.UniqueConstraint("id_user_origen", "id_user_destino", "contador"),)

class CA(db.Model):
    id:so.Mapped[int] = so.mapped_column(primary_key=True)
    # Se guarda el certificado que está firmado por una CA concreta o por sí misma
    certificado_publico:so.Mapped[bytes] = so.mapped_column(sa.LargeBinary)
    #Un nombre que identifica a la CA
    nombre:so.Mapped[str] = so.mapped_column(sa.String)