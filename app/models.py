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

    def __repr__(self):
        return '<Usuario {}>'.format(self.username)

class Contacto(db.Model):
    user_id_who_added:so.Mapped[int] = so.mapped_column(sa.Integer,sa.ForeignKey("usuario.id",ondelete="CASCADE"),primary_key=True)
    user_id_was_added:so.Mapped[int]= so.mapped_column(sa.Integer, sa.ForeignKey("usuario.id", ondelete="CASCADE"), primary_key= True)
    
    # Habrá que tener en cuenta que se usarán PKIs para enviar los mensajes

@login.user_loader
def load_user(id):
    # Función que recupera el usuario a partir de la cookie generada por Flask-Login
    return db.session.get(Usuario, int(id))