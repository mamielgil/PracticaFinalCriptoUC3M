from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length, ValidationError
from crypto.validators import validar_password, MAX_PASSWORD

PARTIDOS = ["PP", "PSOE", "VOX", "Frente Amplio", "ERC", "Junts", "Podemos", "Voto en blanco"]

class RegisterForm(FlaskForm):
    username = StringField('Usuario', validators=[DataRequired(), Length(min=3, max=64)])
    password = PasswordField('Contraseña', validators=[DataRequired()])
    submit = SubmitField('Registrarse')

    def validate_password(self, field):
        ok, errores = validar_password(field.data)
        if not ok:
            raise ValidationError("La contraseña debe " + ", ".join(errores))

class LoginForm(FlaskForm):
    username = StringField('Usuario', validators=[DataRequired(), Length(max=64)])
    password = PasswordField('Contraseña', validators=[DataRequired(), Length(max=MAX_PASSWORD)])
    submit = SubmitField('Iniciar sesión')

class ContactosForm(FlaskForm):
    usuario_add = StringField('Usuario: ', validators=[DataRequired(), Length(max=32)])
    submit = SubmitField('Añadir usuario')