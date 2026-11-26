from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, RadioField
from wtforms.validators import DataRequired, Length, ValidationError, InputRequired
from crypto.server_side.validators import validar_password, MAX_PASSWORD,validar_pin

PARTIDOS = ["PP", "PSOE", "VOX", "Frente Amplio", "ERC", "Junts", "Podemos", "Voto en blanco"]

class RegisterForm(FlaskForm):
    username = StringField('Usuario', validators=[DataRequired(), Length(min=3, max=64)])
    password = PasswordField('Contraseña', validators=[DataRequired()])
    submit = SubmitField('Registrarse')
    pin = PasswordField('PIN de 4 dígitos', validators=[DataRequired()])


    def validate_password(self, field):
        ok, errores = validar_password(field.data)
        if not ok:
            raise ValidationError("La contraseña debe " + ", ".join(errores))

class LoginForm(FlaskForm):
    username = StringField('Usuario', validators=[DataRequired(), Length(max=64)])
    password = PasswordField('Contraseña', validators=[DataRequired(), Length(max=MAX_PASSWORD)])
    submit = SubmitField('Iniciar sesión')
    pin = PasswordField('PIN de 4 dígitos: ', validators=[DataRequired()])


class ContactosForm(FlaskForm):
    usuario_add = StringField('Usuario a añadir: ', validators=[DataRequired(), Length(max=32)])
    submit = SubmitField('Añadir usuario')

class ElegirContactoForm(FlaskForm):
    usuario_hablar = RadioField("Contacto", choices=[],validators=[InputRequired()])
    submit = SubmitField("Abrir chat con contacto seleccionado")

class EnviarMensajeForm(FlaskForm):
    mensaje_enviar = StringField("", validators=[DataRequired(), Length(max=1000)])
    submit = SubmitField("Enviar")