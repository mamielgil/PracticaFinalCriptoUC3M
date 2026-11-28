from urllib.parse import urlsplit
from flask import render_template, flash, redirect, url_for, request, jsonify
from flask_login import current_user, login_user, logout_user, login_required
from app import app
from app.forms import RegisterForm, LoginForm, ContactosForm, ElegirContactoForm, EnviarMensajeForm
from crypto.server_side import gestionar_mensajes, gestionar_users, gestionar_contactos

@app.route('/')
@app.route('/index')
def index():
    return render_template('index.html',title='Home')

@app.route('/register', methods= ['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('elegir_contacto'))
    
    form = RegisterForm()
    
    if form.validate_on_submit():
        ok, mensaje = gestionar_users.gestionar_registro(form.username.data, form.password.data, form.pin.data)
        if ok:
            flash(mensaje.format(
                form.username.data), "success")
            return redirect(url_for('login'))
        flash(mensaje, "error")
    return render_template('login.html', title='Registrar cuenta', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        ok, mensaje, user = gestionar_users.gestionar_login(form.username.data, form.password.data, form.pin.data)
        if ok:
            login_user(user)   
            next_page = request.args.get('next')
            if not next_page or urlsplit(next_page).netloc != '':
                next_page = url_for('elegir_contacto')   
            flash(mensaje, "success")
            return redirect(next_page)
        else:
            flash(mensaje, "error")          
        
    return render_template('login.html', title='Iniciar sesión', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/adicion_contacto', methods=['GET', 'POST'])
@login_required
def adicion_contacto():
    form = ContactosForm()
    if form.validate_on_submit():
        ok, mensaje = gestionar_contactos.add_contacto(current_user,form.usuario_add.data)

        # Se ha añadido el contacto
        if not ok:
            flash(mensaje, "error")
        else: 
            flash(mensaje, "success")
        return redirect(url_for('adicion_contacto'))
    return render_template('adicion_contacto.html',title = "Añadir contactos", form=form)

@app.route('/elegir_contacto', methods=['GET','POST'])
@login_required
def elegir_contacto():

    contactos = gestionar_contactos.recuperar_contactos(current_user)
    form = ElegirContactoForm()
    form.usuario_hablar.choices = [(c, c) for c in contactos]
    if form.validate_on_submit():
        return redirect(url_for('chat', usuario_destino= form.usuario_hablar.data))
    return render_template('elegir_contacto.html', title="Abrir chat", form=form, contactos=contactos)

@app.route('/chat/<usuario_destino>', methods=['GET', 'POST'])
@login_required
def chat(usuario_destino):
    form = EnviarMensajeForm()
    ok, chats, mensaje = gestionar_mensajes.recibir_mensajes(current_user,usuario_destino)
    if not ok:
        flash(mensaje,"error")

    # Si no se consiguieron recibir los mensajes asumimos que no se pudieron enviar
    elif form.validate_on_submit():
        ok_envio, mensaje_envio = gestionar_mensajes.enviar_mensajes(current_user, usuario_destino,form.mensaje_enviar.data)
        if ok_envio:
            flash(mensaje_envio, "success")
            return redirect(url_for("chat", usuario_destino=usuario_destino, enviado=1))
        else:
            flash(mensaje_envio, "error")

    elif request.method == 'GET' and not request.args.get("enviado"):
        flash(mensaje, "success")

    return render_template('chats.html', title= 'Chat con: ' + str(usuario_destino), form=form, chats=chats, usuario_destino=usuario_destino)

@app.route('/chat/<usuario_destino>/mensajes')
@login_required
def mensajes_json(usuario_destino):
    # Pagina oculta que llama el server de forma periódica para ir actualizando los mensajes de la interfaz
    ok,chats, _ = gestionar_mensajes.recibir_mensajes(current_user, usuario_destino)
    if not ok:
        return jsonify([]), 400

    return jsonify(chats)