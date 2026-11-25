from flask import Flask
from config import Config
from flask_sqlalchemy import SQLAlchemy
from  flask_migrate import Migrate
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from pathlib import Path
import logging
app = Flask(__name__)
app.config.from_object(Config)
BASE_DIR = Path(app.root_path)
db = SQLAlchemy(app)
migrate = Migrate(app, db)
login = LoginManager(app)
#Te redirige a login si no hay sesión iniciada
login.login_view = 'login'
logging.basicConfig(level=logging.INFO)
app.logger.setLevel(logging.INFO)
logger = app.logger
login.login_message = "Inicia sesión para acceder a esta página"
csrf = CSRFProtect(app)

from app import routes, models