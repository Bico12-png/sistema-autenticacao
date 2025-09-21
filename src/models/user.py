from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
import hashlib
import random
import string

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    hwid = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    is_paused = db.Column(db.Boolean, default=False)
    last_login = db.Column(db.DateTime, nullable=True)
    login_count = db.Column(db.Integer, default=0)

    def __repr__(self):
        return f'<User {self.username}>'

    def set_password(self, password):
        self.password = hashlib.sha256(password.encode()).hexdigest()

    def check_password(self, password):
        return self.password == hashlib.sha256(password.encode()).hexdigest()

    def is_expired(self):
        return datetime.utcnow() > self.expires_at

    def should_be_deleted(self):
        # Apagar usuário 1 dia após expirar
        if self.is_expired():
            return datetime.utcnow() > (self.expires_at + timedelta(days=1))
        return False

    def can_login(self):
        return self.is_active and not self.is_paused and not self.is_expired()

    def record_login(self, hwid=None):
        if hwid and not self.hwid:
            self.hwid = hwid
        self.last_login = datetime.utcnow()
        self.login_count += 1

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'hwid': self.hwid,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'expires_at': self.expires_at.isoformat() if self.expires_at else None,
            'is_active': self.is_active,
            'is_paused': self.is_paused,
            'last_login': self.last_login.isoformat() if self.last_login else None,
            'login_count': self.login_count,
            'is_expired': self.is_expired(),
            'can_login': self.can_login()
        }

    @staticmethod
    def generate_random_credentials():
        username = ''.join(random.choices(string.ascii_lowercase + string.digits, k=4))
        password = ''.join(random.choices(string.ascii_lowercase + string.digits, k=4))
        return username, password

class AdminUser(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password = hashlib.sha256(password.encode()).hexdigest()

    def check_password(self, password):
        return self.password == hashlib.sha256(password.encode()).hexdigest()

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
