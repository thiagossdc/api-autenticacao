from flask import Flask, request, jsonify
from flask_jwt_extended import JWTManager, create_access_token, create_refresh_token, jwt_required, get_jwt, get_jwt_identity
from flask_bcrypt import Bcrypt
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_cors import CORS
from datetime import datetime, timedelta
import pyotp
import qrcode
import io
import base64
import uuid

app = Flask(__name__)

# Configurações
app.config['SECRET_KEY'] = 'sua_chave_secreta_super_segura_para_producao'
app.config['JWT_SECRET_KEY'] = 'chave_jwt_secreta_mude_isso'
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(minutes=30)
app.config['JWT_REFRESH_TOKEN_EXPIRES'] = timedelta(days=7)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///auth.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Inicialização de extensões
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)
limiter = Limiter(app=app, key_func=get_remote_address, storage_uri="memory://")
CORS(app)

# Modelos do banco
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    mfa_enabled = db.Column(db.Boolean, default=False)
    mfa_secret = db.Column(db.String(32))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class UserSession(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    token_jti = db.Column(db.String(36), unique=True, nullable=False)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_revoked = db.Column(db.Boolean, default=False)

# Callback para verificar token revogado
@jwt.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    jti = jwt_payload['jti']
    session = UserSession.query.filter_by(token_jti=jti).first()
    return session is None or session.is_revoked

# Criar tabelas
with app.app_context():
    db.create_all()

# Rotas
@app.route('/api/register', methods=['POST'])
@limiter.limit("5/minute")
def register():
    data = request.get_json()
    
    if User.query.filter_by(email=data['email']).first():
        return jsonify({"message": "Email já registrado"}), 400
    
    if User.query.filter_by(username=data['username']).first():
        return jsonify({"message": "Usuário já existe"}), 400
    
    password_hash = bcrypt.generate_password_hash(data['password']).decode('utf-8')
    
    user = User(
        email=data['email'],
        username=data['username'],
        password_hash=password_hash
    )
    
    db.session.add(user)
    db.session.commit()
    
    return jsonify({"message": "Usuário criado com sucesso", "user_id": user.id}), 201

@app.route('/api/login', methods=['POST'])
@limiter.limit("10/minute")
def login():
    data = request.get_json()
    user = User.query.filter_by(username=data['username']).first()
    
    if not user or not bcrypt.check_password_hash(user.password_hash, data['password']):
        return jsonify({"message": "Credenciais inválidas"}), 401
    
    if user.mfa_enabled:
        return jsonify({"message": "MFA requerido", "mfa_required": True}), 401
    
    jti = str(uuid.uuid4())
    
    access_token = create_access_token(identity=user.id, additional_claims={"jti": jti})
    refresh_token = create_refresh_token(identity=user.id, additional_claims={"jti": jti})
    
    session = UserSession(
        user_id=user.id,
        token_jti=jti,
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string
    )
    db.session.add(session)
    db.session.commit()
    
    return jsonify({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": 1800
    })

@app.route('/api/mfa/setup', methods=['GET'])
@jwt_required()
def mfa_setup():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    
    if user.mfa_enabled:
        return jsonify({"message": "MFA já está ativado"}), 400
    
    secret = pyotp.random_base32()
    user.mfa_secret = secret
    db.session.commit()
    
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=user.email, issuer_name="API Autenticação")
    
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    qr_base64 = base64.b64encode(buffered.getvalue()).decode()
    
    return jsonify({
        "secret": secret,
        "qr_code": f"data:image/png;base64,{qr_base64}"
    })

@app.route('/api/mfa/verify', methods=['POST'])
@jwt_required()
def mfa_verify():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    data = request.get_json()
    
    totp = pyotp.TOTP(user.mfa_secret)
    if not totp.verify(data['token']):
        return jsonify({"message": "Código inválido"}), 400
    
    user.mfa_enabled = True
    db.session.commit()
    
    return jsonify({"message": "MFA ativado com sucesso"})

@app.route('/api/mfa/disable', methods=['POST'])
@jwt_required()
def mfa_disable():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    
    user.mfa_enabled = False
    user.mfa_secret = None
    db.session.commit()
    
    return jsonify({"message": "MFA desativado com sucesso"})

@app.route('/api/sessions', methods=['GET'])
@jwt_required()
def get_sessions():
    user_id = get_jwt_identity()
    sessions = UserSession.query.filter_by(user_id=user_id, is_revoked=False).all()
    
    return jsonify([{
        "id": s.id,
        "ip_address": s.ip_address,
        "user_agent": s.user_agent,
        "created_at": s.created_at.isoformat(),
        "is_revoked": s.is_revoked
    } for s in sessions])

@app.route('/api/logout', methods=['POST'])
@jwt_required()
def logout():
    jti = get_jwt()['jti']
    session = UserSession.query.filter_by(token_jti=jti).first()
    
    if session:
        session.is_revoked = True
        db.session.commit()
    
    return jsonify({"message": "Logout realizado com sucesso"})

@app.route('/api/logout/all', methods=['POST'])
@jwt_required()
def logout_all():
    user_id = get_jwt_identity()
    sessions = UserSession.query.filter_by(user_id=user_id).all()
    
    for session in sessions:
        session.is_revoked = True
    db.session.commit()
    
    return jsonify({"message": "Todas as sessões foram encerradas"})

@app.route('/api/users/me', methods=['GET'])
@jwt_required()
def get_profile():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    
    return jsonify({
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "mfa_enabled": user.mfa_enabled,
        "created_at": user.created_at.isoformat()
    })

@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "timestamp": datetime.utcnow().isoformat()})

if __name__ == '__main__':
    print("\n✅ API de Autenticação iniciada com sucesso!")
    print("📡 Servidor rodando em http://localhost:5000")
    print("📚 Documentação e endpoints disponíveis")
    print("")
    app.run(debug=True, port=5000)