from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime, timedelta
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session, relationship
from dotenv import load_dotenv
import os
import pyotp
import qrcode
import io
import base64
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

load_dotenv()

# Configurações
SECRET_KEY = os.getenv("SECRET_KEY", "sua_chave_secreta_super_segura_mude_em_producao")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

# Inicialização
app = FastAPI(
    title="API de Autenticação e Autorização",
    description="API completa com OAuth2, JWT, MFA e gerenciamento de sessões",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Limiter de taxa
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Segurança
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# Banco de Dados SQLite (facilita teste)
SQLALCHEMY_DATABASE_URL = "sqlite:///./auth.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Modelos do Banco de Dados
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    username = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    is_active = Column(Boolean, default=True)
    mfa_enabled = Column(Boolean, default=False)
    mfa_secret = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    sessions = relationship("Session", back_populates="user")

class Session(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    token_jti = Column(String, unique=True, index=True)
    refresh_token = Column(String, unique=True, index=True)
    ip_address = Column(String)
    user_agent = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime)
    is_revoked = Column(Boolean, default=False)

    user = relationship("User", back_populates="sessions")

Base.metadata.create_all(bind=engine)

# Dependências
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Schemas Pydantic
class UserCreate(BaseModel):
    email: EmailStr
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int

class TokenData(BaseModel):
    username: str | None = None
    jti: str | None = None

class MFAVerify(BaseModel):
    token: str

class MFASetupResponse(BaseModel):
    secret: str
    qr_code: str

class SessionResponse(BaseModel):
    id: int
    ip_address: str
    user_agent: str
    created_at: datetime
    expires_at: datetime
    is_revoked: bool

# Funções Auxiliares
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def get_user(db: Session, username: str):
    return db.query(User).filter(User.username == username).first()

def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Não foi possível validar as credenciais",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        jti: str = payload.get("jti")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username, jti=jti)
        
        # Verificar se sessão não foi revogada
        session = db.query(Session).filter(Session.token_jti == jti).first()
        if not session or session.is_revoked:
            raise credentials_exception
            
    except JWTError:
        raise credentials_exception
    user = get_user(db, username=token_data.username)
    if user is None:
        raise credentials_exception
    return user

# Endpoints
@app.post("/register", status_code=status.HTTP_201_CREATED, tags=["Autenticação"])
@limiter.limit("5/minute")
async def register(request: Request, user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.email == user.email).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Email já registrado")
    
    db_user = db.query(User).filter(User.username == user.username).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Nome de usuário já existe")
    
    hashed_password = get_password_hash(user.password)
    db_user = User(
        email=user.email,
        username=user.username,
        hashed_password=hashed_password
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    
    return {"message": "Usuário criado com sucesso", "user_id": db_user.id}

@app.post("/login", response_model=Token, tags=["Autenticação"])
@limiter.limit("10/minute")
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = get_user(db, username=form_data.username)
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuário ou senha incorretos",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA requerido",
            headers={"WWW-Authenticate": "Bearer", "MFA-Required": "true"},
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    import uuid
    jti = str(uuid.uuid4())
    
    access_token = create_access_token(
        data={"sub": user.username, "jti": jti}, expires_delta=access_token_expires
    )
    
    refresh_token = str(uuid.uuid4())
    session = Session(
        user_id=user.id,
        token_jti=jti,
        refresh_token=refresh_token,
        ip_address=request.client.host,
        user_agent=request.headers.get("User-Agent"),
        expires_at=datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    )
    db.add(session)
    db.commit()
    
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }

@app.post("/mfa/setup", response_model=MFASetupResponse, tags=["MFA"])
async def setup_mfa(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA já está ativado")
    
    secret = pyotp.random_base32()
    current_user.mfa_secret = secret
    db.commit()
    
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=current_user.email, issuer_name="API Autenticação")
    
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    qr_base64 = base64.b64encode(buffered.getvalue()).decode()
    
    return {"secret": secret, "qr_code": f"data:image/png;base64,{qr_base64}"}

@app.post("/mfa/verify", tags=["MFA"])
async def verify_mfa(mfa_data: MFAVerify, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    totp = pyotp.TOTP(current_user.mfa_secret)
    if not totp.verify(mfa_data.token):
        raise HTTPException(status_code=400, detail="Código inválido")
    
    current_user.mfa_enabled = True
    db.commit()
    return {"message": "MFA ativado com sucesso"}

@app.post("/mfa/disable", tags=["MFA"])
async def disable_mfa(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    db.commit()
    return {"message": "MFA desativado com sucesso"}

@app.get("/sessions", response_model=list[SessionResponse], tags=["Sessões"])
async def get_sessions(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sessions = db.query(Session).filter(Session.user_id == current_user.id, Session.is_revoked == False).all()
    return sessions

@app.post("/logout", tags=["Sessões"])
async def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    token = await oauth2_scheme(request)
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        jti = payload.get("jti")
        session = db.query(Session).filter(Session.token_jti == jti).first()
        if session:
            session.is_revoked = True
            db.commit()
    except JWTError:
        pass
    
    return {"message": "Logout realizado com sucesso"}

@app.post("/logout/all", tags=["Sessões"])
async def logout_all(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sessions = db.query(Session).filter(Session.user_id == current_user.id).all()
    for session in sessions:
        session.is_revoked = True
    db.commit()
    return {"message": "Todas as sessões foram encerradas"}

@app.get("/users/me", tags=["Usuários"])
async def read_users_me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "mfa_enabled": current_user.mfa_enabled,
        "created_at": current_user.created_at
    }

@app.get("/health", tags=["Sistema"])
async def health_check():
    return {"status": "ok", "timestamp": datetime.utcnow()}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)