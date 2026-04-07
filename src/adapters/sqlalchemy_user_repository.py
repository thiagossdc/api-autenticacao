from typing import Optional
from sqlalchemy import create_engine, Column, String, Boolean, DateTime
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from src.domain.user import User, UserId, Email, PasswordHash, MFASecret
from src.ports.user_repository import UserRepository


Base = declarative_base()


class UserModel(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True)
    email = Column(String, unique=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    mfa_enabled = Column(Boolean, default=False)
    mfa_secret = Column(String, nullable=True)
    created_at = Column(DateTime)


class SqlAlchemyUserRepository(UserRepository):
    def __init__(self, database_url: str = "sqlite:///./auth.db"):
        self.engine = create_engine(database_url, connect_args={"check_same_thread": False})
        SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        self.db = SessionLocal()
        Base.metadata.create_all(bind=self.engine)

    def save(self, user: User) -> None:
        db_user = UserModel(
            id=user.id.value,
            email=user.email.value,
            username=user.username,
            password_hash=user.password_hash.value,
            mfa_enabled=user.mfa_enabled,
            mfa_secret=user.mfa_secret.value if user.mfa_secret else None,
            created_at=user.created_at
        )
        
        existing = self.db.query(UserModel).filter(UserModel.id == user.id.value).first()
        if existing:
            existing.email = db_user.email
            existing.username = db_user.username
            existing.password_hash = db_user.password_hash
            existing.mfa_enabled = db_user.mfa_enabled
            existing.mfa_secret = db_user.mfa_secret
        else:
            self.db.add(db_user)
        
        self.db.commit()

    def find_by_id(self, user_id: UserId) -> Optional[User]:
        db_user = self.db.query(UserModel).filter(UserModel.id == user_id.value).first()
        return self._to_domain(db_user) if db_user else None

    def find_by_email(self, email: Email) -> Optional[User]:
        db_user = self.db.query(UserModel).filter(UserModel.email == email.value).first()
        return self._to_domain(db_user) if db_user else None

    def find_by_username(self, username: str) -> Optional[User]:
        db_user = self.db.query(UserModel).filter(UserModel.username == username).first()
        return self._to_domain(db_user) if db_user else None

    def exists_by_email(self, email: Email) -> bool:
        return self.db.query(UserModel).filter(UserModel.email == email.value).first() is not None

    def exists_by_username(self, username: str) -> bool:
        return self.db.query(UserModel).filter(UserModel.username == username).first() is not None

    def _to_domain(self, db_user: UserModel) -> User:
        return User(
            id=UserId(db_user.id),
            email=Email(db_user.email),
            username=db_user.username,
            password_hash=PasswordHash(db_user.password_hash),
            mfa_enabled=db_user.mfa_enabled,
            mfa_secret=MFASecret(db_user.mfa_secret) if db_user.mfa_secret else None,
            created_at=db_user.created_at
        )