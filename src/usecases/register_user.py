from dataclasses import dataclass
from passlib.context import CryptContext

from src.domain.user import User, UserId, Email, PasswordHash
from src.ports.user_repository import UserRepository


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


@dataclass
class RegisterUserRequest:
    email: str
    username: str
    password: str


@dataclass
class RegisterUserResponse:
    user_id: str
    username: str
    email: str


class RegisterUserUseCase:
    def __init__(self, user_repository: UserRepository):
        self.user_repository = user_repository

    def execute(self, request: RegisterUserRequest) -> RegisterUserResponse:
        email = Email(request.email)
        
        if self.user_repository.exists_by_email(email):
            raise ValueError("Email já registrado")
        
        if self.user_repository.exists_by_username(request.username):
            raise ValueError("Nome de usuário já existe")
        
        password_hash = PasswordHash(pwd_context.hash(request.password[:72]))
        
        user = User(
            id=UserId.generate(),
            email=email,
            username=request.username,
            password_hash=password_hash
        )
        
        self.user_repository.save(user)
        
        return RegisterUserResponse(
            user_id=user.id.value,
            username=user.username,
            email=user.email.value
        )