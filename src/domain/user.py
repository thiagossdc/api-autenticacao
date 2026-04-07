from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from uuid import uuid4


@dataclass(frozen=True)
class UserId:
    value: str

    @classmethod
    def generate(cls) -> 'UserId':
        return cls(str(uuid4()))


@dataclass(frozen=True)
class Email:
    value: str

    def __post_init__(self):
        if '@' not in self.value:
            raise ValueError("Email inválido")


@dataclass(frozen=True)
class PasswordHash:
    value: str


@dataclass(frozen=True)
class MFASecret:
    value: str


@dataclass
class User:
    id: UserId
    email: Email
    username: str
    password_hash: PasswordHash
    mfa_enabled: bool = False
    mfa_secret: Optional[MFASecret] = None
    created_at: datetime = field(default_factory=datetime.utcnow)

    def enable_mfa(self, secret: MFASecret) -> None:
        self.mfa_secret = secret
        self.mfa_enabled = True

    def disable_mfa(self) -> None:
        self.mfa_secret = None
        self.mfa_enabled = False