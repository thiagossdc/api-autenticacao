import pytest
from datetime import datetime

from src.domain.user import User, UserId, Email, PasswordHash, MFASecret


class TestUserDomain:
    def test_create_valid_user(self):
        user_id = UserId.generate()
        email = Email("teste@exemplo.com")
        password_hash = PasswordHash("hash_valido")
        
        user = User(
            id=user_id,
            email=email,
            username="teste123",
            password_hash=password_hash
        )
        
        assert user.id == user_id
        assert user.email == email
        assert user.username == "teste123"
        assert not user.mfa_enabled
        assert user.mfa_secret is None
        assert isinstance(user.created_at, datetime)

    def test_email_validation(self):
        with pytest.raises(ValueError):
            Email("email-invalido")
            
        with pytest.raises(ValueError):
            Email("outro.email.invalido")

    def test_enable_mfa(self):
        user = User(
            id=UserId.generate(),
            email=Email("teste@exemplo.com"),
            username="teste",
            password_hash=PasswordHash("hash")
        )
        
        secret = MFASecret("ABCDEFGHIJKLMNOP")
        user.enable_mfa(secret)
        
        assert user.mfa_enabled is True
        assert user.mfa_secret == secret

    def test_disable_mfa(self):
        user = User(
            id=UserId.generate(),
            email=Email("teste@exemplo.com"),
            username="teste",
            password_hash=PasswordHash("hash"),
            mfa_enabled=True,
            mfa_secret=MFASecret("ABCDEFG")
        )
        
        user.disable_mfa()
        
        assert user.mfa_enabled is False
        assert user.mfa_secret is None

    def test_user_id_generation(self):
        id1 = UserId.generate()
        id2 = UserId.generate()
        
        assert id1 != id2
        assert isinstance(id1.value, str)
        assert len(id1.value) > 0