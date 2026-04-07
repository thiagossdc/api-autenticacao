import pytest
from unittest.mock import Mock

from src.usecases.register_user import RegisterUserUseCase, RegisterUserRequest
from src.ports.user_repository import UserRepository
from src.domain.user import Email


class TestRegisterUserUseCase:
    def test_register_new_user_success(self):
        mock_repo = Mock(spec=UserRepository)
        mock_repo.exists_by_email.return_value = False
        mock_repo.exists_by_username.return_value = False
        
        use_case = RegisterUserUseCase(mock_repo)
        
        request = RegisterUserRequest(
            email="novo@exemplo.com",
            username="novousuario",
            password="senha123"
        )
        
        response = use_case.execute(request)
        
        assert response.email == "novo@exemplo.com"
        assert response.username == "novousuario"
        mock_repo.save.assert_called_once()

    def test_register_user_duplicate_email(self):
        mock_repo = Mock(spec=UserRepository)
        mock_repo.exists_by_email.return_value = True
        
        use_case = RegisterUserUseCase(mock_repo)
        
        request = RegisterUserRequest(
            email="existente@exemplo.com",
            username="novousuario",
            password="senha123"
        )
        
        with pytest.raises(ValueError, match="Email já registrado"):
            use_case.execute(request)
            
        mock_repo.save.assert_not_called()

    def test_register_user_duplicate_username(self):
        mock_repo = Mock(spec=UserRepository)
        mock_repo.exists_by_email.return_value = False
        mock_repo.exists_by_username.return_value = True
        
        use_case = RegisterUserUseCase(mock_repo)
        
        request = RegisterUserRequest(
            email="novo@exemplo.com",
            username="usuario_existente",
            password="senha123"
        )
        
        with pytest.raises(ValueError, match="Nome de usuário já existe"):
            use_case.execute(request)
            
        mock_repo.save.assert_not_called()

    def test_password_is_hashed(self):
        mock_repo = Mock(spec=UserRepository)
        mock_repo.exists_by_email.return_value = False
        mock_repo.exists_by_username.return_value = False
        
        use_case = RegisterUserUseCase(mock_repo)
        
        request = RegisterUserRequest(
            email="novo@exemplo.com",
            username="novousuario",
            password="senha123"
        )
        
        use_case.execute(request)
        
        saved_user = mock_repo.save.call_args[0][0]
        assert saved_user.password_hash.value != "senha123"
        assert len(saved_user.password_hash.value) > 20