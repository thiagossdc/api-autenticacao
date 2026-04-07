from flask import Blueprint, request, jsonify

from src.adapters.sqlalchemy_user_repository import SqlAlchemyUserRepository
from src.usecases.register_user import RegisterUserUseCase, RegisterUserRequest


api_bp = Blueprint('api', __name__)

# Injeção de Dependências
user_repository = SqlAlchemyUserRepository()
register_user_use_case = RegisterUserUseCase(user_repository)


@api_bp.route('/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        request_obj = RegisterUserRequest(
            email=data['email'],
            username=data['username'],
            password=data['password']
        )
        response = register_user_use_case.execute(request_obj)
        return jsonify(response.__dict__), 201
    except ValueError as e:
        return jsonify({"message": str(e)}), 400
    except Exception as e:
        return jsonify({"message": "Erro interno no servidor"}), 500


@api_bp.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "architecture": "hexagonal"})