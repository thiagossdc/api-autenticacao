from abc import ABC, abstractmethod
from typing import Optional

from src.domain.user import User, UserId, Email


class UserRepository(ABC):
    @abstractmethod
    def save(self, user: User) -> None:
        pass
    
    @abstractmethod
    def find_by_id(self, user_id: UserId) -> Optional[User]:
        pass
    
    @abstractmethod
    def find_by_email(self, email: Email) -> Optional[User]:
        pass
    
    @abstractmethod
    def find_by_username(self, username: str) -> Optional[User]:
        pass
    
    @abstractmethod
    def exists_by_email(self, email: Email) -> bool:
        pass
    
    @abstractmethod
    def exists_by_username(self, username: str) -> bool:
        pass