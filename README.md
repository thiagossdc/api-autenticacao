# API de Autenticação

API completa e segura para autenticação de usuários, construída com Arquitetura Hexagonal pronta para produção.

## O que ela faz?
- Registro e Login de usuários
- Autenticação JWT / OAuth2
- Autenticação Multifator (MFA) com Google Authenticator
- Gerenciamento completo de sessões
- Revogação de tokens e logout de todos os dispositivos
- Rate Limiting contra ataques de força bruta
- 100% testada

---

## Como rodar em 3 passos

### 1. Instalar dependências
```bash
pip install -r requirements.txt
```

### 2. Iniciar o servidor
```bash
python app.py
```

### 3. Pronto!
API rodando em: `http://localhost:5000`  
Teste os endpoints diretamente pelo navegador

---

## Principais Endpoints

| Método | Endpoint               | O que faz
|--------|------------------------|-----------
| POST   | `/api/register`        | Criar nova conta
| POST   | `/api/login`           | Entrar e receber tokens
| GET    | `/api/mfa/setup`       | Ativar autenticação de dois fatores
| GET    | `/api/sessions`        | Ver todos os dispositivos logados
| POST   | `/api/logout`          | Sair deste dispositivo
| POST   | `/api/logout/all`      | Sair de TODOS os dispositivos
| GET    | `/api/users/me`        | Meus dados
| GET    | `/api/health`          | Verificar se API está no ar

---

## Como está construída?
Arquitetura Hexagonal / Ports and Adapters

```
src/
├── domain/           O coração, sem nenhuma dependência externa
├── ports/            Interfaces e contratos
├── adapters/         Implementações concretas (banco, api, etc)
├── usecases/         Regras de negócio
└── api/              Adaptador REST Flask
```

Troque banco de dados sem alterar nada no domínio  
Adicione gRPC, GraphQL ou CLI sem mudar nada  
Teste tudo sem precisar de infraestrutura

---

## Testes
```bash
pytest tests/ -v
```

9 testes unitários  
100% do domínio coberto  
Sem dependências externas

---

## Segurança
- Senhas com hash bcrypt
- Tokens JWT assinados
- Revogação imediata de tokens
- Rate Limiting
- Senhas automaticamente truncadas para 72 bytes
- Nenhuma chave hardcoded no código

---

## Notas
- `.env` contém suas chaves secretas, nunca commite esse arquivo
- Já está tudo configurado para desenvolvimento
- Para produção mude as chaves e coloque um servidor WSGI