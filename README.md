# SentinelAPI Backend

A secure API management, security, and monitoring platform built with FastAPI.

## Technology Stack

- Python 3.12+
- FastAPI
- PostgreSQL
- SQLAlchemy
- Redis
- JWT authentication
- Argon2 password hashing
- Docker

## Features

- JWT authentication and role-based access control
- API key creation, revocation, and rotation
- Hashed API key storage
- IP-based and API-key-based rate limiting
- Request monitoring and metrics
- Security event tracking
- Audit logging
- Organization management
- User management
- Configurable platform settings
- PostgreSQL and Redis health checks

## Requirements

- Python 3.12+
- PostgreSQL
- Redis

## Installation

Clone the repository:

    git clone https://github.com/Eminetur/SentinelAPI-Backend.git
    cd SentinelAPI-Backend

Create a virtual environment:

    python3.12 -m venv .venv
    source .venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

Create your environment file:

    cp .env.example .env

Configure your database, Redis connection, secret key, and administrator credentials in `.env`.

Start the development server:

    uvicorn app.main:app --reload --port 8001

## API Documentation

When the server is running:

- Swagger UI: http://localhost:8001/docs
- OpenAPI: http://localhost:8001/openapi.json
- Health: http://localhost:8001/health

## Environment Configuration

See `.env.example` for the required variables.

Never commit real credentials, secret keys, or `.env` files.

## Docker

Build the image:

    docker build -t sentinelapi-backend .

Run the container:

    docker run --env-file .env -p 8001:8000 sentinelapi-backend

PostgreSQL and Redis must be reachable using the connection URLs configured in `.env`.

## Security

- Passwords are hashed using Argon2.
- API keys are stored as hashes.
- Administrative operations are role-restricted.
- Rate limits are configurable.
- Sensitive authentication credentials are not intended to be stored in audit logs.

This is a portfolio project. Additional security review and deployment hardening are required before production use.
