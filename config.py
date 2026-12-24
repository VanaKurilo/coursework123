import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Конфигурация защищённой ИС «Центр спортивной медицины» (SportMed, 2026)."""

    SECRET_KEY = os.getenv('SECRET_KEY', 'sportmed-dev-secret-key-change-in-env-2026')
    SQLALCHEMY_DATABASE_URI = os.getenv(
        'DATABASE_URL',
        'postgresql://sportmed_user:sportmed_pass_2026@localhost:5432/sportmed_db',
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Время жизни сессионного токена в PostgreSQL (user_sessions)
    SESSION_TOKEN_LIFETIME_MINUTES = int(os.getenv('SESSION_TOKEN_LIFETIME_MINUTES', '5'))
    OWNER_SESSION_LIFETIME_MINUTES = int(os.getenv('OWNER_SESSION_LIFETIME_MINUTES', '15'))

    # Политика защиты от перебора паролей (брутфорса)
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    LOGIN_LOCKOUT_MINUTES = 5

    # Параметры cookie сессии
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', '0') == '1'

    # Защита от CSRF, ограничение частоты сообщений в чате и размера запроса
    WTF_CSRF_ENABLED = True
    CHAT_RATE_LIMIT_SECONDS = 3
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024
