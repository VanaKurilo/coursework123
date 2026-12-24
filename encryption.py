import hashlib
import hmac
import os
import re
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

load_dotenv()

ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY')
if not ENCRYPTION_KEY:
    ENCRYPTION_KEY = Fernet.generate_key().decode()
    print(f'[WARN] ENCRYPTION_KEY не задан в .env. Временный ключ: {ENCRYPTION_KEY}')

HMAC_SECRET_KEY = os.getenv('HMAC_SECRET_KEY') or os.getenv('SECRET_KEY') or 'sportmed-hmac-dev-key-2026'

fernet = Fernet(ENCRYPTION_KEY.encode('utf-8'))


def encrypt_data(data: str | None) -> str | None:
    """Симметричное шифрование строки (Fernet: AES-128-CBC + HMAC-SHA256)."""
    if data is None or data == '':
        return None
    return fernet.encrypt(str(data).encode('utf-8')).decode('utf-8')


def decrypt_data(token: str | None) -> str | None:
    """Расшифровка Fernet-токена. При ошибке ключа возвращает заглушку."""
    if token is None or token == '':
        return None
    try:
        return fernet.decrypt(str(token).encode('utf-8')).decode('utf-8')
    except (InvalidToken, ValueError, TypeError):
        return '[ошибка расшифровки]'


def compute_hmac(payload: str) -> str:
    """Вычисление имитовставки HMAC-SHA256 для контроля целостности телеметрии."""
    return hmac.new(
        HMAC_SECRET_KEY.encode('utf-8'),
        payload.encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()


def verify_hmac(payload: str, signature: str | None) -> bool:
    """Константно-временная проверка подписи HMAC-SHA256."""
    if not signature:
        return False
    expected = compute_hmac(payload)
    return hmac.compare_digest(expected, signature)


def mask_phone(phone: str | None) -> str:
    """Обезличивание номера телефона: +7(910)***-**-04."""
    if not phone:
        return '—'
    digits = re.sub(r'\D', '', phone)
    if len(digits) >= 11:
        code = digits[1:4]
        last = digits[-2:]
        return f'+7({code})***-**-{last}'
    if len(digits) >= 4:
        return f'***-**-{digits[-2:]}'
    return '***'


def mask_athlete_name(full_name: str | None) -> str:
    """Псевдонимизация ФИО спортсмена для обезличенных экранов: «Артём С.»."""
    if not full_name:
        return 'Спортсмен'
    parts = full_name.strip().split()
    if len(parts) >= 2:
        surname_initial = parts[0][0].upper()
        first_name = parts[1]
        return f'{first_name} {surname_initial}.'
    return parts[0]
