import hashlib
import json
from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

from extensions import db
from encryption import (
    encrypt_data,
    decrypt_data,
    compute_hmac,
    verify_hmac,
    mask_phone,
)

# Пять уровней ролевой модели RBAC
ROLES = ('guest', 'client', 'worker', 'admin', 'owner')


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    """Учетная запись пользователя ИС SportMed (спортсмен, тренер-врач, администратор, владелец)."""

    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='client')  # client / worker / admin / owner

    # Телефон хранится в зашифрованном виде (Fernet AES-128-CBC + HMAC)
    _phone = db.Column('phone', db.String(512))

    # Защита от перебора паролей (брутфорса)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    @property
    def phone(self):
        return decrypt_data(self._phone)

    @phone.setter
    def phone(self, value):
        self._phone = encrypt_data(value)

    @property
    def masked_phone(self):
        return mask_phone(self.phone)

    def set_password(self, password: str):
        # Явно фиксируем алгоритм PBKDF2-HMAC-SHA256 с автоматической солью
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256:600000', salt_length=16)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_locked(self) -> bool:
        return self.locked_until is not None and self.locked_until > utc_now()

    @property
    def is_admin(self) -> bool:
        return self.role in ('admin', 'owner')

    @property
    def is_owner(self) -> bool:
        return self.role == 'owner'

    @property
    def role_label(self) -> str:
        return {
            'guest': 'Гость',
            'client': 'Спортсмен',
            'worker': 'Тренер-врач',
            'admin': 'Администратор',
            'owner': 'Владелец',
        }.get(self.role, self.role)

    def can_manage_user(self, target_user) -> bool:
        """
        Иерархия управления паролями:
        - owner управляет всеми учетными записями;
        - admin управляет собой и ролями client / worker, но не другими admin и owner.
        """
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False

    def can_delete_user(self, target_user) -> bool:
        if self.role == 'owner':
            return target_user.id != self.id
        if self.role == 'admin':
            if target_user.id == self.id:
                return False
            return target_user.role not in ('admin', 'owner')
        return False

    def can_logout_user(self, target_user) -> bool:
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False


class MedProgram(db.Model):
    """Программа спортивно-медицинского сопровождения по дисциплине."""

    __tablename__ = 'med_programs'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    sport_discipline = db.Column(db.String(60), nullable=False, index=True)
    intensity_level = db.Column(db.String(30), nullable=False)
    checkup_schedule = db.Column(db.String(120), nullable=False)
    lead_coach_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    max_athletes = db.Column(db.Integer, nullable=False, default=20)
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    lead_coach = db.relationship('User', foreign_keys=[lead_coach_id], backref='led_programs')


class AthleteProfile(db.Model):
    """Медицинский профиль спортсмена (защита ПДн и врачебной тайны по 152-ФЗ и 323-ФЗ)."""

    __tablename__ = 'athlete_profiles'

    id = db.Column(db.Integer, primary_key=True)
    anonymized_code = db.Column(db.String(20), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), unique=True, nullable=False, index=True)
    coach_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    program_id = db.Column(db.Integer, db.ForeignKey('med_programs.id'), nullable=False, index=True)
    sport_rank = db.Column(db.String(40), nullable=False)
    birth_year = db.Column(db.Integer, nullable=False)

    # Конфиденциальные медицинские данные хранятся в БД в зашифрованном виде (Fernet)
    _medical_card = db.Column('medical_card_enc', db.String(512), nullable=False)
    _allergies = db.Column('allergies_enc', db.Text)

    resting_hr_norm = db.Column(db.Integer, nullable=False, default=56)
    max_hr_limit = db.Column(db.Integer, nullable=False, default=190)
    clearance_status = db.Column(db.String(20), nullable=False, default='cleared')  # cleared / restricted / suspended
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    user = db.relationship('User', foreign_keys=[user_id], backref=db.backref('athlete_profile', uselist=False))
    coach = db.relationship('User', foreign_keys=[coach_id], backref='assigned_athletes')
    program = db.relationship('MedProgram', backref='athletes')

    @property
    def medical_card(self):
        return decrypt_data(self._medical_card)

    @medical_card.setter
    def medical_card(self, value):
        self._medical_card = encrypt_data(value)

    @property
    def masked_medical_card(self):
        val = self.medical_card or ''
        if len(val) > 4:
            return '***-' + val[-4:]
        return '***'

    @property
    def allergies(self):
        return decrypt_data(self._allergies) or 'Не выявлено'

    @allergies.setter
    def allergies(self, value):
        self._allergies = encrypt_data(value) if value else None

    @property
    def public_label(self):
        return self.anonymized_code

    @property
    def clearance_label(self) -> str:
        return {
            'cleared': 'Допущен',
            'restricted': 'Ограничен',
            'suspended': 'Отстранён',
        }.get(self.clearance_status, self.clearance_status)

    @property
    def latest_telemetry(self):
        if not self.telemetry_records:
            return None
        return max(self.telemetry_records, key=lambda r: (r.measured_at, r.id))

    def can_access(self, user) -> bool:
        """Контроль горизонтального и вертикального доступа (анти-IDOR)."""
        if not user or not getattr(user, 'is_authenticated', False):
            return False
        if user.is_admin:
            return True
        if user.role == 'client' and self.user_id == user.id:
            return True
        if user.role == 'worker' and self.coach_id == user.id:
            return True
        return False


class TelemetryRecord(db.Model):
    """Запись биометрической телеметрии спортсмена (Fernet + HMAC-SHA256)."""

    __tablename__ = 'telemetry_records'

    id = db.Column(db.Integer, primary_key=True)
    athlete_id = db.Column(db.Integer, db.ForeignKey('athlete_profiles.id', ondelete='CASCADE'), nullable=False, index=True)
    recorded_by_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    measured_at = db.Column(db.DateTime, nullable=False, index=True)
    heart_rate_bpm = db.Column(db.Integer, nullable=False)
    spo2_percent = db.Column(db.Float, nullable=False)
    vo2_max = db.Column(db.Float, nullable=False)
    recovery_index = db.Column(db.Integer, nullable=False)
    overload_flag = db.Column(db.Boolean, nullable=False, default=False)

    # Расширенные биометрические метрики и врачебная заметка (Fernet)
    _metrics_enc = db.Column('metrics_enc', db.Text)
    _medical_note_enc = db.Column('medical_note_enc', db.Text)

    # Имитовставка HMAC-SHA256 для контроля целостности записи телеметрии
    hmac_signature = db.Column(db.String(128), nullable=False, default='')
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    athlete = db.relationship('AthleteProfile', backref=db.backref('telemetry_records', cascade='all, delete-orphan'))
    recorded_by = db.relationship('User', foreign_keys=[recorded_by_id])

    @property
    def metrics_detail(self) -> dict:
        raw = decrypt_data(self._metrics_enc)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except (ValueError, TypeError):
            return {}

    @metrics_detail.setter
    def metrics_detail(self, value: dict | None):
        if not value:
            self._metrics_enc = None
        else:
            self._metrics_enc = encrypt_data(json.dumps(value, sort_keys=True, ensure_ascii=False))

    @property
    def medical_note(self) -> str:
        return decrypt_data(self._medical_note_enc) or ''

    @medical_note.setter
    def medical_note(self, value: str | None):
        self._medical_note_enc = encrypt_data(value) if value else None

    def _signature_payload(self) -> str:
        return '|'.join([
            str(self.athlete_id),
            self.measured_at.isoformat() if self.measured_at else '',
            str(self.heart_rate_bpm),
            f'{float(self.spo2_percent):.1f}',
            f'{float(self.vo2_max):.1f}',
            str(self.recovery_index),
            json.dumps(self.metrics_detail, sort_keys=True, ensure_ascii=False),
            self.medical_note or '',
        ])

    def sign(self):
        self.hmac_signature = compute_hmac(self._signature_payload())

    def verify_integrity(self) -> bool:
        return verify_hmac(self._signature_payload(), self.hmac_signature)


class TrainingLoad(db.Model):
    """План и факт тренировочной нагрузки спортсмена (метод session-RPE)."""

    __tablename__ = 'training_loads'

    id = db.Column(db.Integer, primary_key=True)
    athlete_id = db.Column(db.Integer, db.ForeignKey('athlete_profiles.id', ondelete='CASCADE'), nullable=False, index=True)
    coach_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    session_date = db.Column(db.DateTime, nullable=False, index=True)
    load_type = db.Column(db.String(40), nullable=False)
    duration_min = db.Column(db.Integer, nullable=False)
    target_hr_zone = db.Column(db.String(30), nullable=False)
    rpe_score = db.Column(db.Integer, nullable=False)
    load_units = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='planned')  # planned / completed / adjusted / cancelled
    coach_comment = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    athlete = db.relationship('AthleteProfile', backref=db.backref('training_loads', cascade='all, delete-orphan'))
    coach = db.relationship('User', foreign_keys=[coach_id])

    @property
    def status_label(self) -> str:
        return {
            'planned': 'Запланирована',
            'completed': 'Выполнена',
            'adjusted': 'Скорректирована',
            'cancelled': 'Отменена',
        }.get(self.status, self.status)


class CoachMessage(db.Model):
    """Защищённый чат между спортсменом и закреплённым тренером-врачом (Fernet)."""

    __tablename__ = 'coach_messages'

    id = db.Column(db.Integer, primary_key=True)
    athlete_id = db.Column(db.Integer, db.ForeignKey('athlete_profiles.id', ondelete='CASCADE'), nullable=False, index=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    _content_enc = db.Column('content_enc', db.Text, nullable=False)
    is_read = db.Column(db.Boolean, nullable=False, default=False)
    sent_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    athlete = db.relationship('AthleteProfile', backref=db.backref('messages', cascade='all, delete-orphan'))
    sender = db.relationship('User', foreign_keys=[sender_id])
    recipient = db.relationship('User', foreign_keys=[recipient_id])

    @property
    def content(self) -> str:
        return decrypt_data(self._content_enc) or ''

    @content.setter
    def content(self, value: str):
        self._content_enc = encrypt_data(value)


class UserSession(db.Model):
    """Серверные сессии авторизации с токенами ограниченного срока жизни (5 мин / 15 мин для owner)."""

    __tablename__ = 'user_sessions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    token = db.Column(db.String(128), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))

    user = db.relationship('User', backref=db.backref('sessions', cascade='all, delete-orphan', lazy='dynamic'))

    def is_expired(self) -> bool:
        return utc_now() > self.expires_at

    @property
    def remaining_seconds(self) -> int:
        rem = (self.expires_at - utc_now()).total_seconds()
        return max(0, int(rem))

    @property
    def remaining_str(self) -> str:
        if not self.is_active:
            return 'Отозвана'
        rem = self.remaining_seconds
        if rem <= 0:
            return 'Истекла'
        mins = rem // 60
        secs = rem % 60
        return f'{mins} мин {secs:02d} сек'

    @property
    def masked_token(self) -> str:
        if not self.token or len(self.token) < 16:
            return '***'
        return f'{self.token[:10]}...{self.token[-6:]}'


class AuditLog(db.Model):
    """Неизменяемый журнал аудита ИБ с цепочкой хешей SHA-256 (Hash Chaining)."""

    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    username_snapshot = db.Column(db.String(80), nullable=False, default='guest')
    action = db.Column(db.String(60), nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False, default='INFO')  # INFO / WARNING / ALERT
    ip_address = db.Column(db.String(64), default='127.0.0.1')
    details = db.Column(db.Text, nullable=False, default='')
    prev_hash = db.Column(db.String(64), nullable=False)
    curr_hash = db.Column(db.String(64), nullable=False, index=True)

    user = db.relationship('User', foreign_keys=[user_id])

    @staticmethod
    def _calc_hash(prev_hash: str, timestamp: datetime, username: str, action: str, status: str, ip: str, details: str) -> str:
        payload = json.dumps(
            {
                'prev_hash': prev_hash,
                'timestamp': timestamp.isoformat(timespec='microseconds'),
                'username': username,
                'action': action,
                'status': status,
                'ip': ip,
                'details': details,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    @classmethod
    def log_event(cls, action: str, details: str = '', status: str = 'INFO', user=None, ip_address: str | None = None, commit: bool = True):
        last = cls.query.order_by(cls.id.desc()).first()
        prev_hash = last.curr_hash if last else '0' * 64
        ts = utc_now()
        username = getattr(user, 'username', None) or 'guest'
        uid = getattr(user, 'id', None)
        ip = (ip_address or '127.0.0.1')[:64]
        curr_hash = cls._calc_hash(prev_hash, ts, username, action, status, ip, details)
        entry = cls(
            timestamp=ts,
            user_id=uid,
            username_snapshot=username,
            action=action,
            status=status,
            ip_address=ip,
            details=details,
            prev_hash=prev_hash,
            curr_hash=curr_hash,
        )
        db.session.add(entry)
        if commit:
            db.session.commit()
        return entry

    @classmethod
    def verify_chain(cls) -> tuple[bool, int, str]:
        entries = cls.query.order_by(cls.id.asc()).all()
        expected_prev = '0' * 64
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return False, entry.id, f'Нарушена связь prev_hash в записи #{entry.id}'
            recomputed = cls._calc_hash(
                entry.prev_hash,
                entry.timestamp,
                entry.username_snapshot,
                entry.action,
                entry.status,
                entry.ip_address or '127.0.0.1',
                entry.details or '',
            )
            if entry.curr_hash != recomputed:
                return False, entry.id, f'Обнаружена модификация данных в записи #{entry.id}'
            expected_prev = entry.curr_hash
        return True, len(entries), f'Проверено записей: {len(entries)}. Целостность цепочки SHA-256 подтверждена.'
