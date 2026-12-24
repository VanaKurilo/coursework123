import re
from datetime import datetime
from flask_wtf import FlaskForm
from wtforms import (
    StringField,
    PasswordField,
    SubmitField,
    TextAreaField,
    IntegerField,
    FloatField,
    DateTimeLocalField,
    SelectField,
)
from wtforms.validators import (
    DataRequired,
    Email,
    Length,
    NumberRange,
    Optional,
    EqualTo,
    ValidationError,
)

RESERVED_USERNAMES = {
    'admin', 'administrator', 'owner', 'root', 'system',
    'moderator', 'guest', 'support', 'security', 'sportmed',
}


def validate_strong_password(form, field):
    """Проверка сложности пароля: >=8 символов, заглавная, строчная, цифра."""
    pwd = field.data or ''
    if len(pwd) < 8:
        raise ValidationError('Пароль должен содержать не менее 8 символов.')
    if not re.search(r'[A-ZА-ЯЁ]', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну заглавную букву.')
    if not re.search(r'[a-zа-яё]', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну строчную букву.')
    if not re.search(r'\d', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну цифру.')
    if ' ' in pwd:
        raise ValidationError('Пароль не должен содержать пробелы.')


class RegisterForm(FlaskForm):
    """Форма регистрации спортсмена со строгой валидацией всех полей."""

    username = StringField(
        'Логин',
        validators=[
            DataRequired(message='Введите логин.'),
            Length(min=4, max=32, message='Логин должен быть длиной от 4 до 32 символов.'),
        ],
    )
    full_name = StringField(
        'ФИО спортсмена',
        validators=[
            DataRequired(message='Введите фамилию и имя.'),
            Length(min=5, max=120, message='ФИО должно содержать от 5 до 120 символов.'),
        ],
    )
    email = StringField(
        'Электронная почта (Email)',
        validators=[
            DataRequired(message='Введите email.'),
            Email(message='Введите корректный адрес электронной почты.'),
            Length(max=120),
        ],
    )
    phone = StringField(
        'Контактный телефон',
        validators=[DataRequired(message='Введите номер телефона.')],
    )
    password = PasswordField(
        'Пароль',
        validators=[
            DataRequired(message='Введите пароль.'),
            Length(min=8, max=64, message='Пароль должен быть от 8 до 64 символов.'),
            validate_strong_password,
        ],
    )
    confirm_password = PasswordField(
        'Подтверждение пароля',
        validators=[
            DataRequired(message='Повторите пароль.'),
            EqualTo('password', message='Пароли не совпадают.'),
        ],
    )
    submit = SubmitField('Зарегистрироваться')

    def validate_username(self, field):
        val = (field.data or '').strip()
        if val.isdigit():
            raise ValidationError('Логин не может состоять только из цифр.')
        if not re.match(r'^[A-Za-z][A-Za-z0-9_]{3,31}$', val):
            raise ValidationError(
                'Логин должен начинаться с латинской буквы и содержать только латиницу, цифры и знак «_».'
            )
        if val.lower() in RESERVED_USERNAMES:
            raise ValidationError('Этот логин зарезервирован системой. Выберите другой.')

    def validate_full_name(self, field):
        val = (field.data or '').strip()
        if re.search(r'\d', val):
            raise ValidationError('ФИО не может содержать цифры.')
        if not re.match(r'^[А-Яа-яЁё\s-]+$', val):
            raise ValidationError('ФИО должно быть заполнено на русском языке (кириллица, пробел, дефис).')
        if len(val.split()) < 2:
            raise ValidationError('Укажите как минимум фамилию и имя.')

    def validate_email(self, field):
        val = (field.data or '').strip()
        if ' ' in val:
            raise ValidationError('Email не должен содержать пробелы.')

    def validate_phone(self, field):
        val = re.sub(r'[\s\-\(\)]', '', field.data or '')
        if not re.match(r'^(\+7|8)\d{10}$', val):
            raise ValidationError('Телефон должен быть в формате +7XXXXXXXXXX или 8XXXXXXXXXX (11 цифр).')
        field.data = '+7' + val[-10:]

    def validate_password(self, field):
        pwd = (field.data or '').lower()
        username = (self.username.data or '').strip().lower()
        email_local = (self.email.data or '').strip().lower().split('@')[0]
        if username and len(username) >= 4 and username in pwd:
            raise ValidationError('Пароль не должен содержать ваш логин.')
        if email_local and len(email_local) >= 4 and email_local in pwd:
            raise ValidationError('Пароль не должен совпадать с частью email.')


class LoginForm(FlaskForm):
    """Форма входа по логину или email."""

    login_id = StringField(
        'Логин или Email',
        validators=[DataRequired(message='Введите логин или email.'), Length(max=120)],
    )
    password = PasswordField(
        'Пароль',
        validators=[DataRequired(message='Введите пароль.'), Length(max=128)],
    )
    submit = SubmitField('Войти в систему')


class ProgramSearchForm(FlaskForm):
    """Параметрический поиск медико-тренировочных программ (GET)."""

    sport_discipline = StringField(
        'Спортивная дисциплина',
        validators=[Optional(), Length(max=80)],
    )
    intensity_level = SelectField(
        'Уровень интенсивности',
        choices=[
            ('', 'Любая интенсивность'),
            ('Низкая', 'Низкая (восстановление)'),
            ('Средняя', 'Средняя (базовая)'),
            ('Высокая', 'Высокая (соревновательная)'),
            ('Пиковая', 'Пиковая (предельная)'),
        ],
        validators=[Optional()],
    )
    submit = SubmitField('Найти')


class AthleteProfileForm(FlaskForm):
    """Форма создания/привязки защищённой медицинской карты спортсмена."""

    user_id = SelectField('Учётная запись спортсмена', coerce=int, validators=[DataRequired()])
    coach_id = SelectField('Закреплённый спортивный врач / тренер', coerce=int, validators=[DataRequired()])
    program_id = SelectField('Программа подготовки', coerce=int, validators=[DataRequired()])
    sport_rank = SelectField(
        'Спортивный разряд / звание',
        choices=[
            ('I разряд', 'I разряд'),
            ('II разряд', 'II разряд'),
            ('III разряд', 'III разряд'),
            ('КМС', 'КМС'),
            ('МС', 'МС'),
            ('МСМК', 'МСМК'),
            ('ЗМС', 'ЗМС'),
            ('Любитель', 'Любитель'),
        ],
        validators=[DataRequired()],
    )
    birth_year = IntegerField(
        'Год рождения',
        validators=[
            DataRequired(message='Укажите год рождения.'),
            NumberRange(min=1990, max=2008, message='Допустимый год рождения: 1990–2008.'),
        ],
    )
    medical_card = StringField(
        'Номер медицинской карты (шифруется Fernet)',
        validators=[
            DataRequired(message='Укажите номер медицинской карты.'),
            Length(min=4, max=40, message='Номер карты должен содержать от 4 до 40 символов.'),
        ],
    )
    allergies = TextAreaField(
        'Аллергии и противопоказания (шифруются Fernet)',
        validators=[Optional(), Length(max=500)],
    )
    resting_hr_norm = IntegerField(
        'Норма ЧСС покоя (уд/мин)',
        default=56,
        validators=[
            DataRequired(message='Укажите норму ЧСС покоя.'),
            NumberRange(min=35, max=100, message='ЧСС покоя: от 35 до 100 уд/мин.'),
        ],
    )
    max_hr_limit = IntegerField(
        'Предельный порог ЧСС (уд/мин)',
        default=192,
        validators=[
            DataRequired(message='Укажите предельный порог ЧСС.'),
            NumberRange(min=150, max=220, message='Предел ЧСС: от 150 до 220 уд/мин.'),
        ],
    )
    clearance_status = SelectField(
        'Статус медицинского допуска',
        choices=[
            ('cleared', 'Допущен без ограничений'),
            ('restricted', 'Ограниченный допуск'),
            ('suspended', 'Временно отстранён'),
        ],
        validators=[DataRequired()],
    )
    submit = SubmitField('Сохранить карту спортсмена')

    def validate_max_hr_limit(self, field):
        if self.resting_hr_norm.data and field.data and field.data <= self.resting_hr_norm.data:
            raise ValidationError('Предельный порог ЧСС должен быть выше нормы ЧСС покоя.')


class TelemetryForm(FlaskForm):
    """Форма внесения физиологической телеметрии (Fernet + HMAC-SHA256)."""

    athlete_id = SelectField('Спортсмен', coerce=int, validators=[DataRequired()])
    measured_at = DateTimeLocalField(
        'Дата и время замера (2026)',
        format='%Y-%m-%dT%H:%M',
        default=lambda: datetime(2026, 12, 23, 10, 0),
        validators=[DataRequired(message='Укажите дату и время замера.')],
    )
    heart_rate_bpm = IntegerField(
        'ЧСС (уд/мин)',
        validators=[
            DataRequired(message='Введите значение ЧСС.'),
            NumberRange(min=35, max=220, message='ЧСС: от 35 до 220 уд/мин.'),
        ],
    )
    spo2_percent = FloatField(
        'SpO₂ (%)',
        validators=[
            DataRequired(message='Введите сатурацию SpO₂.'),
            NumberRange(min=70, max=100, message='SpO₂: от 70 до 100%.'),
        ],
    )
    vo2_max = FloatField(
        'VO₂ max (мл/кг/мин)',
        validators=[
            DataRequired(message='Введите показатель VO₂ max.'),
            NumberRange(min=20, max=95, message='VO₂ max: от 20 до 95 мл/кг/мин.'),
        ],
    )
    recovery_index = IntegerField(
        'Индекс восстановления (0–100)',
        validators=[
            DataRequired(message='Введите индекс восстановления.'),
            NumberRange(min=0, max=100, message='Индекс восстановления: от 0 до 100.'),
        ],
    )
    bp_sys = IntegerField(
        'АД систолическое (мм рт. ст.)',
        validators=[
            DataRequired(message='Введите систолическое АД.'),
            NumberRange(min=80, max=220, message='АД систолическое: от 80 до 220.'),
        ],
    )
    bp_dia = IntegerField(
        'АД диастолическое (мм рт. ст.)',
        validators=[
            DataRequired(message='Введите диастолическое АД.'),
            NumberRange(min=40, max=130, message='АД диастолическое: от 40 до 130.'),
        ],
    )
    lactate = FloatField(
        'Лактат (ммоль/л)',
        validators=[
            DataRequired(message='Введите уровень лактата.'),
            NumberRange(min=0.5, max=25.0, message='Лактат: от 0.5 до 25.0 ммоль/л.'),
        ],
    )
    hrv_ms = IntegerField(
        'HRV / вариабельность (мс)',
        validators=[
            DataRequired(message='Введите показатель HRV.'),
            NumberRange(min=10, max=200, message='HRV: от 10 до 200 мс.'),
        ],
    )
    medical_note = TextAreaField(
        'Врачебное заключение (шифруется Fernet, защита от XSS)',
        validators=[Optional(), Length(max=800)],
    )
    submit = SubmitField('Записать и подписать (HMAC-SHA256)')

    def validate_measured_at(self, field):
        if field.data and field.data.year != 2026:
            raise ValidationError('Дата замера должна относиться к 2026 году.')

    def validate_bp_dia(self, field):
        if self.bp_sys.data and field.data and field.data >= self.bp_sys.data:
            raise ValidationError('Диастолическое АД должно быть ниже систолического.')


class TrainingLoadForm(FlaskForm):
    """Форма планирования и учёта тренировочной нагрузки."""

    athlete_id = SelectField('Спортсмен', coerce=int, validators=[DataRequired()])
    session_date = DateTimeLocalField(
        'Дата и время тренировки (2026)',
        format='%Y-%m-%dT%H:%M',
        default=lambda: datetime(2026, 12, 23, 16, 0),
        validators=[DataRequired(message='Укажите дату и время тренировки.')],
    )
    load_type = SelectField(
        'Тип нагрузки',
        choices=[
            ('Аэробная', 'Аэробная'),
            ('Анаэробная', 'Анаэробная'),
            ('Интервальная', 'Интервальная'),
            ('Силовая', 'Силовая'),
            ('Восстановительная', 'Восстановительная'),
            ('Техническая', 'Техническая'),
        ],
        validators=[DataRequired()],
    )
    duration_min = IntegerField(
        'Длительность (мин)',
        validators=[
            DataRequired(message='Укажите длительность.'),
            NumberRange(min=10, max=360, message='Длительность: от 10 до 360 мин.'),
        ],
    )
    target_hr_zone = SelectField(
        'Целевая пульсовая зона',
        choices=[
            ('Z1 (50–60%)', 'Z1 (50–60% ЧСС макс)'),
            ('Z2 (60–70%)', 'Z2 (60–70% ЧСС макс)'),
            ('Z3 (70–80%)', 'Z3 (70–80% ЧСС макс)'),
            ('Z4 (80–90%)', 'Z4 (80–90% ЧСС макс)'),
            ('Z5 (90–100%)', 'Z5 (90–100% ЧСС макс)'),
        ],
        validators=[DataRequired()],
    )
    rpe_score = IntegerField(
        'Оценка тяжести RPE (1–10)',
        validators=[
            DataRequired(message='Укажите оценку RPE.'),
            NumberRange(min=1, max=10, message='RPE: от 1 до 10.'),
        ],
    )
    status = SelectField(
        'Статус выполнения',
        choices=[
            ('planned', 'Запланирована'),
            ('completed', 'Выполнена'),
            ('adjusted', 'Скорректирована врачом'),
            ('cancelled', 'Отменена'),
        ],
        validators=[DataRequired()],
    )
    coach_comment = TextAreaField(
        'Комментарий врача / тренера',
        validators=[Optional(), Length(max=600)],
    )
    submit = SubmitField('Сохранить нагрузку')

    def validate_session_date(self, field):
        if field.data and field.data.year != 2026:
            raise ValidationError('Дата тренировки должна относиться к 2026 году.')


class CoachMessageForm(FlaskForm):
    """Форма защищённого сообщения между спортсменом и врачом/тренером."""

    content = TextAreaField(
        'Сообщение (шифруется Fernet, защита от XSS)',
        validators=[
            DataRequired(message='Введите текст сообщения.'),
            Length(min=1, max=1000, message='Сообщение должно содержать от 1 до 1000 символов.'),
        ],
    )
    submit = SubmitField('Отправить')


class ProfileUpdateForm(FlaskForm):
    """Обновление контактных данных пользователя в личном кабинете."""

    full_name = StringField('ФИО', validators=[DataRequired(), Length(min=5, max=120)])
    phone = StringField('Телефон (шифруется Fernet)', validators=[DataRequired()])
    submit = SubmitField('Сохранить профиль')

    def validate_full_name(self, field):
        val = (field.data or '').strip()
        if re.search(r'\d', val):
            raise ValidationError('ФИО не может содержать цифры.')
        if not re.match(r'^[А-Яа-яЁё\s-]+$', val) or len(val.split()) < 2:
            raise ValidationError('Укажите как минимум фамилию и имя на русском языке.')

    def validate_phone(self, field):
        val = re.sub(r'[\s\-\(\)]', '', field.data or '')
        if not re.match(r'^(\+7|8)\d{10}$', val):
            raise ValidationError('Формат телефона: +7XXXXXXXXXX или 8XXXXXXXXXX.')
        field.data = '+7' + val[-10:]


class UserChangePasswordForm(FlaskForm):
    """Форма смены собственного пароля пользователя."""

    old_password = PasswordField('Текущий пароль', validators=[DataRequired()])
    new_password = PasswordField(
        'Новый пароль',
        validators=[DataRequired(), Length(min=8, max=64), validate_strong_password],
    )
    confirm_password = PasswordField(
        'Подтверждение нового пароля',
        validators=[DataRequired(), EqualTo('new_password', message='Пароли должны совпадать.')],
    )
    submit = SubmitField('Сменить пароль')
