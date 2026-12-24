import os
import secrets
import time
from datetime import datetime, timedelta
import bleach
from flask import (
    Flask,
    render_template,
    redirect,
    url_for,
    flash,
    request,
    abort,
    session,
    jsonify,
)
from flask_login import (
    LoginManager,
    login_user,
    logout_user,
    login_required,
    current_user,
)
from sqlalchemy import func, extract
from sqlalchemy.orm import joinedload

from config import Config
from extensions import db, csrf
from models import (
    User,
    MedProgram,
    AthleteProfile,
    TelemetryRecord,
    TrainingLoad,
    CoachMessage,
    UserSession,
    AuditLog,
    utc_now,
    ROLES,
)
from forms import (
    RegisterForm,
    LoginForm,
    ProgramSearchForm,
    AthleteProfileForm,
    TelemetryForm,
    TrainingLoadForm,
    CoachMessageForm,
    ProfileUpdateForm,
    UserChangePasswordForm,
)

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
csrf.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Для доступа к разделу выполните вход в систему.'
login_manager.login_message_category = 'warning'


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def client_ip() -> str:
    return (request.headers.get('X-Forwarded-For', request.remote_addr) or '127.0.0.1').split(',')[0].strip()


def sanitize_text(value: str | None, field_label: str = 'поле') -> str:
    """Очистка пользовательского ввода от XSS через bleach + аудит при удалении тегов."""
    raw = (value or '').strip()
    cleaned = bleach.clean(raw, tags=[], strip=True)
    if raw != cleaned and any(ch in raw for ch in ('<', '>')):
        AuditLog.log_event(
            action='XSS_SANITIZED',
            details=f'Удалены потенциально опасные HTML/JS-теги в поле «{field_label}».',
            status='WARNING',
            user=current_user if current_user.is_authenticated else None,
            ip_address=client_ip(),
        )
    return cleaned


def log_idor_violation(profile: AthleteProfile | None, context_note: str = ''):
    """Журналирование попытки нарушения изоляции профилей (анти-IDOR)."""
    target_desc = (
        f'{profile.anonymized_code} (#{profile.id})'
        if profile is not None
        else f'путь {request.path}'
    )
    extra = f' ({context_note})' if context_note else ''
    AuditLog.log_event(
        action='IDOR_PROFILE_VIOLATION',
        details=f'Попытка несанкционированного доступа к чужому профилю {target_desc}{extra}.',
        status='ALERT',
        user=current_user if current_user.is_authenticated else None,
        ip_address=client_ip(),
    )


def create_user_session(user: User) -> UserSession:
    token = secrets.token_urlsafe(32)
    now = utc_now()
    ttl = (
        app.config['OWNER_SESSION_LIFETIME_MINUTES']
        if user.role == 'owner'
        else app.config['SESSION_TOKEN_LIFETIME_MINUTES']
    )
    user_sess = UserSession(
        user_id=user.id,
        token=token,
        created_at=now,
        expires_at=now + timedelta(minutes=ttl),
        is_active=True,
        ip_address=client_ip(),
        user_agent=(request.user_agent.string[:250] if request.user_agent else 'unknown'),
    )
    db.session.add(user_sess)
    db.session.commit()
    session['auth_token'] = token
    session.permanent = True
    return user_sess


def ensure_system_accounts():
    """Гарантирует наличие 4 базовых учётных записей (owner, admin, worker, client)."""
    defaults = [
        ('owner_sm', 'owner@sportmed.ru', 'Ковалёв Андрей Николаевич', 'Owner#2026!', 'owner', '+79102220001'),
        ('admin_sm', 'admin@sportmed.ru', 'Громова Ирина Викторовна', 'Admin#2026!', 'admin', '+79102220002'),
        ('coach_volkov', 'coach1@sportmed.ru', 'Волков Максим Сергеевич', 'Coach#2026!', 'worker', '+79102220003'),
        ('athlete_sokolov', 'athlete1@sportmed.ru', 'Соколов Артём Денисович', 'Athlete#2026!', 'client', '+79102220004'),
    ]
    created = False
    for username, email, full_name, pwd, role, phone in defaults:
        if not User.query.filter_by(email=email).first():
            u = User(username=username, email=email, full_name=full_name, role=role)
            u.phone = phone
            u.set_password(pwd)
            db.session.add(u)
            created = True
    if created:
        db.session.commit()


def _allowed_profiles_query():
    base = AthleteProfile.query.options(
        joinedload(AthleteProfile.user),
        joinedload(AthleteProfile.coach),
        joinedload(AthleteProfile.program),
    )
    if current_user.role in ('admin', 'owner'):
        return base
    if current_user.role == 'worker':
        return base.filter(AthleteProfile.coach_id == current_user.id)
    return base.filter(AthleteProfile.user_id == current_user.id)


def _is_api_request() -> bool:
    return request.path.startswith('/api/')


with app.app_context():
    db.create_all()
    ensure_system_accounts()


# ─────────────────────────────────────────────
# ЗАГОЛОВКИ БЕЗОПАСНОСТИ (SECURITY HEADERS)
# ─────────────────────────────────────────────
@app.after_request
def apply_security_headers(response):
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "frame-ancestors 'self';"
    )
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    if current_user.is_authenticated or _is_api_request():
        response.headers['Cache-Control'] = 'no-store'
    return response


# ─────────────────────────────────────────────
# ПРОВЕРКА СЕРВЕРНЫХ СЕССИЙ (5 МИН / 15 МИН OWNER)
# ─────────────────────────────────────────────
@app.before_request
def validate_session():
    if request.endpoint in ('static', 'login', 'register', 'logout', 'index', 'programs', 'api_programs'):
        return
    if current_user.is_authenticated:
        token = session.get('auth_token')
        if not token:
            logout_user()
            if _is_api_request():
                return jsonify({'error': 'Сессионный токен отсутствует.'}), 401
            flash('Сессионный токен отсутствует. Пожалуйста, войдите снова.', 'warning')
            return redirect(url_for('login'))

        user_sess = UserSession.query.filter_by(token=token).first()
        if not user_sess or not user_sess.is_active:
            logout_user()
            session.pop('auth_token', None)
            if _is_api_request():
                return jsonify({'error': 'Сессия была завершена или отозвана.'}), 401
            flash('Ваша сессия была завершена или отозвана администратором.', 'danger')
            return redirect(url_for('login'))

        if user_sess.is_expired():
            user_sess.is_active = False
            db.session.commit()
            AuditLog.log_event(
                action='SESSION_EXPIRED',
                details=f'Истёк срок действия сессионного токена ({user_sess.masked_token}).',
                status='INFO',
                user=current_user,
                ip_address=client_ip(),
            )
            logout_user()
            session.pop('auth_token', None)
            if _is_api_request():
                return jsonify({'error': 'Срок действия сессионного токена истёк.'}), 401
            flash('Срок действия сессионного токена истёк. Пожалуйста, войдите снова.', 'info')
            return redirect(url_for('login'))


@app.context_processor
def inject_session_info():
    if current_user.is_authenticated:
        token = session.get('auth_token')
        if token:
            user_sess = UserSession.query.filter_by(token=token, is_active=True).first()
            if user_sess and not user_sess.is_expired():
                return {'current_session': user_sess, 'ROLES': ROLES}
    return {'current_session': None, 'ROLES': ROLES}


# ─────────────────────────────────────────────
# ОБРАБОТЧИКИ ОШИБОК (БЕЗ РАСКРЫТИЯ СТЕКТРЕЙСОВ)
# ─────────────────────────────────────────────
@app.errorhandler(403)
def forbidden_error(error):
    AuditLog.log_event(
        action='ACCESS_DENIED_403',
        details=f'Отказано в доступе к ресурсу {request.path} ({request.method}).',
        status='ALERT',
        user=current_user if current_user.is_authenticated else None,
        ip_address=client_ip(),
    )
    if _is_api_request():
        return jsonify({'error': 'Доступ запрещён (403).'}), 403
    return render_template('403.html'), 403


@app.errorhandler(404)
def not_found_error(error):
    if _is_api_request():
        return jsonify({'error': 'Ресурс не найден (404).'}), 404
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    if _is_api_request():
        return jsonify({'error': 'Внутренняя ошибка сервера (500).'}), 500
    return render_template('500.html'), 500


# ─────────────────────────────────────────────
# ГЛАВНАЯ СТРАНИЦА (ОБЕЗЛИЧЕННЫЕ ДАННЫЕ ДЛЯ ГОСТЯ)
# ─────────────────────────────────────────────
@app.route('/')
def index():
    programs_count = MedProgram.query.count()
    athletes_count = AthleteProfile.query.count()
    telemetry_count = TelemetryRecord.query.count()
    loads_count = TrainingLoad.query.count()
    recent_programs = MedProgram.query.order_by(MedProgram.id.desc()).limit(6).all()
    return render_template(
        'index.html',
        programs_count=programs_count,
        athletes_count=athletes_count,
        telemetry_count=telemetry_count,
        loads_count=loads_count,
        recent_programs=recent_programs,
    )


# ─────────────────────────────────────────────
# РЕГИСТРАЦИЯ, ВХОД (БРУТФОРС-ЗАЩИТА HTTP 429) И POST-ВЫХОД
# ─────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = RegisterForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower()
        if User.query.filter(func.lower(User.username) == username.lower()).first():
            form.username.errors.append('Пользователь с таким логином уже зарегистрирован.')
            return render_template('register.html', form=form)
        if User.query.filter(func.lower(User.email) == email).first():
            form.email.errors.append('Пользователь с таким email уже существует.')
            return render_template('register.html', form=form)

        new_user = User(
            username=username,
            email=email,
            full_name=sanitize_text(form.full_name.data, 'ФИО'),
            role='client',
        )
        new_user.phone = form.phone.data.strip()
        new_user.set_password(form.password.data)
        db.session.add(new_user)
        db.session.commit()

        AuditLog.log_event(
            action='USER_REGISTERED',
            details=f'Зарегистрирован новый спортсмен: {new_user.username} ({new_user.email}).',
            status='INFO',
            user=new_user,
            ip_address=client_ip(),
        )
        flash('Регистрация успешно завершена! Теперь вы можете войти в систему.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated and request.method == 'GET':
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        login_id = form.login_id.data.strip().lower()
        user = User.query.filter(
            (func.lower(User.email) == login_id) | (func.lower(User.username) == login_id)
        ).first()

        if user and user.is_locked:
            rem_sec = max(1, int((user.locked_until - utc_now()).total_seconds()))
            rem_min = max(1, rem_sec // 60 + 1)
            locked_message = (
                f'Учётная запись временно заблокирована после 5 неудачных попыток входа. '
                f'Повторите через {rem_min} мин.'
            )
            AuditLog.log_event(
                action='BRUTEFORCE_LOCKOUT',
                details=f'Попытка входа в заблокированный аккаунт {user.username} (осталось {rem_sec} сек).',
                status='ALERT',
                user=user,
                ip_address=client_ip(),
            )
            flash(locked_message, 'danger')
            return render_template('login.html', form=form, locked_message=locked_message), 429

        if user and user.check_password(form.password.data):
            user.failed_login_attempts = 0
            user.locked_until = None
            db.session.commit()

            login_user(user)
            user_sess = create_user_session(user)
            ttl_min = (
                app.config['OWNER_SESSION_LIFETIME_MINUTES']
                if user.role == 'owner'
                else app.config['SESSION_TOKEN_LIFETIME_MINUTES']
            )
            AuditLog.log_event(
                action='LOGIN_SUCCESS',
                details=f'Успешный вход (роль: {user.role}, токен: {user_sess.masked_token}, TTL: {ttl_min} мин).',
                status='INFO',
                user=user,
                ip_address=client_ip(),
            )
            flash(f'Добро пожаловать, {user.full_name}! Выдана сессия на {ttl_min} мин.', 'success')
            return redirect(url_for('index'))

        if user:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= app.config['MAX_FAILED_LOGIN_ATTEMPTS']:
                user.locked_until = utc_now() + timedelta(minutes=app.config['LOGIN_LOCKOUT_MINUTES'])
                db.session.commit()
                locked_message = (
                    f'Превышен лимит попыток входа (5 из 5). '
                    f'Аккаунт заблокирован на {app.config["LOGIN_LOCKOUT_MINUTES"]} мин.'
                )
                AuditLog.log_event(
                    action='BRUTEFORCE_LOCKOUT',
                    details=(
                        f'Аккаунт {user.username} заблокирован на {app.config["LOGIN_LOCKOUT_MINUTES"]} мин '
                        f'после {user.failed_login_attempts} неудачных попыток.'
                    ),
                    status='ALERT',
                    user=user,
                    ip_address=client_ip(),
                )
                flash(locked_message, 'danger')
                return render_template('login.html', form=form, locked_message=locked_message), 429

            db.session.commit()
            left = app.config['MAX_FAILED_LOGIN_ATTEMPTS'] - user.failed_login_attempts
            AuditLog.log_event(
                action='LOGIN_FAILED',
                details=f'Неверный пароль для {user.username} (попытка {user.failed_login_attempts}/5).',
                status='WARNING',
                user=user,
                ip_address=client_ip(),
            )
            flash(f'Неверный логин или пароль. Осталось попыток до блокировки: {left}.', 'danger')
        else:
            AuditLog.log_event(
                action='LOGIN_FAILED',
                details=f'Попытка входа с несуществующим идентификатором «{login_id[:40]}».',
                status='WARNING',
                user=None,
                ip_address=client_ip(),
            )
            flash('Неверный логин или пароль.', 'danger')
        return render_template('login.html', form=form), 401
    return render_template('login.html', form=form)


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    token = session.get('auth_token')
    if token:
        user_sess = UserSession.query.filter_by(token=token).first()
        if user_sess:
            user_sess.is_active = False
            db.session.commit()
    AuditLog.log_event(
        action='LOGOUT',
        details='Пользователь корректно завершил сессию (POST /logout с CSRF).',
        status='INFO',
        user=current_user,
        ip_address=client_ip(),
    )
    logout_user()
    session.pop('auth_token', None)
    flash('Вы успешно вышли из системы.', 'info')
    return redirect(url_for('index'))


# ─────────────────────────────────────────────
# КАТАЛОГ МЕДИКО-ТРЕНИРОВОЧНЫХ ПРОГРАММ (ПАРАМЕТРИЧЕСКИЙ ORM)
# ─────────────────────────────────────────────
@app.route('/programs')
def programs():
    form = ProgramSearchForm(request.args, meta={'csrf': False})
    query = MedProgram.query
    sport_discipline = request.args.get('sport_discipline', '').strip()
    intensity_level = request.args.get('intensity_level', '').strip()

    if sport_discipline:
        query = query.filter(MedProgram.sport_discipline.ilike(f'%{sport_discipline}%'))
    if intensity_level:
        query = query.filter(MedProgram.intensity_level.ilike(f'%{intensity_level}%'))

    programs_list = query.order_by(MedProgram.name.asc()).all()
    return render_template('programs.html', form=form, programs=programs_list)


# ─────────────────────────────────────────────
# ПРОФИЛИ СПОРТСМЕНОВ (ИЗОЛЯЦИЯ + FERNET)
# ─────────────────────────────────────────────
@app.route('/athletes', methods=['GET', 'POST'])
@login_required
def athletes():
    can_create = current_user.role in ('admin', 'owner', 'worker')
    form = AthleteProfileForm()

    athlete_users = User.query.filter_by(role='client').order_by(User.full_name.asc()).all()
    coaches = User.query.filter(User.role.in_(['worker', 'owner'])).order_by(User.full_name.asc()).all()
    all_programs = MedProgram.query.order_by(MedProgram.name.asc()).all()

    form.user_id.choices = [(u.id, f'{u.full_name} ({u.username})') for u in athlete_users]
    form.coach_id.choices = [(c.id, f'{c.full_name} ({c.role_label})') for c in coaches]
    form.program_id.choices = [(p.id, f'{p.name} — {p.sport_discipline}') for p in all_programs]

    if request.method == 'POST':
        if not can_create:
            abort(403)
        if form.validate_on_submit():
            target_user = db.session.get(User, form.user_id.data)
            if not target_user or target_user.role != 'client':
                flash('Выбран некорректный аккаунт спортсмена.', 'danger')
                return redirect(url_for('athletes'))

            if AthleteProfile.query.filter_by(user_id=target_user.id).first():
                flash('Для этого пользователя уже создана медицинская карта спортсмена.', 'warning')
                return redirect(url_for('athletes'))

            coach_id = current_user.id if current_user.role == 'worker' else form.coach_id.data
            next_num = (db.session.query(func.max(AthleteProfile.id)).scalar() or 0) + 1
            profile_obj = AthleteProfile(
                anonymized_code=f'ATH-2026-{next_num:04d}',
                user_id=target_user.id,
                coach_id=coach_id,
                program_id=form.program_id.data,
                sport_rank=form.sport_rank.data,
                birth_year=form.birth_year.data,
                resting_hr_norm=form.resting_hr_norm.data,
                max_hr_limit=form.max_hr_limit.data,
                clearance_status=form.clearance_status.data,
            )
            profile_obj.medical_card = sanitize_text(form.medical_card.data, 'номер медкарты')
            profile_obj.allergies = sanitize_text(form.allergies.data, 'аллергии и противопоказания')
            db.session.add(profile_obj)
            db.session.commit()

            AuditLog.log_event(
                action='ATHLETE_PROFILE_CREATED',
                details=f'Создана зашифрованная медкарта {profile_obj.anonymized_code} (Fernet).',
                status='INFO',
                user=current_user,
                ip_address=client_ip(),
            )
            flash(
                f'Профиль спортсмена {profile_obj.anonymized_code} создан. Медкарта зашифрована (Fernet).',
                'success',
            )
            return redirect(url_for('athletes'))

    profiles = _allowed_profiles_query().order_by(AthleteProfile.id.asc()).all()
    return render_template('athletes.html', profiles=profiles, form=form, can_create=can_create)


@app.route('/athletes/<int:athlete_id>')
@login_required
def athlete_detail(athlete_id):
    profile_obj = AthleteProfile.query.options(
        joinedload(AthleteProfile.user),
        joinedload(AthleteProfile.coach),
        joinedload(AthleteProfile.program),
    ).get_or_404(athlete_id)

    if not profile_obj.can_access(current_user):
        log_idor_violation(profile_obj, 'карточка спортсмена')
        abort(403)

    telemetry_list = (
        TelemetryRecord.query.filter_by(athlete_id=profile_obj.id)
        .order_by(TelemetryRecord.measured_at.desc(), TelemetryRecord.id.desc())
        .limit(20)
        .all()
    )
    loads_list = (
        TrainingLoad.query.filter_by(athlete_id=profile_obj.id)
        .order_by(TrainingLoad.session_date.desc(), TrainingLoad.id.desc())
        .limit(15)
        .all()
    )
    messages_count = CoachMessage.query.filter_by(athlete_id=profile_obj.id).count()
    return render_template(
        'athlete_detail.html',
        profile=profile_obj,
        telemetry=telemetry_list,
        loads=loads_list,
        messages_count=messages_count,
    )


# ─────────────────────────────────────────────
# ФИЗИОЛОГИЧЕСКАЯ ТЕЛЕМЕТРИЯ (FERNET + HMAC-SHA256)
# ─────────────────────────────────────────────
@app.route('/telemetry', methods=['GET', 'POST'])
@login_required
def telemetry():
    profiles = _allowed_profiles_query().order_by(AthleteProfile.anonymized_code.asc()).all()
    form = TelemetryForm()
    form.athlete_id.choices = [(p.id, f'{p.anonymized_code} — {p.public_label}') for p in profiles]

    selected_athlete_id = request.args.get('athlete_id', type=int)
    if selected_athlete_id:
        target_profile = db.session.get(AthleteProfile, selected_athlete_id)
        if not target_profile:
            abort(404)
        if not target_profile.can_access(current_user):
            log_idor_violation(target_profile, 'фильтр телеметрии')
            abort(403)

    if request.method == 'POST':
        posted_id = request.form.get('athlete_id', type=int)
        if posted_id:
            posted_profile = db.session.get(AthleteProfile, posted_id)
            if posted_profile and not posted_profile.can_access(current_user):
                log_idor_violation(posted_profile, 'попытка записи чужой телеметрии')
                abort(403)
        if form.validate_on_submit():
            target_profile = db.session.get(AthleteProfile, form.athlete_id.data)
            if not target_profile or not target_profile.can_access(current_user):
                log_idor_violation(target_profile, 'попытка записи чужой телеметрии')
                abort(403)

            hr = int(form.heart_rate_bpm.data)
            spo2 = float(form.spo2_percent.data)
            recovery = int(form.recovery_index.data)
            overload_flag = (
                hr > target_profile.max_hr_limit * 0.92
                or spo2 < 94
                or recovery < 45
            )

            rec = TelemetryRecord(
                athlete_id=target_profile.id,
                recorded_by_id=current_user.id,
                measured_at=form.measured_at.data,
                heart_rate_bpm=hr,
                spo2_percent=spo2,
                vo2_max=float(form.vo2_max.data),
                recovery_index=recovery,
                overload_flag=overload_flag,
            )
            rec.metrics_detail = {
                'bp_sys': int(form.bp_sys.data),
                'bp_dia': int(form.bp_dia.data),
                'lactate': round(float(form.lactate.data), 2),
                'hrv_ms': int(form.hrv_ms.data),
            }
            rec.medical_note = sanitize_text(form.medical_note.data, 'врачебное заключение')
            rec.sign()
            db.session.add(rec)
            db.session.commit()

            AuditLog.log_event(
                action='TELEMETRY_CREATED',
                details=(
                    f'Добавлен замер #{rec.id} для {target_profile.anonymized_code}: '
                    f'ЧСС={hr}, SpO2={spo2}%, восстановление={recovery}, перегрузка={overload_flag}.'
                ),
                status='WARNING' if overload_flag else 'INFO',
                user=current_user,
                ip_address=client_ip(),
            )
            if overload_flag:
                flash(
                    f'Замер #{rec.id} сохранён и подписан HMAC-SHA256. '
                    'ВНИМАНИЕ: зафиксирован маркер перегрузки организма!',
                    'warning',
                )
            else:
                flash(f'Замер телеметрии #{rec.id} зашифрован (Fernet) и подписан HMAC-SHA256.', 'success')
            return redirect(url_for('telemetry', athlete_id=target_profile.id))

    q = TelemetryRecord.query.options(
        joinedload(TelemetryRecord.athlete),
        joinedload(TelemetryRecord.recorded_by),
    )
    if selected_athlete_id:
        q = q.filter(TelemetryRecord.athlete_id == selected_athlete_id)
    elif current_user.role == 'client':
        q = q.join(AthleteProfile).filter(AthleteProfile.user_id == current_user.id)
    elif current_user.role == 'worker':
        q = q.join(AthleteProfile).filter(AthleteProfile.coach_id == current_user.id)

    records = q.order_by(TelemetryRecord.measured_at.desc(), TelemetryRecord.id.desc()).limit(60).all()
    hmac_results = {rec.id: rec.verify_integrity() for rec in records}
    return render_template(
        'telemetry.html',
        records=records,
        form=form,
        profiles=profiles,
        selected_athlete_id=selected_athlete_id,
        hmac_results=hmac_results,
    )


@app.route('/telemetry/<int:rec_id>/verify', methods=['POST'])
@login_required
def verify_telemetry(rec_id):
    rec = TelemetryRecord.query.options(joinedload(TelemetryRecord.athlete)).get_or_404(rec_id)
    if not rec.athlete.can_access(current_user):
        log_idor_violation(rec.athlete, f'проверка HMAC замера #{rec.id}')
        abort(403)

    ok = rec.verify_integrity()
    AuditLog.log_event(
        action='TELEMETRY_VERIFY',
        details=(
            f'Проверка HMAC-SHA256 замера #{rec.id} ({rec.athlete.anonymized_code}): '
            f'{"подпись валидна" if ok else "НАРУШЕНИЕ ЦЕЛОСТНОСТИ"}.'
        ),
        status='INFO' if ok else 'ALERT',
        user=current_user,
        ip_address=client_ip(),
    )
    if ok:
        flash(f'Замер #{rec.id}: подпись HMAC-SHA256 валидна, подмена данных не обнаружена.', 'success')
    else:
        flash(f'ТРЕВОГА ИБ! Подпись HMAC-SHA256 замера #{rec.id} нарушена!', 'danger')
    return redirect(url_for('telemetry', athlete_id=rec.athlete_id))


# ─────────────────────────────────────────────
# ТРЕНИРОВОЧНЫЕ НАГРУЗКИ И ДИНАМИКА (SVG-ГРАФИКИ)
# ─────────────────────────────────────────────
@app.route('/loads', methods=['GET', 'POST'])
@login_required
def loads():
    can_add = current_user.role in ('worker', 'admin', 'owner')
    profiles = _allowed_profiles_query().order_by(AthleteProfile.anonymized_code.asc()).all()
    form = TrainingLoadForm()
    form.athlete_id.choices = [(p.id, f'{p.anonymized_code} — {p.public_label}') for p in profiles]

    selected_athlete_id = request.args.get('athlete_id', type=int)
    selected_profile = None
    if selected_athlete_id:
        selected_profile = db.session.get(AthleteProfile, selected_athlete_id)
        if not selected_profile:
            abort(404)
        if not selected_profile.can_access(current_user):
            log_idor_violation(selected_profile, 'тренировочные нагрузки')
            abort(403)
    elif profiles:
        selected_profile = profiles[0]

    if request.method == 'POST':
        if not can_add:
            abort(403)
        posted_id = request.form.get('athlete_id', type=int)
        if posted_id:
            posted_profile = db.session.get(AthleteProfile, posted_id)
            if posted_profile and not posted_profile.can_access(current_user):
                log_idor_violation(posted_profile, 'попытка добавить нагрузку чужому спортсмену')
                abort(403)
        if form.validate_on_submit():
            target_profile = db.session.get(AthleteProfile, form.athlete_id.data)
            if not target_profile or not target_profile.can_access(current_user):
                log_idor_violation(target_profile, 'попытка добавить нагрузку чужому спортсмену')
                abort(403)

            load_units = int(form.duration_min.data) * int(form.rpe_score.data)
            load_obj = TrainingLoad(
                athlete_id=target_profile.id,
                coach_id=current_user.id,
                session_date=form.session_date.data,
                load_type=form.load_type.data,
                duration_min=int(form.duration_min.data),
                target_hr_zone=form.target_hr_zone.data,
                rpe_score=int(form.rpe_score.data),
                load_units=load_units,
                status=form.status.data,
                coach_comment=sanitize_text(form.coach_comment.data, 'комментарий к нагрузке'),
            )
            db.session.add(load_obj)
            db.session.commit()

            AuditLog.log_event(
                action='TRAINING_LOAD_CREATED',
                details=(
                    f'Добавлена нагрузка для {target_profile.anonymized_code}: '
                    f'{load_obj.load_type}, {load_obj.duration_min} мин, RPE={load_obj.rpe_score}, '
                    f'ед. нагрузки={load_units}.'
                ),
                status='INFO',
                user=current_user,
                ip_address=client_ip(),
            )
            flash(
                f'Тренировочная нагрузка для {target_profile.anonymized_code} сохранена '
                f'({load_units} усл. ед.).',
                'success',
            )
            return redirect(url_for('loads', athlete_id=target_profile.id))

    loads_list = []
    chart_points = []
    load_bars = []
    if selected_profile:
        loads_list = (
            TrainingLoad.query.filter_by(athlete_id=selected_profile.id)
            .order_by(TrainingLoad.session_date.desc(), TrainingLoad.id.desc())
            .limit(40)
            .all()
        )
        tel_asc = (
            TelemetryRecord.query.filter_by(athlete_id=selected_profile.id)
            .order_by(TelemetryRecord.measured_at.desc(), TelemetryRecord.id.desc())
            .limit(24)
            .all()
        )
        tel_asc.reverse()
        chart_points = [
            {
                'label': r.measured_at.strftime('%d.%m'),
                'hr': int(r.heart_rate_bpm),
                'recovery': int(r.recovery_index),
                'spo2': float(r.spo2_percent),
            }
            for r in tel_asc
        ]
        bars_asc = list(loads_list[:14])
        bars_asc.reverse()
        load_bars = [
            {
                'label': l.session_date.strftime('%d.%m'),
                'units': int(l.load_units),
                'type': l.load_type,
                'rpe': int(l.rpe_score),
            }
            for l in bars_asc
        ]
        form.athlete_id.data = selected_profile.id

    return render_template(
        'loads.html',
        profiles=profiles,
        selected_profile=selected_profile,
        loads=loads_list,
        chart_points=chart_points,
        load_bars=load_bars,
        form=form,
        can_add=can_add,
    )


# ─────────────────────────────────────────────
# ЗАЩИЩЁННЫЙ ЧАТ С ВРАЧОМ / ТРЕНЕРОМ (FERNET + RATE LIMIT)
# ─────────────────────────────────────────────
@app.route('/chat', methods=['GET', 'POST'])
@app.route('/chat/<int:athlete_id>', methods=['GET', 'POST'])
@login_required
def chat(athlete_id=None):
    profiles = _allowed_profiles_query().order_by(AthleteProfile.anonymized_code.asc()).all()
    selected_profile = None

    if athlete_id is not None:
        selected_profile = db.session.get(AthleteProfile, athlete_id)
        if not selected_profile:
            abort(404)
        if not selected_profile.can_access(current_user):
            log_idor_violation(selected_profile, 'защищённый чат')
            abort(403)
    elif profiles:
        selected_profile = profiles[0]

    form = CoachMessageForm()

    if request.method == 'POST':
        if not selected_profile:
            flash('Нет доступного профиля спортсмена для переписки.', 'warning')
            return redirect(url_for('chat'))
        if not selected_profile.can_access(current_user):
            log_idor_violation(selected_profile, 'отправка сообщения в чужой чат')
            abort(403)

        if form.validate_on_submit():
            now_ts = time.time()
            last_ts = float(session.get('last_chat_ts', 0.0))
            limit_sec = app.config.get('CHAT_RATE_LIMIT_SECONDS', 3)
            if now_ts - last_ts < limit_sec:
                AuditLog.log_event(
                    action='CHAT_RATE_LIMIT',
                    details=(
                        f'Превышена частота отправки сообщений в чате {selected_profile.anonymized_code} '
                        f'(интервал {now_ts - last_ts:.1f} с < {limit_sec} с).'
                    ),
                    status='WARNING',
                    user=current_user,
                    ip_address=client_ip(),
                )
                flash(
                    f'Слишком частая отправка сообщений. Подождите {limit_sec} сек. перед следующим сообщением.',
                    'danger',
                )
                return redirect(url_for('chat', athlete_id=selected_profile.id))

            cleaned_content = sanitize_text(form.content.data, 'сообщение в чате')
            if not cleaned_content:
                flash('Сообщение не может быть пустым после очистки.', 'warning')
                return redirect(url_for('chat', athlete_id=selected_profile.id))

            recipient_id = (
                selected_profile.coach_id
                if current_user.id == selected_profile.user_id
                else selected_profile.user_id
            )
            msg = CoachMessage(
                athlete_id=selected_profile.id,
                sender_id=current_user.id,
                recipient_id=recipient_id,
                is_read=False,
                sent_at=utc_now(),
            )
            msg.content = cleaned_content
            db.session.add(msg)
            db.session.commit()
            session['last_chat_ts'] = now_ts

            AuditLog.log_event(
                action='CHAT_MESSAGE_SENT',
                details=f'Отправлено зашифрованное сообщение (Fernet) в ветке {selected_profile.anonymized_code}.',
                status='INFO',
                user=current_user,
                ip_address=client_ip(),
            )
            return redirect(url_for('chat', athlete_id=selected_profile.id))

    messages = []
    if selected_profile:
        unread = CoachMessage.query.filter_by(
            athlete_id=selected_profile.id,
            recipient_id=current_user.id,
            is_read=False,
        ).all()
        if unread:
            for item in unread:
                item.is_read = True
            db.session.commit()

        messages = (
            CoachMessage.query.options(
                joinedload(CoachMessage.sender),
                joinedload(CoachMessage.recipient),
            )
            .filter_by(athlete_id=selected_profile.id)
            .order_by(CoachMessage.sent_at.asc(), CoachMessage.id.asc())
            .all()
        )

    return render_template(
        'chat.html',
        profiles=profiles,
        selected_profile=selected_profile,
        messages=messages,
        form=form,
    )


# ─────────────────────────────────────────────
# ЛИЧНЫЙ КАБИНЕТ (ШИФРОВАНИЕ ТЕЛЕФОНА, СМЕНА ПАРОЛЯ)
# ─────────────────────────────────────────────
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    profile_form = ProfileUpdateForm(obj=current_user)
    if request.method == 'GET':
        profile_form.phone.data = current_user.phone or ''
    pwd_form = UserChangePasswordForm()

    if request.method == 'POST' and profile_form.validate_on_submit():
        current_user.full_name = sanitize_text(profile_form.full_name.data, 'ФИО')
        current_user.phone = profile_form.phone.data.strip()
        db.session.commit()
        AuditLog.log_event(
            action='PROFILE_UPDATED',
            details='Обновлены контактные данные профиля (телефон перешифрован Fernet).',
            status='INFO',
            user=current_user,
            ip_address=client_ip(),
        )
        flash('Профиль обновлён. Номер телефона хранится в БД в зашифрованном виде (Fernet).', 'success')
        return redirect(url_for('profile'))

    active_sessions = (
        UserSession.query.filter_by(user_id=current_user.id, is_active=True)
        .order_by(UserSession.created_at.desc())
        .all()
    )
    athlete_profile = AthleteProfile.query.filter_by(user_id=current_user.id).first()
    return render_template(
        'profile.html',
        profile_form=profile_form,
        pwd_form=pwd_form,
        active_sessions=active_sessions,
        athlete_profile=athlete_profile,
    )


@app.route('/profile/change_password', methods=['POST'])
@login_required
def profile_change_password():
    form = UserChangePasswordForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.old_password.data):
            flash('Неверный текущий пароль!', 'danger')
            return redirect(url_for('profile'))

        current_user.set_password(form.new_password.data)
        current_token = session.get('auth_token')
        UserSession.query.filter(
            UserSession.user_id == current_user.id,
            UserSession.token != current_token,
        ).update({'is_active': False})
        db.session.commit()
        AuditLog.log_event(
            action='PASSWORD_CHANGED',
            details='Пользователь сменил собственный пароль. Все прочие сессии отозваны.',
            status='INFO',
            user=current_user,
            ip_address=client_ip(),
        )
        flash('Пароль успешно изменён. Все остальные активные сессии завершены.', 'success')
        return redirect(url_for('profile'))

    for errs in form.errors.values():
        for e in errs:
            flash(f'Ошибка смены пароля: {e}', 'danger')
    return redirect(url_for('profile'))


# ─────────────────────────────────────────────
# ПАНЕЛЬ АДМИНИСТРАТОРА И ВЛАДЕЛЬЦА (RBAC + AUDIT LOG)
# ─────────────────────────────────────────────
@app.route('/admin')
@login_required
def admin_panel():
    if current_user.role not in ('admin', 'owner'):
        abort(403)

    stats = {
        'users': User.query.count(),
        'athletes': AthleteProfile.query.count(),
        'programs': MedProgram.query.count(),
        'telemetry': TelemetryRecord.query.count(),
        'loads': TrainingLoad.query.count(),
        'messages': CoachMessage.query.count(),
        'alerts': AuditLog.query.filter_by(status='ALERT').count(),
    }

    tel_monthly_rows = (
        db.session.query(
            extract('month', TelemetryRecord.measured_at).label('m'),
            func.count(TelemetryRecord.id),
            func.avg(TelemetryRecord.heart_rate_bpm),
            func.avg(TelemetryRecord.recovery_index),
        )
        .filter(extract('year', TelemetryRecord.measured_at) == 2026)
        .group_by('m')
        .order_by('m')
        .all()
    )
    tel_map = {
        int(m): (int(cnt), round(float(avg_hr or 0), 1), round(float(avg_rec or 0), 1))
        for m, cnt, avg_hr, avg_rec in tel_monthly_rows
    }

    load_monthly_rows = (
        db.session.query(
            extract('month', TrainingLoad.session_date).label('m'),
            func.sum(TrainingLoad.load_units),
        )
        .filter(extract('year', TrainingLoad.session_date) == 2026)
        .group_by('m')
        .order_by('m')
        .all()
    )
    load_map = {int(m): int(total or 0) for m, total in load_monthly_rows}

    monthly_stats = []
    for month_num in range(1, 13):
        t_cnt, avg_hr, avg_rec = tel_map.get(month_num, (0, 0.0, 0.0))
        monthly_stats.append(
            {
                'month': f'{month_num:02d}.2026',
                'telemetry': t_cnt,
                'avg_hr': avg_hr,
                'avg_recovery': avg_rec,
                'load_units': load_map.get(month_num, 0),
            }
        )

    audit_logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(40).all()
    chain_result = session.pop('chain_result', None)
    hmac_summary = session.pop('hmac_summary', None)
    users = User.query.order_by(User.id.asc()).all()
    sessions = (
        UserSession.query.options(joinedload(UserSession.user))
        .order_by(UserSession.created_at.desc())
        .limit(30)
        .all()
    )
    telemetry_sample = (
        TelemetryRecord.query.options(joinedload(TelemetryRecord.athlete))
        .order_by(TelemetryRecord.measured_at.desc(), TelemetryRecord.id.desc())
        .limit(10)
        .all()
    )

    return render_template(
        'admin.html',
        stats=stats,
        monthly_stats=monthly_stats,
        audit_logs=audit_logs,
        chain_result=chain_result,
        hmac_summary=hmac_summary,
        users=users,
        sessions=sessions,
        telemetry_sample=telemetry_sample,
    )


@app.route('/admin/verify_audit_chain', methods=['POST'])
@login_required
def admin_verify_audit_chain():
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    ok, count, msg = AuditLog.verify_chain()
    session['chain_result'] = {'ok': bool(ok), 'count': int(count), 'message': msg}
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('admin_panel'))


@app.route('/admin/verify_all_telemetry', methods=['POST'])
@login_required
def admin_verify_all_telemetry():
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    all_records = TelemetryRecord.query.all()
    tampered = [r.id for r in all_records if not r.verify_integrity()]
    valid_count = len(all_records) - len(tampered)
    session['hmac_summary'] = {
        'total': len(all_records),
        'valid': valid_count,
        'tampered_count': len(tampered),
        'tampered': tampered[:10],
    }
    if tampered:
        AuditLog.log_event(
            action='HMAC_BATCH_ALERT',
            details=f'Обнаружены повреждённые подписи телеметрии: {tampered[:10]}.',
            status='ALERT',
            user=current_user,
            ip_address=client_ip(),
        )
        flash(
            f'ТРЕВОГА ИБ! Нарушена подпись HMAC-SHA256 в {len(tampered)} записях телеметрии: {tampered[:10]}.',
            'danger',
        )
    else:
        AuditLog.log_event(
            action='HMAC_BATCH_VERIFIED',
            details=f'Успешная массовая проверка целостности {len(all_records)} записей телеметрии.',
            status='INFO',
            user=current_user,
            ip_address=client_ip(),
        )
        flash(
            f'Проверка завершена: все {len(all_records)} записей телеметрии имеют валидную подпись HMAC-SHA256.',
            'success',
        )
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/logout', methods=['POST'])
@login_required
def admin_logout_user(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = db.get_or_404(User, user_id)
    if not current_user.can_logout_user(target):
        abort(403)

    active = UserSession.query.filter_by(user_id=target.id, is_active=True).all()
    for s in active:
        s.is_active = False
    db.session.commit()

    AuditLog.log_event(
        action='SESSION_FORCE_LOGOUT',
        details=f'Принудительный разлогин {target.username} (отозвано сессий: {len(active)}).',
        status='WARNING',
        user=current_user,
        ip_address=client_ip(),
    )
    if target.id == current_user.id:
        logout_user()
        session.pop('auth_token', None)
        return redirect(url_for('login'))
    flash(f'Пользователь {target.username} разлогинен (завершено сессий: {len(active)}).', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/sessions/<int:session_id>/revoke', methods=['POST'])
@login_required
def admin_revoke_session(session_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    sess = db.get_or_404(UserSession, session_id)
    if not current_user.can_logout_user(sess.user):
        abort(403)
    sess.is_active = False
    db.session.commit()
    AuditLog.log_event(
        action='SESSION_REVOKED',
        details=f'Отозвана сессия #{sess.id} пользователя {sess.user.username}.',
        status='WARNING',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Сессия #{sess.id} отозвана.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/unlock', methods=['POST'])
@login_required
def admin_unlock_user(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = db.get_or_404(User, user_id)
    if not current_user.can_manage_user(target):
        abort(403)
    target.failed_login_attempts = 0
    target.locked_until = None
    db.session.commit()
    AuditLog.log_event(
        action='USER_UNLOCKED',
        details=f'Снята блокировка брутфорса с учётной записи {target.username}.',
        status='INFO',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Блокировка пользователя {target.username} снята.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_password', methods=['POST'])
@login_required
def admin_change_password(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = db.get_or_404(User, user_id)
    if not current_user.can_manage_user(target):
        abort(403)
    new_pwd = request.form.get('new_password', '')
    if len(new_pwd) < 8:
        flash('Новый пароль должен содержать минимум 8 символов.', 'danger')
        return redirect(url_for('admin_panel'))
    target.set_password(new_pwd)
    UserSession.query.filter_by(user_id=target.id).update({'is_active': False})
    db.session.commit()
    AuditLog.log_event(
        action='ADMIN_PASSWORD_RESET',
        details=f'Сброшен пароль для учётной записи {target.username}. Сессии отозваны.',
        status='WARNING',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Пароль для {target.username} обновлён.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_role', methods=['POST'])
@login_required
def admin_change_role(user_id):
    if current_user.role != 'owner':
        abort(403)
    target = db.get_or_404(User, user_id)
    new_role = request.form.get('role', '').strip()
    if new_role not in ('client', 'worker', 'admin', 'owner'):
        flash('Недопустимая роль.', 'danger')
        return redirect(url_for('admin_panel'))
    if target.id == current_user.id and new_role != 'owner':
        flash('Владелец не может понизить собственную роль.', 'warning')
        return redirect(url_for('admin_panel'))
    old_role = target.role
    target.role = new_role
    db.session.commit()
    AuditLog.log_event(
        action='ROLE_CHANGED',
        details=f'Изменена роль {target.username}: {old_role} -> {new_role}.',
        status='WARNING',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Роль пользователя {target.username} изменена: {old_role} → {new_role}.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@login_required
def admin_delete_user(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = db.get_or_404(User, user_id)
    if not current_user.can_delete_user(target):
        abort(403)

    if AthleteProfile.query.filter_by(coach_id=target.id).first():
        flash(
            f'Невозможно удалить {target.username}: за пользователем закреплены спортсмены. '
            'Сначала переназначьте врача/тренера.',
            'warning',
        )
        return redirect(url_for('admin_panel'))

    uname = target.username
    target_profile = AthleteProfile.query.filter_by(user_id=target.id).first()
    if target_profile:
        CoachMessage.query.filter_by(athlete_id=target_profile.id).delete()
        TrainingLoad.query.filter_by(athlete_id=target_profile.id).delete()
        TelemetryRecord.query.filter_by(athlete_id=target_profile.id).delete()
        db.session.delete(target_profile)

    CoachMessage.query.filter(
        (CoachMessage.sender_id == target.id) | (CoachMessage.recipient_id == target.id)
    ).delete(synchronize_session=False)
    TrainingLoad.query.filter_by(coach_id=target.id).update({'coach_id': current_user.id})
    TelemetryRecord.query.filter_by(recorded_by_id=target.id).update({'recorded_by_id': current_user.id})
    UserSession.query.filter_by(user_id=target.id).delete()
    db.session.delete(target)
    db.session.commit()

    AuditLog.log_event(
        action='USER_DELETED',
        details=f'Удалена учётная запись {uname}.',
        status='ALERT',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Учётная запись {uname} удалена.', 'success')
    return redirect(url_for('admin_panel'))


# ─────────────────────────────────────────────
# JSON API (С ИЗОЛЯЦИЕЙ И КОНТРОЛЕМ HMAC)
# ─────────────────────────────────────────────
@app.route('/api/programs')
def api_programs():
    sport_discipline = request.args.get('sport_discipline', '').strip()
    intensity_level = request.args.get('intensity_level', '').strip()
    query = MedProgram.query
    if sport_discipline:
        query = query.filter(MedProgram.sport_discipline.ilike(f'%{sport_discipline}%'))
    if intensity_level:
        query = query.filter(MedProgram.intensity_level.ilike(f'%{intensity_level}%'))

    items = query.order_by(MedProgram.id.asc()).all()
    data = [
        {
            'id': p.id,
            'name': p.name,
            'sport_discipline': p.sport_discipline,
            'intensity_level': p.intensity_level,
            'checkup_schedule': p.checkup_schedule,
            'max_athletes': p.max_athletes,
            'description': p.description,
        }
        for p in items
    ]
    return jsonify({'programs': data, 'count': len(data)}), 200


@app.route('/api/athletes/<int:athlete_id>/telemetry')
def api_athlete_telemetry(athlete_id):
    if not current_user.is_authenticated:
        return jsonify({'error': 'Требуется аутентификация.'}), 401

    profile_obj = db.session.get(AthleteProfile, athlete_id)
    if not profile_obj:
        return jsonify({'error': 'Профиль спортсмена не найден.'}), 404

    if not profile_obj.can_access(current_user):
        log_idor_violation(profile_obj, 'JSON API телеметрии')
        return jsonify({'error': 'Доступ к чужому профилю запрещён.'}), 403

    records = (
        TelemetryRecord.query.filter_by(athlete_id=profile_obj.id)
        .order_by(TelemetryRecord.measured_at.desc(), TelemetryRecord.id.desc())
        .limit(20)
        .all()
    )
    payload = [
        {
            'id': r.id,
            'measured_at': r.measured_at.isoformat() if r.measured_at else None,
            'heart_rate_bpm': r.heart_rate_bpm,
            'spo2_percent': float(r.spo2_percent),
            'vo2_max': float(r.vo2_max),
            'recovery_index': r.recovery_index,
            'overload_flag': bool(r.overload_flag),
            'hmac_valid': r.verify_integrity(),
        }
        for r in records
    ]
    return jsonify({'athlete_code': profile_obj.anonymized_code, 'records': payload}), 200


if __name__ == '__main__':
    debug_flag = os.getenv('FLASK_DEBUG', '0') == '1'
    port = int(os.getenv('FLASK_PORT', '5000'))
    app.run(host='127.0.0.1', port=port, debug=debug_flag)
