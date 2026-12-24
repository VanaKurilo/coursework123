import random
from datetime import datetime, date, timedelta
from faker import Faker
from sqlalchemy import text

from app import app
from extensions import db
from models import (
    User,
    MedProgram,
    AthleteProfile,
    TelemetryRecord,
    TrainingLoad,
    CoachMessage,
    AuditLog,
)

fake = Faker('ru_RU')
Faker.seed(2026)
random.seed(2026)

PROGRAMS_DATA = [
    (
        'Лёгкая атлетика — Выносливость',
        'Лёгкая атлетика',
        'Высокая',
        'Пн, Чт 08:30–11:30',
        22,
        'Контроль VO2max, лактатного порога и вариабельности сердечного ритма в беговых циклах.',
    ),
    (
        'Плавание — Спринт и стайер',
        'Плавание',
        'Высокая',
        'Вт, Пт 09:00–12:00',
        18,
        'Мониторинг сатурации SpO2, восстановления после серий и профилактика перетренированности.',
    ),
    (
        'Велоспорт — Шоссе',
        'Велоспорт',
        'Экстремальная',
        'Ср, Сб 09:30–12:30',
        16,
        'Телеметрический контроль пульсовых зон, АД и индекса восстановления при длительных заездах.',
    ),
    (
        'Триатлон — Комплекс',
        'Триатлон',
        'Экстремальная',
        'Пн, Ср, Пт 10:00–13:00',
        14,
        'Многофакторное наблюдение сердечно-сосудистой системы при комбинированных нагрузках.',
    ),
    (
        'Лыжные гонки — База 2026',
        'Лыжные гонки',
        'Высокая',
        'Вт, Чт 10:00–13:00',
        20,
        'Сопровождение аэробного блока, контроль восстановления и допуска к стартам сезона 2026.',
    ),
    (
        'Гребля — Академическая',
        'Гребля',
        'Высокая',
        'Пн, Чт 13:00–16:00',
        16,
        'Оценка пиковых кардионагрузок, уровня лактата и адаптации дыхательной системы.',
    ),
    (
        'Футбол — Функциональный резерв',
        'Футбол',
        'Средняя',
        'Вт, Пт 14:00–17:00',
        24,
        'Регулярный контроль готовности к матчам, ЧСС покоя и динамики утомления.',
    ),
    (
        'Баскетбол — Игровой тонус',
        'Баскетбол',
        'Средняя',
        'Ср, Сб 14:30–17:30',
        20,
        'Сопровождение игровых сборов, экспресс-диагностика АД, SpO2 и времени восстановления.',
    ),
]

SPORT_RANKS = ['II взрослый', 'I взрослый', 'КМС', 'МС', 'МСМК']

ALLERGIES_POOL = [
    'Не выявлено',
    'Не выявлено',
    'Не выявлено',
    'Поллиноз (пыльца берёзы в мае)',
    'Пищевая аллергия на цитрусовые',
    'Аллергическая реакция на пенициллин',
    'Чувствительность к НПВП',
    'Не выявлено, группа здоровья I',
]

LOAD_TYPES = [
    'Аэробная база',
    'Интервальная работа',
    'Восстановительная сессия',
    'Силовая подготовка',
    'Темповая тренировка',
    'Тестирование МПК',
]

HR_ZONES = ['Z1 (50–60%)', 'Z2 (60–70%)', 'Z3 (70–80%)', 'Z4 (80–90%)', 'Z5 (90–100%)']

LOAD_COMMENTS = [
    'Нагрузка перенесена стабильно, пульс вернулся в норму за 4 минуты.',
    'Рекомендовано увеличить гидратацию и добавить 15 минут заминки.',
    'Показатели восстановления в целевом коридоре, допуск к следующему блоку.',
    'Признаки умеренного утомления, контроль ЧСС покоя утром обязателен.',
    'Скорректирована интенсивность по результатам утренней телеметрии.',
    'Отличная динамика аэробной эффективности в рамках цикла 2026 года.',
]

MEDICAL_NOTES_NORMAL = [
    'Показатели в пределах индивидуальной нормы. Допуск подтверждён.',
    'Ровный синусовый ритм, восстановление удовлетворительное.',
    'Жалоб нет, реакция ССС на нагрузку адекватная.',
    'Оптимальная сатурация и вариабельность ритма.',
]

MEDICAL_NOTES_OVERLOAD = [
    'Зафиксирован риск перегрузки: снизить интенсивность на 20% и повторить замер.',
    'Повышенная ЧСС и сниженный индекс восстановления. Назначен восстановительный день.',
    'Умеренное снижение SpO2 после интервалов, рекомендован осмотр врача центра.',
    'Превышение целевого пульсового порога, требуется коррекция тренировочного плана.',
]

CHAT_TEMPLATES_ATHLETE = [
    'Доброе утро! После вчерашней сессии ЧСС покоя {hr} уд/мин, самочувствие хорошее.',
    'Подскажите, стоит ли сегодня выполнять интервалы в полной зоне Z4?',
    'Отправил свежие показатели телеметрии за утро, лёгкая усталость в ногах.',
    'Спал 8 часов, пульс утром стабильный, готов к плановой нагрузке.',
    'Во время заминки почувствовал небольшой дискомфорт, снизил темп.',
    'Спасибо за корректировку плана, восстановление прошло заметно легче.',
    'Когда лучше пройти контрольный замер VO2max в этом месяце?',
    'Принял рекомендации по питанию и воде, самочувствие ровное.',
]

CHAT_TEMPLATES_COACH = [
    'Показатели вижу в системе. Сегодня держим зону Z2–Z3 без ускорений.',
    'Рекомендую добавить 20 минут растяжки и контрольный замер ЧСС вечером.',
    'Отлично, динамика восстановления положительная — продолжаем по графику.',
    'Снижаем объём на 15% до стабилизации индекса восстановления выше 70.',
    'Контрольный замер назначен на четверг в 10:00 в кабинете диагностики.',
    'Обрати внимание на уровень SpO2 и водный баланс после тренировки.',
    'Подтверждаю допуск к следующему микроциклу. Держи связь после занятия.',
    'Запись телеметрии подписана и проверена. При ухудшении самочувствия сразу пиши.',
]

SOKOLOV_DIALOG = [
    (True, 'Доброе утро, Дмитрий Андреевич! Утренний пульс покоя 54 уд/мин, спал отлично.', datetime(2026, 11, 2, 8, 15)),
    (False, 'Доброе утро, Артём! Показатели отличные, сегодня работаем аэробную базу в зоне Z2.', datetime(2026, 11, 2, 8, 42)),
    (True, 'Выполнил 60 минут, средний пульс 148. Чувствую хороший запас сил.', datetime(2026, 11, 5, 11, 20)),
    (False, 'Принял. На завтра запланирую темповую сессию, не забудь про разминку 15 минут.', datetime(2026, 11, 5, 12, 5)),
    (True, 'После интервалов пульс восстанавливался чуть медленнее обычного, но жалоб нет.', datetime(2026, 11, 12, 13, 10)),
    (False, 'Вижу лёгкую просадку индекса восстановления в телеметрии. Завтра делаем восстановительную сессию.', datetime(2026, 11, 12, 13, 38)),
    (True, 'Понял, спасибо! Добавил электролиты и лёгкую заминку, стало намного лучше.', datetime(2026, 11, 18, 9, 50)),
    (False, 'Хорошо. Контрольный замер VO2max и лактата проведём в начале декабря.', datetime(2026, 11, 18, 10, 14)),
    (True, 'Прошёл декабрьское тестирование, жду вашего заключения по допуску.', datetime(2026, 12, 4, 11, 5)),
    (False, 'Заключение оформлено и подписано HMAC-SHA256. Статус: Допущен без ограничений.', datetime(2026, 12, 4, 11, 40)),
    (True, 'Отличные новости! Можно выходить на полную интенсивность на следующей неделе?', datetime(2026, 12, 10, 14, 22)),
    (False, 'Да, но контролируем верхний порог ЧСС не выше 188 уд/мин на пиковых отрезках.', datetime(2026, 12, 10, 14, 55)),
    (True, 'Загрузил свежие данные за сегодня: пульс стабилен, SpO2 98.4%.', datetime(2026, 12, 18, 10, 12)),
    (False, 'Проверил телеметрию — идеальная адаптация к нагрузкам конца сезона 2026.', datetime(2026, 12, 18, 10, 35)),
]

ORLOVA_DIALOG = [
    (True, 'Здравствуйте! После шоссейной тренировки немного повышенное давление.', datetime(2026, 10, 8, 15, 10)),
    (False, 'Здравствуйте, Мария! Зафиксируйте повторный замер через 30 минут в покое.', datetime(2026, 10, 8, 15, 28)),
    (True, 'Перемерила: 122/78, пульс снизился до 62 уд/мин.', datetime(2026, 10, 8, 16, 4)),
    (False, 'Хорошо, это в рамках восстановления. Завтра объём сокращаем на 20%.', datetime(2026, 10, 8, 16, 20)),
    (True, 'Спасибо, на следующий день самочувствие полностью восстановилось.', datetime(2026, 10, 14, 9, 30)),
    (False, 'Отлично, держим контроль SpO2 и индекса восстановления всю неделю.', datetime(2026, 10, 14, 9, 55)),
    (True, 'Подготовила данные по последним заездам для декабрьского осмотра.', datetime(2026, 12, 3, 12, 15)),
    (False, 'Принял в работу, посмотрю динамику VO2max до пятницы.', datetime(2026, 12, 3, 12, 40)),
    (True, 'Подскажите время приёма для продления допуска.', datetime(2026, 12, 15, 10, 20)),
    (False, 'Записал вас на среду в 11:00, кабинет спортивной кардиологии.', datetime(2026, 12, 15, 10, 48)),
]

AUDIT_INIT_EVENTS = [
    ('SYSTEM_INIT', 'INFO', '127.0.0.1', 'Инициализация защищённой ИС «Центр спортивной медицины» (SportMed, 2026). Создано 8 таблиц PostgreSQL.'),
    ('CRYPTO_INIT', 'INFO', '127.0.0.1', 'Активированы модули Fernet (AES-128-CBC + HMAC), PBKDF2-HMAC-SHA256 (600 000 итераций) и SHA-256 Hash Chain.'),
    ('RBAC_POLICY_LOAD', 'INFO', '127.0.0.1', 'Загружена 5-уровневая ролевая модель RBAC: guest, client, worker, admin, owner.'),
    ('USER_SEED_COMPLETE', 'INFO', '127.0.0.1', 'Сформированы системные и синтетические учётные записи пользователей (106 аккаунтов, уникальные соли PBKDF2).'),
    ('PROGRAM_REGISTRY_READY', 'INFO', '127.0.0.1', 'Зарегистрированы 8 программ спортивно-медицинского сопровождения по дисциплинам 2026 года.'),
    ('ATHLETE_PROFILES_ENCRYPTED', 'INFO', '127.0.0.1', 'Зашифрованы медицинские карты и аллергоанамнез 64 обезличенных профилей спортсменов (ATH-2026-XXXX).'),
    ('TELEMETRY_BATCH_SIGNED', 'INFO', '127.0.0.1', 'Загружен массив биометрической телеметрии 2026 года с шифрованием Fernet и подписью HMAC-SHA256.'),
    ('TRAINING_LOAD_SYNC', 'INFO', '127.0.0.1', 'Импортирован журнал тренировочных нагрузок (session-RPE) за сезон 2026 года.'),
    ('CHAT_CHANNEL_SECURED', 'INFO', '127.0.0.1', 'Инициализирован защищённый канал переписки «спортсмен ↔ тренер-врач» с шифрованием сообщений Fernet.'),
    ('SQL_VIEW_CREATED', 'INFO', '127.0.0.1', 'Создано аналитическое представление PostgreSQL v_athlete_load_summary.'),
    ('ANTI_IDOR_CHECK_READY', 'INFO', '127.0.0.1', 'Подготовлены изолированные пары для проверки анти-IDOR: athlete_sokolov/coach_volkov и athlete_orlova/coach_orlov.'),
    ('SEED_VERIFIED', 'INFO', '127.0.0.1', 'Первичная инициализация базы данных sportmed_db завершена успешно, цепочка аудита активна.'),
]


def random_phone() -> str:
    return f'+79{random.randint(10, 99)}{random.randint(1000000, 9999999)}'


def random_med_card() -> str:
    return f'SM-26-{random.randint(100000, 999999)}'


def random_fio() -> str:
    """Согласованные по полу русские ФИО."""
    if random.random() < 0.5:
        return f'{fake.last_name_male()} {fake.first_name_male()} {fake.middle_name_male()}'
    return f'{fake.last_name_female()} {fake.first_name_female()} {fake.middle_name_female()}'


def random_daytime_dt(start_date: date, end_date: date) -> datetime:
    """Строго дневное время (08:00–19:30) в пределах 2026 года."""
    delta_days = (end_date - start_date).days
    d = start_date + timedelta(days=random.randint(0, delta_days))
    hour = random.randint(8, 19)
    minute = random.choice([0, 15, 30]) if hour == 19 else random.choice([0, 10, 15, 20, 30, 40, 45, 50])
    return datetime(d.year, d.month, d.day, hour, minute)


def build_telemetry_record(athlete: AthleteProfile, measured_at: datetime, force_normal: bool = False) -> TelemetryRecord:
    """Создаёт запись телеметрии, зашифрованную Fernet и подписанную HMAC-SHA256."""
    is_overload = False if force_normal else (random.random() < 0.09)
    if is_overload:
        hr = random.randint(int(athlete.max_hr_limit * 0.90), min(208, athlete.max_hr_limit + 6))
        spo2 = round(random.uniform(92.4, 94.8), 1)
        vo2_max = round(random.uniform(46.0, 58.0), 1)
        recovery_idx = random.randint(24, 46)
        bp_sys = random.randint(136, 158)
        bp_dia = random.randint(86, 98)
        lactate = round(random.uniform(4.6, 8.2), 2)
        hrv_ms = random.randint(24, 44)
        note = random.choice(MEDICAL_NOTES_OVERLOAD)
    else:
        hr = random.randint(athlete.resting_hr_norm + 4, int(athlete.max_hr_limit * 0.84))
        spo2 = round(random.uniform(96.0, 99.6), 1)
        vo2_max = round(random.uniform(52.0, 71.5), 1)
        recovery_idx = random.randint(60, 96)
        bp_sys = random.randint(108, 130)
        bp_dia = random.randint(64, 82)
        lactate = round(random.uniform(1.1, 3.8), 2)
        hrv_ms = random.randint(52, 98)
        note = random.choice(MEDICAL_NOTES_NORMAL)

    rec = TelemetryRecord(
        athlete_id=athlete.id,
        recorded_by_id=athlete.coach_id,
        measured_at=measured_at,
        heart_rate_bpm=hr,
        spo2_percent=spo2,
        vo2_max=vo2_max,
        recovery_index=recovery_idx,
        overload_flag=is_overload,
        created_at=measured_at,
    )
    rec.metrics_detail = {
        'bp_sys': bp_sys,
        'bp_dia': bp_dia,
        'lactate': lactate,
        'hrv_ms': hrv_ms,
    }
    rec.medical_note = note
    rec.sign()
    return rec


def create_analytics_view():
    """Создаёт или обновляет аналитическое представление PostgreSQL v_athlete_load_summary."""
    db.session.execute(text('DROP VIEW IF EXISTS v_athlete_load_summary CASCADE'))
    db.session.execute(text("""
        CREATE OR REPLACE VIEW v_athlete_load_summary AS
        SELECT
            ap.id AS athlete_id,
            ap.anonymized_code,
            au.full_name AS athlete_name,
            cu.full_name AS coach_name,
            mp.name AS program_name,
            mp.sport_discipline,
            ap.clearance_status,
            COALESCE(t.telemetry_count, 0) AS telemetry_count,
            COALESCE(t.avg_hr_bpm, 0)::numeric(6,1) AS avg_hr_bpm,
            COALESCE(t.avg_spo2_percent, 0)::numeric(5,1) AS avg_spo2_percent,
            COALESCE(t.avg_vo2_max, 0)::numeric(5,1) AS avg_vo2_max,
            COALESCE(t.avg_recovery_index, 0)::numeric(5,1) AS avg_recovery_index,
            COALESCE(t.overload_events, 0) AS overload_events,
            COALESCE(l.training_sessions_count, 0) AS training_sessions_count,
            COALESCE(l.total_load_units, 0) AS total_load_units,
            COALESCE(l.completed_sessions_count, 0) AS completed_sessions_count,
            t.last_measured_at
        FROM athlete_profiles ap
        JOIN users au ON au.id = ap.user_id
        JOIN users cu ON cu.id = ap.coach_id
        JOIN med_programs mp ON mp.id = ap.program_id
        LEFT JOIN (
            SELECT
                athlete_id,
                COUNT(*) AS telemetry_count,
                AVG(heart_rate_bpm) AS avg_hr_bpm,
                AVG(spo2_percent) AS avg_spo2_percent,
                AVG(vo2_max) AS avg_vo2_max,
                AVG(recovery_index) AS avg_recovery_index,
                SUM(CASE WHEN overload_flag THEN 1 ELSE 0 END) AS overload_events,
                MAX(measured_at) AS last_measured_at
            FROM telemetry_records
            GROUP BY athlete_id
        ) t ON t.athlete_id = ap.id
        LEFT JOIN (
            SELECT
                athlete_id,
                COUNT(*) AS training_sessions_count,
                SUM(load_units) AS total_load_units,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_sessions_count
            FROM training_loads
            GROUP BY athlete_id
        ) l ON l.athlete_id = ap.id
        ORDER BY ap.anonymized_code
    """))
    db.session.commit()


def seed_database():
    with app.app_context():
        db.session.execute(text('DROP VIEW IF EXISTS v_athlete_load_summary CASCADE'))
        db.session.commit()
        db.drop_all()
        db.create_all()

        print('Начинаем генерацию тестовых данных для ИС «Центр спортивной медицины» (SportMed, 2026)...')

        # 1. Фиксированные системные и анти-IDOR учётные записи
        fixed_users = [
            ('owner_sm', 'owner@sportmed.ru', 'Громов Виктор Павлович', 'Owner#2026!', 'owner', '+79102220001'),
            ('admin_sm', 'admin@sportmed.ru', 'Курило Ирина Петровна', 'Admin#2026!', 'admin', '+79102220002'),
            ('coach_volkov', 'coach1@sportmed.ru', 'Волков Дмитрий Андреевич', 'Coach#2026!', 'worker', '+79102220003'),
            ('athlete_sokolov', 'athlete1@sportmed.ru', 'Соколов Артём Сергеевич', 'Athlete#2026!', 'client', '+79102220004'),
            ('coach_orlov', 'coach2@sportmed.ru', 'Орлов Михаил Игоревич', 'Coach#2026!', 'worker', '+79102220005'),
            ('athlete_orlova', 'athlete2@sportmed.ru', 'Орлова Мария Алексеевна', 'Athlete#2026!', 'client', '+79102220006'),
        ]

        users = []
        for username, email, full_name, pwd, role, phone in fixed_users:
            u = User(username=username, email=email, full_name=full_name, role=role)
            u.phone = phone
            u.set_password(pwd)
            u.created_at = datetime(2026, 1, 5, 9, 0)
            db.session.add(u)
            users.append(u)

        owner_user, admin_user, coach_volkov, athlete_sokolov_user, coach_orlov, athlete_orlova_user = users
        coaches = [coach_volkov, coach_orlov]
        athlete_users = [athlete_sokolov_user, athlete_orlova_user]

        # 4 дополнительных тренера-врача (worker)
        for i in range(1, 5):
            u = User(
                username=f'coach_med_{i:02d}',
                email=fake.unique.email(),
                full_name=random_fio(),
                role='worker',
            )
            u.phone = random_phone()
            u.set_password('SportMed#2026!')
            u.created_at = random_daytime_dt(date(2026, 1, 6), date(2026, 2, 15))
            db.session.add(u)
            users.append(u)
            coaches.append(u)

        # 96 дополнительных спортсменов (client)
        for i in range(1, 97):
            u = User(
                username=f'athlete_{i:03d}',
                email=fake.unique.email(),
                full_name=random_fio(),
                role='client',
            )
            u.phone = random_phone()
            u.set_password('SportMed#2026!')
            u.created_at = random_daytime_dt(date(2026, 1, 6), date(2026, 6, 30))
            db.session.add(u)
            users.append(u)
            athlete_users.append(u)

        db.session.commit()
        print(f'Пользователей создано: {len(users)} (6 фиксированных + 100 синтетических, PBKDF2-HMAC-SHA256)')

        # 2. 8 программ спортивно-медицинского сопровождения
        programs = []
        for idx, (name, discipline, intensity, schedule, max_ath, desc) in enumerate(PROGRAMS_DATA):
            if idx < 2:
                lead = coach_volkov
            elif idx < 4:
                lead = coach_orlov
            else:
                lead = coaches[idx % len(coaches)]
            p = MedProgram(
                name=name,
                sport_discipline=discipline,
                intensity_level=intensity,
                checkup_schedule=schedule,
                lead_coach_id=lead.id,
                max_athletes=max_ath,
                description=desc,
                created_at=datetime(2026, 1, 5, 10, 0),
            )
            db.session.add(p)
            programs.append(p)
        db.session.commit()
        print(f'Программ сопровождения создано: {len(programs)}')

        # 3. 64 обезличенных медицинских профиля AthleteProfile
        profiles = []

        # Демонстрационный профиль #1: athlete_sokolov -> coach_volkov
        p_sokolov = AthleteProfile(
            anonymized_code='ATH-2026-0001',
            user_id=athlete_sokolov_user.id,
            coach_id=coach_volkov.id,
            program_id=programs[0].id,
            sport_rank='КМС',
            birth_year=2002,
            resting_hr_norm=54,
            max_hr_limit=194,
            clearance_status='cleared',
            created_at=datetime(2026, 1, 5, 10, 30),
        )
        p_sokolov.medical_card = 'SM-26-100001'
        p_sokolov.allergies = 'Не выявлено'
        db.session.add(p_sokolov)
        profiles.append(p_sokolov)

        # Демонстрационный профиль #2: athlete_orlova -> coach_orlov (для проверки анти-IDOR)
        p_orlova = AthleteProfile(
            anonymized_code='ATH-2026-0002',
            user_id=athlete_orlova_user.id,
            coach_id=coach_orlov.id,
            program_id=programs[2].id,
            sport_rank='МС',
            birth_year=2001,
            resting_hr_norm=56,
            max_hr_limit=192,
            clearance_status='cleared',
            created_at=datetime(2026, 1, 5, 10, 45),
        )
        p_orlova.medical_card = 'SM-26-100002'
        p_orlova.allergies = 'Поллиноз (пыльца берёзы в мае)'
        db.session.add(p_orlova)
        profiles.append(p_orlova)

        # Ещё 62 профиля спортсменов (всего 64)
        for idx in range(3, 65):
            ath_user = athlete_users[idx - 1]
            prog = programs[(idx - 1) % len(programs)]
            # Распределяем тренеров так, чтобы у coach_volkov и coach_orlov было по ~12 спортсменов
            if idx <= 12:
                coach = coach_volkov
            elif idx <= 22:
                coach = coach_orlov
            else:
                coach = coaches[idx % len(coaches)]

            roll = random.random()
            if roll < 0.80:
                status = 'cleared'
            elif roll < 0.94:
                status = 'restricted'
            else:
                status = 'suspended'

            resting_hr = random.randint(46, 66)
            birth_year = random.randint(1990, 2008)
            prof = AthleteProfile(
                anonymized_code=f'ATH-2026-{idx:04d}',
                user_id=ath_user.id,
                coach_id=coach.id,
                program_id=prog.id,
                sport_rank=random.choice(SPORT_RANKS),
                birth_year=birth_year,
                resting_hr_norm=resting_hr,
                max_hr_limit=random.randint(182, 200),
                clearance_status=status,
                created_at=random_daytime_dt(date(2026, 1, 5), date(2026, 3, 1)),
            )
            prof.medical_card = random_med_card()
            prof.allergies = random.choice(ALLERGIES_POOL)
            db.session.add(prof)
            profiles.append(prof)

        db.session.commit()
        print(f'Профилей спортсменов создано: {len(profiles)} (Fernet для медкарты и аллергий)')

        # 4. Биометрическая телеметрия: 5460 записей (08:00–19:30, строго 2026 год, Fernet + HMAC-SHA256)
        start_2026 = date(2026, 1, 5)
        end_2026 = date(2026, 12, 22)
        telemetry_batch = []
        telemetry_total = 0

        # Гарантированно 60 записей для athlete_sokolov (распределены по всем 12 месяцам 2026)
        for m in range(1, 13):
            max_day = 22 if m == 12 else 27
            for k in range(5):
                day_num = min(max_day, 5 + k * 5)
                hour = random.randint(8, 19)
                minute = random.choice([0, 15, 30]) if hour == 19 else random.choice([0, 15, 30, 45])
                m_dt = datetime(2026, m, day_num, hour, minute)
                telemetry_batch.append(build_telemetry_record(p_sokolov, m_dt, force_normal=(m == 12 and k == 4)))
                telemetry_total += 1

        # Гарантированно 40 записей для athlete_orlova (по всем 12 месяцам 2026)
        for m in range(1, 13):
            max_day = 22 if m == 12 else 27
            count_in_month = 4 if m <= 4 else 3
            for k in range(count_in_month):
                day_num = min(max_day, 6 + k * 6)
                hour = random.randint(8, 19)
                minute = random.choice([0, 15, 30]) if hour == 19 else random.choice([0, 15, 30, 45])
                m_dt = datetime(2026, m, day_num, hour, minute)
                telemetry_batch.append(build_telemetry_record(p_orlova, m_dt))
                telemetry_total += 1

        # Ещё 5360 записей по всем 64 профилям равномерно по всем месяцам 2026 года
        month_ranges = [
            (date(2026, 1, 5), date(2026, 1, 31)),
            (date(2026, 2, 1), date(2026, 2, 28)),
            (date(2026, 3, 1), date(2026, 3, 31)),
            (date(2026, 4, 1), date(2026, 4, 30)),
            (date(2026, 5, 1), date(2026, 5, 31)),
            (date(2026, 6, 1), date(2026, 6, 30)),
            (date(2026, 7, 1), date(2026, 7, 31)),
            (date(2026, 8, 1), date(2026, 8, 31)),
            (date(2026, 9, 1), date(2026, 9, 30)),
            (date(2026, 10, 1), date(2026, 10, 31)),
            (date(2026, 11, 1), date(2026, 11, 30)),
            (date(2026, 12, 1), date(2026, 12, 22)),
        ]
        for i in range(5360):
            prof = profiles[i % len(profiles)]
            m_start, m_end = month_ranges[i % 12]
            m_dt = random_daytime_dt(m_start, m_end)
            telemetry_batch.append(build_telemetry_record(prof, m_dt))
            telemetry_total += 1
            if len(telemetry_batch) >= 1000:
                db.session.bulk_save_objects(telemetry_batch)
                db.session.commit()
                telemetry_batch.clear()

        if telemetry_batch:
            db.session.bulk_save_objects(telemetry_batch)
            db.session.commit()
            telemetry_batch.clear()
        print(f'Записей телеметрии создано: {telemetry_total} (2026 год, 08:00–19:30, Fernet + HMAC-SHA256)')

        # 5. Тренировочные нагрузки: 1260 записей (строго 2026 год)
        load_batch = []
        load_statuses = ['completed'] * 68 + ['planned'] * 16 + ['adjusted'] * 11 + ['cancelled'] * 5

        def make_load(prof: AthleteProfile, s_dt: datetime, status: str | None = None) -> TrainingLoad:
            duration = random.choice([40, 45, 55, 60, 70, 75, 90, 105, 120])
            rpe = random.randint(3, 9)
            st = status or random.choice(load_statuses)
            return TrainingLoad(
                athlete_id=prof.id,
                coach_id=prof.coach_id,
                session_date=s_dt,
                load_type=random.choice(LOAD_TYPES),
                duration_min=duration,
                target_hr_zone=random.choice(HR_ZONES),
                rpe_score=rpe,
                load_units=duration * rpe,
                status=st,
                coach_comment=random.choice(LOAD_COMMENTS),
                created_at=s_dt,
            )

        # Минимум 24 нагрузки для athlete_sokolov
        for m in range(1, 13):
            for k in range(2):
                day_num = min(22 if m == 12 else 26, 6 + k * 11)
                s_dt = datetime(2026, m, day_num, random.choice([9, 11, 14, 16]), random.choice([0, 30]))
                st = 'planned' if (m == 12 and k == 1) else ('completed' if k == 0 else random.choice(['completed', 'adjusted']))
                load_batch.append(make_load(p_sokolov, s_dt, status=st))

        # 16 нагрузок для athlete_orlova
        for k in range(16):
            s_dt = random_daytime_dt(start_2026, end_2026)
            load_batch.append(make_load(p_orlova, s_dt))

        # Ещё 1220 нагрузок по всем 64 профилям
        for i in range(1220):
            prof = profiles[i % len(profiles)]
            m_start, m_end = month_ranges[i % 12]
            s_dt = random_daytime_dt(m_start, m_end)
            load_batch.append(make_load(prof, s_dt))
            if len(load_batch) >= 500:
                db.session.bulk_save_objects(load_batch)
                db.session.commit()
                load_batch.clear()

        if load_batch:
            db.session.bulk_save_objects(load_batch)
            db.session.commit()
            load_batch.clear()
        print('Записей тренировочных нагрузок создано: 1260 (2026 год)')

        # 6. Защищённый чат CoachMessage: 424 записи (Fernet, строго 2026 год)
        msg_batch = []

        # 14 осмысленных сообщений в диалоге athlete_sokolov <-> coach_volkov
        for from_athlete, text_body, sent_dt in SOKOLOV_DIALOG:
            msg = CoachMessage(
                athlete_id=p_sokolov.id,
                sender_id=athlete_sokolov_user.id if from_athlete else coach_volkov.id,
                recipient_id=coach_volkov.id if from_athlete else athlete_sokolov_user.id,
                is_read=True,
                sent_at=sent_dt,
            )
            msg.content = text_body
            msg_batch.append(msg)

        # 10 осмысленных сообщений в диалоге athlete_orlova <-> coach_orlov
        for from_athlete, text_body, sent_dt in ORLOVA_DIALOG:
            msg = CoachMessage(
                athlete_id=p_orlova.id,
                sender_id=athlete_orlova_user.id if from_athlete else coach_orlov.id,
                recipient_id=coach_orlov.id if from_athlete else athlete_orlova_user.id,
                is_read=True,
                sent_at=sent_dt,
            )
            msg.content = text_body
            msg_batch.append(msg)

        # Ещё 400 сообщений по всем профилям
        for i in range(400):
            prof = profiles[i % len(profiles)]
            from_athlete = (i % 2 == 0)
            sent_dt = random_daytime_dt(start_2026, end_2026)
            if from_athlete:
                sender_id = prof.user_id
                recipient_id = prof.coach_id
                body = random.choice(CHAT_TEMPLATES_ATHLETE).format(hr=random.randint(prof.resting_hr_norm, prof.resting_hr_norm + 10))
            else:
                sender_id = prof.coach_id
                recipient_id = prof.user_id
                body = random.choice(CHAT_TEMPLATES_COACH)
            msg = CoachMessage(
                athlete_id=prof.id,
                sender_id=sender_id,
                recipient_id=recipient_id,
                is_read=(sent_dt < datetime(2026, 12, 19, 0, 0)),
                sent_at=sent_dt,
            )
            msg.content = body
            msg_batch.append(msg)

        db.session.bulk_save_objects(msg_batch)
        db.session.commit()
        print(f'Сообщений защищённого чата создано: {len(msg_batch)} (Fernet)')

        # 7. Аналитическое SQL-представление PostgreSQL
        create_analytics_view()
        print('SQL-представление v_athlete_load_summary создано.')

        # 8. 12 стартовых событий AuditLog с валидной SHA-256 цепочкой
        for idx, (action, status, ip, details) in enumerate(AUDIT_INIT_EVENTS):
            actor = owner_user if idx < 5 else admin_user
            AuditLog.log_event(
                action=action,
                details=details,
                status=status,
                user=actor,
                ip_address=ip,
                commit=True,
            )
        ok, total_audit, msg_audit = AuditLog.verify_chain()
        print(f'Журнал AuditLog инициализирован: {msg_audit}')

        # Итоговые счётчики по всем таблицам
        counts = {
            'users': User.query.count(),
            'med_programs': MedProgram.query.count(),
            'athlete_profiles': AthleteProfile.query.count(),
            'telemetry_records': TelemetryRecord.query.count(),
            'training_loads': TrainingLoad.query.count(),
            'coach_messages': CoachMessage.query.count(),
            'audit_logs': AuditLog.query.count(),
        }
        print('\nИтоговые счётчики таблиц sportmed_db:')
        for tbl, cnt in counts.items():
            print(f'  - {tbl}: {cnt}')
        print(f'Всего записей: {sum(counts.values())}')
        print(f'Проверка цепочки SHA-256: {"OK" if ok else "FAIL"} ({total_audit} записей)')


if __name__ == '__main__':
    seed_database()
