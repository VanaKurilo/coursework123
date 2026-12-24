-- =======================================================================
-- SQL-запросы для проверки базы данных sportmed_db (SportMed, 2026)
-- ИС «Центр спортивной медицины»
-- =======================================================================

-- 1. Сводка количества записей по всем 8 таблицам
SELECT 'users' AS table_name, COUNT(*) AS rows_cnt FROM users
UNION ALL SELECT 'med_programs', COUNT(*) FROM med_programs
UNION ALL SELECT 'athlete_profiles', COUNT(*) FROM athlete_profiles
UNION ALL SELECT 'telemetry_records', COUNT(*) FROM telemetry_records
UNION ALL SELECT 'training_loads', COUNT(*) FROM training_loads
UNION ALL SELECT 'coach_messages', COUNT(*) FROM coach_messages
UNION ALL SELECT 'user_sessions', COUNT(*) FROM user_sessions
UNION ALL SELECT 'audit_logs', COUNT(*) FROM audit_logs;

-- 2. Проверка хеширования паролей (pbkdf2:sha256:600000$) и шифрования телефонов (gAAAAAB...)
SELECT
    id,
    username,
    email,
    role,
    LEFT(password_hash, 32) AS hash_prefix,
    LEFT(phone, 28) AS phone_cipher_preview
FROM users
ORDER BY id
LIMIT 12;

-- 3. Проверка шифрования медицинских карт и аллергий в athlete_profiles (Fernet: gAAAAAB...)
SELECT
    id,
    anonymized_code,
    sport_rank,
    birth_year,
    clearance_status,
    LEFT(medical_card_enc, 32) AS med_card_cipher,
    LEFT(allergies_enc, 32) AS allergies_cipher
FROM athlete_profiles
ORDER BY id
LIMIT 10;

-- 4. Проверка шифрования телеметрии (Fernet) и подписи целостности HMAC-SHA256
SELECT
    id,
    athlete_id,
    measured_at,
    heart_rate_bpm,
    spo2_percent,
    vo2_max,
    recovery_index,
    overload_flag,
    LEFT(metrics_enc, 28) AS metrics_cipher,
    LEFT(medical_note_enc, 28) AS note_cipher,
    LEFT(hmac_signature, 24) AS hmac_prefix,
    LENGTH(hmac_signature) AS hmac_len
FROM telemetry_records
ORDER BY id
LIMIT 10;

-- 5. Проверка диапазона дат и времени суток (строго 2026 год, 08:00–19:30)
SELECT
    MIN(measured_at) AS min_measured_at,
    MAX(measured_at) AS max_measured_at,
    MIN(measured_at::time) AS earliest_time,
    MAX(measured_at::time) AS latest_time,
    COUNT(*) AS total_telemetry,
    SUM(CASE WHEN EXTRACT(YEAR FROM measured_at) <> 2026 THEN 1 ELSE 0 END) AS non_2026_rows
FROM telemetry_records;

-- 6. Распределение телеметрии по месяцам 2026 года
SELECT
    EXTRACT(MONTH FROM measured_at)::int AS month_2026,
    COUNT(*) AS records_cnt,
    ROUND(AVG(heart_rate_bpm)::numeric, 1) AS avg_hr,
    ROUND(AVG(spo2_percent)::numeric, 1) AS avg_spo2,
    SUM(CASE WHEN overload_flag THEN 1 ELSE 0 END) AS overload_cnt
FROM telemetry_records
GROUP BY month_2026
ORDER BY month_2026;

-- 7. Проверка шифрования сообщений защищённого чата (Fernet: gAAAAAB...)
SELECT
    id,
    athlete_id,
    sender_id,
    recipient_id,
    sent_at,
    is_read,
    LEFT(content_enc, 32) AS content_cipher_preview
FROM coach_messages
ORDER BY sent_at DESC
LIMIT 10;

-- 8. Проверка диапазона дат тренировочных нагрузок и чата (строго 2026 год)
SELECT 'telemetry_records' AS tbl, MIN(measured_at) AS min_dt, MAX(measured_at) AS max_dt, COUNT(*) AS cnt FROM telemetry_records
UNION ALL
SELECT 'training_loads', MIN(session_date), MAX(session_date), COUNT(*) FROM training_loads
UNION ALL
SELECT 'coach_messages', MIN(sent_at), MAX(sent_at), COUNT(*) FROM coach_messages;

-- 9. Выборка из аналитического SQL-представления v_athlete_load_summary
SELECT
    anonymized_code,
    athlete_name,
    coach_name,
    sport_discipline,
    clearance_status,
    telemetry_count,
    avg_hr_bpm,
    avg_spo2_percent,
    avg_vo2_max,
    avg_recovery_index,
    overload_events,
    training_sessions_count,
    total_load_units,
    last_measured_at
FROM v_athlete_load_summary
ORDER BY athlete_id
LIMIT 15;

-- 10. Активные и недавние сессионные токены (5 мин / 15 мин для owner)
SELECT
    s.id,
    u.username,
    u.role,
    LEFT(s.token, 14) AS token_prefix,
    s.created_at,
    s.expires_at,
    s.is_active
FROM user_sessions s
JOIN users u ON u.id = s.user_id
ORDER BY s.created_at DESC
LIMIT 10;

-- 11. Последние записи неизменяемого журнала аудита ИБ с цепочкой SHA-256
SELECT
    id,
    timestamp,
    username_snapshot,
    action,
    status,
    LEFT(prev_hash, 12) AS prev_h,
    LEFT(curr_hash, 12) AS curr_h,
    LEFT(details, 70) AS details_preview
FROM audit_logs
ORDER BY id DESC
LIMIT 15;
