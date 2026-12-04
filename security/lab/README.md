# Уязвимый стенд (Vulnerable Lab)

Изолированный стенд с намеренно внесёнными уязвимостями для воспроизведения экспериментов EXP-01…06: показать уязвимость (сайт / терминал / инструмент), сделать скриншот, затем показать обнаружение и исправленное поведение. Стенд не расходится с основным кодом: уязвимости живут в отдельном модуле под Cargo-feature и включаются флагом.

> **Предупреждение.** Это намеренно небезопасная сборка. Поднимать только локально, не публиковать, не разворачивать. Доступ ограничен `127.0.0.1`.

## Как это устроено
- Уязвимый код backend — в `backend/src/lab/`, компилируется только с feature `vuln-lab` (по умолчанию выключен). Production-образ и сборка `main` его не содержат.
- Активные уязвимости выбираются переменной `IFMS_LAB_VULNS` (через запятую): `sqli`, `bola`, `jwt`, `revocation`, `upload`, `passwd`, `pwreuse`, `lockout`, `rbac`, `cors`, `cookie`, `mfa-replay`, `mfa-window`. Флаги `pwreuse`, `lockout`, `rbac`, `cors`, `cookie` добавлены для исследования покрытия ASVS (2026-11-27); первые два воспроизводят дефекты, найденные и исправленные в prod-коде при составлении эталона. Флаги `mfa-replay` и `mfa-window` (2026-12-02) нарушают требования уровня **L2** и учитываются отдельно от эталона L1 (`research/asvs-coverage/v2/l2-selected.csv`), чтобы не менять лестницу L1, совпадающую с тезисами.
- `HealthService.Check` на стенде возвращает список активных уязвимостей; в интерфейсе сверху горит красный баннер «VULNERABLE LAB».
- Стенд — отдельный Compose-проект `ifms-lab` (`docker-compose.lab.yml`) на `127.0.0.1:8081`, со своей БД и секретами из `.env`. Защищённый стенд (`docker-compose.yml`, `:8080`) не затрагивается и может работать одновременно для сравнения «до/после».
- Frontend на стенде монтирует уязвимый `nginx.conf` из `security/fixtures/exp-04-misconfig/vulnerable` (EXP-04).
- Исследование покрытия ASVS: варианты заголовков по эмулированному HTTPS (`127.0.0.1:8443`, самоподписанный сертификат в docker-томе) — `security/lab/header-variants/` (HSTS до/после для V3.4.1, контрольный вариант без `frame-ancestors` для V3.4.6). Подключается отдельным compose-файлом, `docker-compose.lab.yml` не меняется; команды — в шапке `docker-compose.header-variants.yml`.

## Запуск

```sh
# 1. Секреты (если ещё нет): scripts/gen-env.ps1 (Windows) или sh scripts/gen-env.sh
# 2. Поднять стенд (по умолчанию активны все: sqli,bola,jwt,revocation,upload,passwd,pwreuse,lockout,rbac,cors,cookie,mfa-replay,mfa-window)
docker compose -f docker-compose.lab.yml up -d --build
docker compose -f docker-compose.lab.yml --profile tools run --rm seed-lab
# 3. Открыть http://127.0.0.1:8081  (красный баннер подтверждает lab-режим)

# Выбрать конкретные уязвимости:
IFMS_LAB_VULNS=sqli docker compose -f docker-compose.lab.yml up -d --build backend-lab
# Остановить и удалить данные стенда:
docker compose -f docker-compose.lab.yml --profile tools down -v
```

Пароль демо-аккаунтов — `SEED_DEMO_PASSWORD` в `.env`. Аккаунты: `admin_a@ifms.local`, `admin_b@ifms.local` и т.д. (две организации Company A и B).

## Сценарии: где уязвимость, где обнаружение, где исправление

| EXP | OWASP 2025 | Уязвимость на стенде `:8081` | Обнаружение | Исправлено на `:8080` |
|---|---|---|---|---|
| 01 SQLi | A05 Injection | Поиск товаров (страница Products) с инъекцией в строке возвращает товары чужой организации | SAST: Semgrep по `backend/src/lab/products.rs` (правило `ifms-rust-sqlx-query-built-with-format`) | Параметризованный запрос; тот же поиск данных чужой организации не выдаёт |
| 02 Уязвимая зависимость | A03 Supply Chain | — (демонстрируется инструментом) | SCA: Dependency-Check / pnpm audit по `security/fixtures/exp-02-sca/vulnerable` (lodash 4.17.20) | lodash 4.18.1 в `frontend/` |
| 03 Секрет | A04 Crypto Failures | — (демонстрируется инструментом) | Secret scanning: Gitleaks по `security/fixtures/exp-03-secret/vulnerable` (правило `ifms-live-api-key`) | Секрет только из окружения |
| 04 Заголовки | A02 Misconfiguration | `curl -I http://127.0.0.1:8081/` — нет `X-Content-Type-Options` | DAST: ZAP baseline по `:8081` (FAIL 10021) | Заголовок присутствует на `:8080` |
| 05 BOLA/IDOR | A01 Broken Access Control | Открыть заказ чужой организации по id (`#/orders/<id>` или `grpcurl`) | Ручное тестирование API + тесты `backend/tests/business_api.rs` | Чужой заказ → `NOT_FOUND` |
| Файлы | A01/A08 (ASVS V5.2–V5.3) | Загрузка (страница Documents) принимает любой тип и содержимое, путь строится из имени клиента — `../x.pdf` пишет вне тома загрузок (`upload`) | e2e `frontend/scripts/features-e2e.ts` | Allowlist расширений + сигнатура, имя только как метаданные, хранение под UUID |
| Смена пароля | A07 Auth Failures (ASVS V6.2.3) | Смена пароля без проверки текущего (`passwd`) | e2e `features-e2e.ts`; тесты `backend/tests/users_api.rs` | Неверный текущий пароль → `INVALID_ARGUMENT` (с блокировкой перебора) |
| Повтор пароля | A07 Auth Failures (ASVS V6.4.1) | Смена пароля на текущий или предыдущий принимается — первичный пароль может стать постоянным (`pwreuse`) | e2e `features-e2e.ts`; `backend/tests/lab_flags.rs` | Повтор текущего и предыдущего пароля → `INVALID_ARGUMENT` |
| Блокировка перебора | A07 Auth Failures (ASVS V6.3.1) | Блокировка только по email: 5 неудач с любого адреса запирают владельца везде (`lockout`) | `backend/tests/lab_flags.rs` | Блокировка по паре «email + IP»; nginx `limit_req` |
| Права на функции | A01 Broken Access Control (ASVS V8.2.1) | VIEWER/OPERATOR удаляет документы — DeleteFile проверяет только право чтения (`rbac`) | e2e `features-e2e.ts`; `backend/tests/lab_flags.rs` | `files:delete` только у ADMIN → `PERMISSION_DENIED` |
| CORS | A02 Misconfiguration (ASVS V3.4.2) | Backend отражает любой `Origin` в `Access-Control-Allow-Origin` с `Allow-Credentials: true` (`cors`); nginx по-прежнему пропускает к backend только POST | e2e `features-e2e.ts`; `backend/tests/lab_flags.rs` | CORS не включён (same-origin) |
| Cookie сессии | A07 Auth Failures (ASVS V3.3.1) | Cookie `ifms_session` без `Secure` и без префикса `__Host-` (`cookie`) | e2e `features-e2e.ts`; `backend/tests/lab_flags.rs` | `__Host-ifms_session; Secure; HttpOnly; SameSite=Strict` |
| Повтор кода TOTP | A07 Auth Failures (ASVS V6.5.1, L2) | Уже использованный код приложения-аутентификатора принимается снова (`mfa-replay`) | e2e `mfa-e2e.ts`; `backend/tests/lab_flags.rs` | Код с использованным шагом отклоняется |
| Срок жизни кода TOTP | A07 Auth Failures (ASVS V6.5.5, L2) | Код принимается в окне ±5 мин вместо ±30 с (`mfa-window`) | e2e `mfa-e2e.ts`; `backend/tests/lab_flags.rs` | Код за пределами шага ±1 отклоняется |
| 06 JWT | A07 Auth Failures | Запрос с поддельным/неподписанным токеном принимается (`jwt`); токен после выхода продолжает работать — проверка отозванного `jti` пропущена (`revocation`) | Автотесты `backend/tests/auth_api.rs`; e2e `frontend/scripts/jwt-forgery-e2e.ts` | Поддельный или отозванный токен → `UNAUTHENTICATED` |

EXP-02, EXP-03, EXP-04 на стенде присутствуют, но демонстрируются инструментами (отчёт/терминал), так как это свойства зависимостей, репозитория и конфигурации, а не «кликабельное» действие на сайте. EXP-01, EXP-05, EXP-06 показываются вживую на `:8081`.

## Быстрая проверка (lab против prod)
Автоматическая регрессия безопасности `security/tools/regression/run-regression.mjs` запускает все e2e-проверки (`auth`, `bola`, `jwt-forgery`, `features`) и сопоставляет шаги с требованиями ASVS:
Оба стенда проверяются по HTTPS: prod через TLS-вход `security/tls/` (`127.0.0.1:9443`), lab через `frontend-lab-tls` (`127.0.0.1:8443`, вариант `hsts-before`). Сертификат самоподписанный, клиент ему доверяет через `NODE_EXTRA_CA_CERTS`, проверка TLS не отключается.
```sh
bash security/lab/header-variants/gen-cert.sh                                   # один раз: сертификат в том ifms_lab_tls
docker compose -f docker-compose.yml -f security/tls/docker-compose.tls.yml up -d --wait
IFMS_HEADER_VARIANT=hsts-before docker compose -f docker-compose.lab.yml \
  -f security/lab/header-variants/docker-compose.header-variants.yml up -d --wait
bash security/tls/export-ca.sh /tmp/ifms-local-ca.crt
export NODE_EXTRA_CA_CERTS=/tmp/ifms-local-ca.crt IFMS_DEMO_PASSWORD=...
node security/tools/regression/run-regression.mjs prod https://127.0.0.1:9443   # все ожидания выполнены, иначе exit 1
node security/tools/regression/run-regression.mjs lab  https://127.0.0.1:8443   # отчёт «обнаружено X из 15 lab-дефектов»
```
Отчёты пишутся в `security/reports/regression/`. В CI это делает `.github/workflows/security-regression.yml`. V6.3.1 (`lockout`) через nginx не воспроизводится, потому что все запросы с одного хоста идут с одного IP; его проверяют интеграционные тесты `backend/tests/lockout.rs` и `lab_flags.rs`.

Историческая проверка M5 (`security/tools/lab-demo/lab-demo.mjs`, вывод `security/evidence/m5-lab/live-verification.txt`) рассчитана на токен в теле ответа входа и после перехода на cookie-сессию не запускается. Её заменяет регрессия.

## Добавление новой уязвимости для будущих тестов
1. Добавить вариант в `Vuln` и парсинг в `backend/src/lab/mod.rs`.
2. Реализовать уязвимый сервис в `backend/src/lab/`, делегируя безопасные методы существующему API.
3. Зарегистрировать под `#[cfg(feature = "vuln-lab")]` в `backend/src/app.rs` (для дефектов аутентификации — через `AuthLayer::new_lab`, как `revocation`; для точечных переключателей в сервисе — builder-метод под feature, как `UserApi::enable_lab_skip_current_password` (`passwd`) и `FileApi::enable_lab_unsafe_upload` (`upload`); для HTTP-уровня — слой tower, как `lab::cors`).
4. При необходимости — правило для сканера и фикстуру в `security/fixtures/`.
5. Проверить, что без feature сборка `main` чистая, а gating-сканеры зелёные.
