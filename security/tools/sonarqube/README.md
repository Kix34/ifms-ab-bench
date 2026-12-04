# SonarQube Community як другий засіб SAST (підрозділ 3.3)

Перевіряє SonarQube поряд із Semgrep, зокрема на дефекті EXP-01 (SQL-ін'єкція в коді Rust),
і порівнює покриття. Сканується серверна частина (Rust) разом із вразливим лабораторним
кодом `backend/src/lab/` і клієнтська частина (TypeScript).

**Версії.** SonarQube Community Build `26.5.0.122743-community`, SonarScanner CLI `11`. Rust є
в Community Build з 25.5 і до 26.10 включно; з 26.11 його вилучено (потрібен сторонній
плагін). Для Rust у SonarQube поєднуються нативні правила (профіль «Sonar way») та імпорт
звіту Clippy (`sonar.rust.clippy.reportPaths`); окремого правила для SQL-ін'єкцій немає.

## Запуск

```sh
# з кореня репозиторію; потрібні Docker, Rust-тулчейн на хості (для звіту Clippy), Node
security/tools/sonarqube/run.sh
# якщо сервер уже налаштований, передайте пароль адміністратора:
SONAR_ADMIN_PW='…' security/tools/sonarqube/run.sh
```

Скрипт піднімає сервер (том `ifms-sonar-data`), за потреби змінює початковий пароль
`admin/admin` і створює токен аналізу (пароль і токен у репозиторій не потрапляють), генерує
звіти Clippy, запускає сканер для обох проєктів і вивантажує знахідки.

> Чому Clippy-звіт імпортується, а не запускається сервером: нативний сенсор Clippy виконує
> `cargo clippy` на машині сканера, а в образі сканера тулчейна Rust немає. Тому звіт Clippy
> формується на хості (`cargo clippy --message-format=json`) і передається через
> `sonar.rust.clippy.reportPaths` — так само, як це роблять у CI.

## Результат

- `summary.md` — зведення і порівняння з Semgrep (таблиця 3.3 роботи).
- `issues-ifms-backend.json`, `issues-ifms-frontend.json` — сирі знахідки з `api/issues/search`.
- `clippy-prod.json`, `clippy-vuln-lab.json` — звіти Clippy (обидва чисті: CI блокує за
  `-D warnings`).

Зупинити сервер: `docker rm -f ifms-sonar`. Видалити дані: `docker volume rm ifms-sonar-data
ifms-sonar-logs`.
