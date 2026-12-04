# EXP-07 — небезопасный Dockerfile (контейнер / IaC)

Контролируемый дефект для класса «проверка конфигурации контейнеров» (Trivy `config`). Фикстура никогда не собирается и не разворачивается.

| Вариант | Файл | Что внутри |
|---|---|---|
| `vulnerable` | `vulnerable/Dockerfile` | базовый образ без тега (`latest`) с полной ОС; `ADD` по URL; `apt-get` без `--no-install-recommends`; учётные данные-заглушка в `ENV`; открыт порт 22; нет `USER` (процесс от root); нет `HEALTHCHECK` |
| `fixed` | `fixed/Dockerfile` | копия рабочего `backend/Dockerfile`: многоэтапная сборка, distroless `nonroot` (uid 65532), `HEALTHCHECK`, без секретов |

## Запуск

```sh
security/scripts/run-trivy.sh <label> fixture vulnerable   # exit 1
security/scripts/run-trivy.sh <label> fixture fixed        # exit 0
```

Фактический результат (Trivy 0.76.2, проверки по умолчанию, 2026-11-27; `security/evidence/exp-07-container/`):
- `vulnerable` — 5 нарушений из 27 проверок: DS-0001 (MEDIUM, нет тега), DS-0002 (HIGH, root), DS-0004 (MEDIUM, порт 22), DS-0026 (LOW, нет HEALTHCHECK), DS-0029 (HIGH, `--no-install-recommends`). Порог HIGH/CRITICAL даёт 2 находки, exit 1.
- `fixed` — 0 находок, exit 0.

`ADD` по URL и секрет в `ENV` проверками `config` по умолчанию не отмечены. Это наблюдение, а не исправление фикстуры.
