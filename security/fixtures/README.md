# Контролируемые дефекты (фикстуры) EXP-01…EXP-04, EXP-07

Здесь хранятся **эталонные копии** контролируемых уязвимостей: пары «уязвимая / исправленная версия». Они изолированы от приложения IFMS: ни один файл отсюда не компилируется в backend, не собирается во frontend и не разворачивается без явного действия.

- Рабочие сканирования не проверяют этот каталог: он исключён в `.semgrepignore`, в allowlist `.gitleaks.toml` и через `--exclude` у Dependency-Check. Поэтому эталонные копии не блокируют CI основной ветки.
- Чтобы провести эксперимент, вариант копируется в **песочницу** `security/experiments/<exp>/`, которую сканеры не исключают:
  ```sh
  security/scripts/stage-experiment.sh <exp> vulnerable   # внести дефект
  security/scripts/stage-experiment.sh <exp> fixed        # применить исправление
  security/scripts/stage-experiment.sh <exp> clear        # убрать из песочницы
  ```
  Локально после этого запускается нужный скрипт `security/scripts/run-*.sh`. В условии B (Shift-Left) копия коммитится, и сканирование запускает GitHub Actions.

| ID | Угроза | Уязвимая версия | Исправление | Инструмент и ожидаемое срабатывание |
|---|---|---|---|---|
| EXP-01 | SQL Injection (CWE-89, OWASP Top 10:2025 A05) | `exp-01-sqli/vulnerable/product_search.rs`: SQL собирается через `format!()` | `fixed/`: константный SQL и `.bind()` | Semgrep, правило `ifms-rust-sqlx-query-built-with-format` |
| EXP-02 | Уязвимая зависимость (A03 Software Supply Chain Failures) | `exp-02-sca/vulnerable/`: `lodash 4.17.20` в `package-lock.json` | `fixed/`: `lodash 4.18.1` | OWASP Dependency-Check: находки по `lodash:4.17.20`, CVSS ≥ 7 приводит к exit ≠ 0 |
| EXP-03 | Захардкоженный секрет (CWE-798) | `exp-03-secret/vulnerable/payment_gateway.rs`: **фиктивный** ключ `ifms_live_…` | `fixed/`: чтение из переменной окружения | Gitleaks, правило `ifms-live-api-key` |
| EXP-04 | Security Misconfiguration (A02) | `exp-04-misconfig/vulnerable/nginx.conf`: удалён `X-Content-Type-Options` | рабочий `frontend/nginx.conf` (вариант `clear`) | OWASP ZAP Baseline, правило 10021 |
| EXP-07 | Небезопасная конфигурация контейнера (A02) | `exp-07-container/vulnerable/Dockerfile`: root, `latest`, порт 22, нет HEALTHCHECK и др. | `fixed/Dockerfile` = рабочий `backend/Dockerfile` | Trivy `config`: DS-0002, DS-0029 (HIGH) и ещё 3 (`exp-07-container/README.md`); сканируется напрямую, без песочницы: `run-trivy.sh <label> fixture <variant>` |

EXP-05 (BOLA/IDOR, ручное тестирование API) и EXP-06 (проверка JWT, автотесты) работают с реальным кодом приложения: регрессионные тесты лежат в `backend/tests/`, доказательства в `security/evidence/`.

## Воспроизведение (локально)

```sh
# EXP-01
security/scripts/stage-experiment.sh exp-01-sqli vulnerable && security/scripts/run-semgrep.sh <label>/exp-01-vulnerable
security/scripts/stage-experiment.sh exp-01-sqli fixed      && security/scripts/run-semgrep.sh <label>/exp-01-fixed
# EXP-02 (NVD data в docker-томе ifms_dc_data; при наличии NVD_API_KEY в .env — инкрементальное обновление)
security/scripts/stage-experiment.sh exp-02-sca vulnerable  && security/scripts/run-dependency-check.sh <label>/exp-02-vulnerable security/experiments/exp-02-sca
security/scripts/stage-experiment.sh exp-02-sca fixed       && security/scripts/run-dependency-check.sh <label>/exp-02-fixed security/experiments/exp-02-sca
# EXP-03
security/scripts/stage-experiment.sh exp-03-secret vulnerable && security/scripts/run-gitleaks.sh <label>/exp-03-vulnerable worktree
security/scripts/stage-experiment.sh exp-03-secret fixed      && security/scripts/run-gitleaks.sh <label>/exp-03-fixed worktree
# EXP-04 (передеплоит frontend-контейнер локального стека)
security/scripts/stage-experiment.sh exp-04-misconfig vulnerable && security/scripts/run-zap-baseline.sh <label>/exp-04-vulnerable
security/scripts/stage-experiment.sh exp-04-misconfig clear      && security/scripts/run-zap-baseline.sh <label>/exp-04-fixed
```

## Почему в EXP-03 недостаточно удалить секрет

Скрипт `run-gitleaks.sh` работает в двух режимах:
- `worktree` проверяет файлы, которые сейчас можно закоммитить;
- `history` проверяет **все коммиты**.

После того как секрет закоммичен, его удаление из последней версии файла даёт чистый `worktree`, но `history` продолжит его находить. Для **настоящего** ключа это означает обязательный отзыв и ротацию, а при необходимости и переписывание истории (`git filter-repo`) с принудительным push. Для фиктивного ключа эксперимента находка фиксируется в `.gitleaksignore` как задокументированное исключение (fingerprint с обоснованием).

Ключ в фикстуре — случайная строка в придуманном формате. Он не принадлежит ни одному сервису и ничего не открывает.
