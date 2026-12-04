# Експеримент DAST за транспортом (JSON проти gRPC-Web)

Контрольне порівняння для підрозділу 3.6: чи універсальний DAST-сканер пропускає ін'єкцію
EXP-01 через сам дефект, чи через транспорт. Той самий лабораторний backend і той самий
вразливий код (`lab::products`, `IFMS_LAB_VULNS` містить `sqli`) перевіряється через різні
формати передавання тих самих чотирьох RPC лише для читання.

Шлюз JSON — `backend/src/lab/json_api.rs`: доступний **лише** в lab-складанні (feature
`vuln-lab`) і лише коли `IFMS_LAB_JSON_API=1`; у робочому образі його немає. Він спрямовує
запити до тих самих реалізацій сервісів, що й gRPC-Web, за тією самою автентифікацією.

## Умови

| ID | Інструмент | Транспорт |
|----|-----------|-----------|
| Z1 | OWASP ZAP active | gRPC-Web (двійковий) |
| Z2 | OWASP ZAP active + доповнення gRPC | gRPC-Web (двійковий) |
| Z3 | OWASP ZAP active + доповнення gRPC | gRPC-Web-text (base64) |
| Z4 | OWASP ZAP active | JSON |
| S1 | SQLMap | gRPC-Web (двійковий) |
| S2 | SQLMap | gRPC-Web, точку ін'єкції позначено вручну |
| S3 | SQLMap | JSON |

Кожну умову виконано двічі: дефект увімкнено і вимкнено (контроль хибних спрацювань).

## Запуск

```sh
# 1. Образ SQLMap (офіційний пакет з PyPI)
docker build -t ifms-sqlmap:1.10.10 -f security/tools/dast-transport/sqlmap.Dockerfile \
  security/tools/dast-transport

# 2. Lab-стенд із поточним кодом (шлюз JSON вмикає сам сценарій)
docker compose -f docker-compose.lab.yml up -d --build
docker compose -f docker-compose.lab.yml --profile tools run --rm seed-lab

# 3. Прогін (перемикає IFMS_LAB_JSON_API і IFMS_LAB_VULNS, наприкінці повертає типові)
IFMS_DEMO_PASSWORD=<SEED_DEMO_PASSWORD з .env> \
  node security/tools/dast-transport/run.mjs security/reports/dast-transport/run
node security/tools/dast-transport/summarize.mjs security/reports/dast-transport/run
```

Для однієї чи кількох умов: `node ... run.mjs <out> Z3 S3`.

## Результат

`summarize.mjs` пише `summary.md` (таблиця 3.5) і `summary.json`. Крім вердикту кожного
інструмента, за журналом backend підраховано, скільки запитів сканера дійшло до вразливого
SQL-запиту і скільки спричинили помилку SQL, — це показує, чи інструмент узагалі дістався
параметра. Докладні звіти ZAP, журнали SQLMap і надіслані запити — у підкаталогах умов.

Ін'єкція справді експлуатована (інтеграційний тест `backend/tests/lab_json_api.rs` і
регресія), тож «не вразливо» за типових налаштувань є хибнонегативним висновком. SQLMap
підтверджує її лише за підвищеної глибини над JSON (`elevated-json/`):

```sh
docker run --rm --network ifms-lab_app -v "$PWD/<dir>:/work" ifms-sqlmap:1.10.10 \
  -r /work/request.txt --batch --level 5 --risk 3 --dbms postgresql --technique=BEUST
```
