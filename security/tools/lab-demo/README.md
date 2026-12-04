# lab-demo

`lab-demo.mjs` сравнивает уязвимый стенд (`:8081`) и защищённый (`:8080`) по трём «живым» сценариям: EXP-01 (SQLi через поиск), EXP-05 (BOLA — чтение чужого заказа), EXP-06 (поддельный JWT). Использует тот же gRPC-Web клиент, что и браузер, и сгенерированные типы из `frontend/src/gen`.

Запуск (нужны поднятые оба стенда и установленные зависимости `frontend/`):

```sh
cd frontend            # node_modules и src/gen берутся отсюда
export PATH="/c/Program Files/nodejs:$PATH"
IFMS_DEMO_PASSWORD=<SEED_DEMO_PASSWORD из .env> \
  node --experimental-transform-types --no-warnings ../security/tools/lab-demo/lab-demo.mjs
```

Это вспомогательная проверка. Полноценные скриншоты для диплома делаются вручную по руководству (следующий этап): на `:8081` — в браузере/терминале «уязвимо», затем обнаружение сканером и исправленное поведение на `:8080`.
