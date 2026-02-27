# Webhook Test Lab (all fixes)

## Возможности
- Вкладки UI: **Отправка** / **Приём**
- Отправка тестовых вебхуков на любой URL (Basic Auth, доп. заголовки, HMAC-подпись)
- Прозрачный ответ: UI показывает **ответ целевого сервера** (status + body)
- Приём вебхуков на `/webhook/<token>` + Inbox (SQLite)
- Генерация payload: телефон по умолчанию `+79680125519` (env `DEFAULT_PHONE`)

## Локальный запуск
```bash
cd webhook_test_lab
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8120
```

Открыть: `http://127.0.0.1:8120/`

## Переменные окружения
- `DEFAULT_PHONE` — телефон для генерации (по умолчанию `+79680125519`)
- `RECEIVER_BASIC_USER` / `RECEIVER_BASIC_PASS` — защита приёма `/webhook/*` через Basic Auth (опционально)

## Документация
- `USER_GUIDE.md` — инструкция пользователя + ошибки
- `MAXMA_WEBHOOK_MEMO.md` — памятка про вебхуки MAXMA
