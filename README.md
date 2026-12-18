# Лабораторна №6 · Обмін зашифрованими повідомленнями

## Запуск у Windows

1. Установи Python 3.12 із Python Launcher (py). Розпакуй архів повністю.
2. Запусти 1_setup.bat. Потрібен інтернет для встановлення залежностей. Дочекайся рядків «Ran 6 tests» і «OK». Якщо система не знає команди py, виконай кроки нижче вручну з python замість py -3.12.
3. Запусти 2_server.bat і залиш вікно відкритим. Після Application startup complete відкрий http://127.0.0.1:8000/docs (Swagger UI). Схема OpenAPI є на /openapi.json.
4. Запусти 3_client.bat. Введи два повідомлення по черзі. Після кожного отримаєш RSA ID, номер сесії та розшифрований текст із часом UTC. Порожній рядок завершує клієнт. Сервер зупиняється через Ctrl+C.

## Те саме в PowerShell із каталогу проєкту

    py -3.12 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m unittest discover -v
    .\.venv\Scripts\python.exe -m uvicorn server:app

У другому терміналі з цієї ж папки виконай команду

    .\.venv\Scripts\python.exe client.py

## Завдання 1. Перевірка RSA у Swagger UI

Розгорни POST /api/crypto-keys/generate/rsa-keys → Try it out → Execute. У Response body буде ціле число (після чистого старту 11). У GET /api/crypto-keys/rsa-public-key/{id} введи отримане число й натисни Execute. Отримаєш відкритий ключ у Base64. Повтори GET для 999999, щоб перевірити 404. Помилку генерації 400 перевіряє тест з імітацією збою. Приватні ключі залишаються на сервері.

## Завдання 2 і 3. Обмін

Спільний модуль shared/crypto.py використовує бібліотеку cryptography. Під час запуску server.py створює 10 пар RSA. Для кожного повідомлення client.py виконує три запити.

1. GET /api/crypto-keys/random повертає випадково вибраний відкритий ключ та заголовок x-rsa-id.
2. Клієнт створює AES-ключ, IV і UUID сесії. POST /api/sessions передає їх у пакеті RSA-OAEP із SHA-256 та заголовком x-rsa-id. Сервер зберігає параметри в пам’яті й підтверджує UUID.
3. POST /api/messages передає заголовок x-session-id та зашифрований текст. Сервер розшифровує його, додає час і шифрує відповідь. Для AES-256-GCM кожне шифрування використовує нове випадкове 12-байтове значення, поєднане з IV через XOR. У Base64 передаються випадкове значення, шифротекст і тег. Напрямок та UUID є додатковими автентифікованими даними.

Після перезапуску сервера ключі та сесії зникають. Використовуй один процес сервера. Це локальна навчальна модель без автентифікації сервера і без TLS. Для демонстрації використовуй тестові повідомлення.

## Docker

Установи й запусти Docker Desktop. Спершу зупини звичайний сервер, щоб звільнити порт 8000. У папці з Dockerfile виконай

    docker build -t lab6 .
    docker run --rm -p 127.0.0.1:8000:8000 lab6

Повторно запусти клієнт на комп’ютері та перевір відповідь.

## GitHub та CI

Створи порожній репозиторій на GitHub без README. У папці з server.py виконай команди, замінивши USER і REPO на власні назви. Потрібен Git і вхід до GitHub.

    git init
    git add .
    git status
    git commit -m "Lab 6: RSA and AES messaging"
    git branch -M main
    git remote add origin https://github.com/USER/REPO.git
    git push -u origin main

Перевір, що .github/workflows/ci.yml є в репозиторії, а .venv до нього не потрапила. Відкрий Actions → Lab6 → verify. Там виконуються компіляція Python, тести й побудова Docker-образу.

## Для звіту

Збережи скриншоти тестів, POST з ID, GET з ключем, GET з 404, двох обмінів у клієнті, запитів у вікні сервера, запуску контейнера та результату GitHub Actions.
