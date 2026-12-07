# devmon — инструкция по эксплуатации

Лёгкий демон мониторинга устройств и логов. Проверяет оборудование по сети (TCP/UDP, Modbus TCP), выполняет команды по SSH (в том числе чтение последовательного порта на удалённой машине) и следит за лог-файлами. Управление — через веб-дашборд, REST API и Telegram-бота. Работает на Linux x86-64 и arm64, включая Termux.

Требования: Python 3.9+, библиотека `pyyaml`. Опционально: `pymodbus` (для Modbus), `asyncssh` (для SSH-проверок).

## 1. Установка и первый запуск

Обычный Linux (x86-64 или arm64):

```bash
pip install pyyaml
python devmon.py config.yaml --check-config   # проверка конфига
python devmon.py config.yaml                  # запуск
```

Termux (arm64):

```bash
pkg update && pkg install python
pip install pyyaml
python devmon.py config.yaml
```

Откройте в браузере `http://IP-машины:8099` — увидите дашборд.

## 2. Конфигурация

Файл `config.yaml`, общая структура:

```yaml
http_port: 8099        # порт веб-интерфейса; 0 = выключить
api_token: "секрет"    # пароль API; без него API открыт всем в сети
telegram:              # необязательно
  token: "1234:AA..."  # токен от BotFather
  chat_id: 123456789

checks:
  - name: Котёл_1      # имя любое, кириллица допустима
    type: tcp
    host: 192.168.1.1
    port: 80
    interval: 15       # период проверки, сек (по умолчанию 10)
    timeout: 5         # ожидание ответа, сек (по умолчанию 5)
    webhook: "http://192.168.1.10:9000/alert"   # необязательно
```

### Типы проверок

**tcp** — доступность порта, с опциональной проверкой ответа:

```yaml
- name: сервер
  type: tcp
  host: 192.168.1.10
  port: 80
  send: "GET / HTTP/1.0\r\n\r\n"
  expect: "200 OK"        # ответ должен содержать это (regex)
  # expect_not: "ERROR"   # или не должен содержать
```

**udp** — отправить датаграмму, дождаться ответа:

```yaml
- name: dns
  type: udp
  host: 192.168.1.1
  port: 53
  send: "\x12\x34..."     # сырой пакет; без send шлётся "ping"
```

**modbus_tcp** — чтение регистров (нужен `pip install pymodbus`):

```yaml
- name: температура
  type: modbus_tcp
  host: 192.168.1.50
  port: 502
  unit: 1        # Modbus Unit ID — адрес устройства на шине
  address: 100   # номер регистра
  count: 2       # сколько регистров прочитать
  scale: 0.1     # множитель: регистр 235 → 23.5 °C
  offset: -100   # необязательное смещение
```

**ssh_exec** — команда на удалённой машине (нужен `pip install asyncssh`). Так читается последовательный порт «по SSH»: команда выполняется там, где физически подключено устройство:

```yaml
- name: ups-serial
  type: ssh_exec
  host: 192.168.1.20
  user: monitor
  key: ~/.ssh/id_ed25519      # ключ; password: не рекомендуется
  command: "head -c 32 /dev/ttyUSB0 | od -An -tx1"
  expect: "([0-9a-f]{2} )"    # первая группа regex попадёт в отчёт
```

**logwatch** — слежение за лог-файлом:

```yaml
- name: syslog-ошибки
  type: logwatch
  path: /var/log/syslog
  pattern: "(?i)\\b(critical|kernel panic|OOM)\\b"  # совпадение = сбой
  stale_after: 600       # тишина в логе дольше 600 с — тоже сбой
  # hits_are_ok: true    # если совпадения — норма (просто счётчик)
```

## 3. Как демон ведёт себя в работе

- Алерт срабатывает после **двух падений подряд** — случайные сетевые моргания не шумят.
- После восстановления приходит уведомление **RECOVERED**, и алерт снова готов сработать при следующем сбое.
- Реальная частота опроса плавает в пределах ±20% — проверки не «стадом».
- Последние 200 событий хранятся в памяти, видны в дашборде и через API.

## 4. Дашборд

`http://IP:8099`:

- **Карточки**: зелёные — всё ок (задержка в мс, последнее значение Modbus), красные — текст ошибки.
- Кнопки на карточке: **«Сейчас»** — внеочередная проверка; **«Пауза»** — на время техобслуживания; **«Редактировать»** и **«Удалить»**.
- Форма **«+ Добавить проверку»**: тип, IP, порт, интервал — сохраняет и применяет на лету, конфиг дописывается сам.
- Внизу — **лента событий**: кто падал и восстанавливался.

Если задан `api_token`, при первом входе дашборд спросит токен и запомнит его.

## 5. REST API

Авторизация: заголовок `X-Token: ваш-токен` (или `?token=...`).

| Маршрут | Действие |
|---|---|
| `GET /api/status` | JSON по всем проверкам |
| `GET /api/events` | лента событий |
| `GET /api/config` | текущий конфиг |
| `POST /api/config` | сохранить новый конфиг и применить на лету |
| `POST /api/check/<имя>/run` | внеочередной опрос |
| `POST /api/check/<имя>/toggle` | пауза / возобновление |

Примеры:

```bash
curl -H "X-Token: секрет" http://192.168.1.5:8099/api/status
curl -X POST -H "X-Token: секрет" "http://192.168.1.5:8099/api/check/Котёл_1/run"
```

После `POST /api/config` демон проверяет конфиг: при ошибке — 400, старый продолжает работать.

## 6. Telegram-бот

1. Напишите [@BotFather](https://t.me/BotFather) → `/newbot` → получите токен.
2. Напишите своему боту любое сообщение.
3. Откройте `https://api.telegram.org/botВАШ_ТОКЕН/getUpdates`, найдите `"chat":{"id":123...}` — это `chat_id`.
4. Впишите оба значения в секцию `telegram` и перезапустите демона.

Бот присылает **DOWN** и **RECOVERED** с кнопками: «🔄 Проверить снова», «⏸ Пауза 1ч» (потом сам включится), «📊 Статус всех систем». Команда `/status` в чате — сводка по запросу. Белый IP не нужен — бот работает через исходящие запросы, за любым роутером.

## 7. Автозапуск

Linux, systemd (`/etc/systemd/system/devmon.service`):

```ini
[Unit]
Description=devmon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=devmon
ExecStart=/opt/devmon/venv/bin/python /opt/devmon/devmon.py /opt/devmon/config.yaml
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd -r -s /usr/sbin/nologin devmon
sudo systemctl daemon-reload && sudo systemctl enable --now devmon
journalctl -u devmon -f
```

Termux:

```bash
pkg install termux-services
mkdir -p $PREFIX/var/service/devmon
cat > $PREFIX/var/service/devmon/run <<'EOF'
#!/data/data/com.termux/files/usr/bin/sh
exec python $HOME/devmon/devmon.py $HOME/devmon/config.yaml 2>&1
EOF
chmod +x $PREFIX/var/service/devmon/run
sv up devmon      # остановка: sv down devmon
```

## 8. Если что-то не работает

| Симптом | Что делать |
|---|---|
| `ModuleNotFoundError: yaml` | `pip install pyyaml` |
| Modbus-регистры — нули или мусор | Проверьте `unit:` (адрес устройства) и `scale:` — почти всегда дело в них |
| SSH просит пароль | Задайте `key:`, проверьте `user:` |
| Дашборд не открывается | `http_port` не 0; порт не занят; заходите по IP машины с демоном |
| 401 в браузере | Введите токен — запомнится |
| «log file missing» | Путь в `path:` неверен или нет прав на чтение |
| Алерт не пришёл | Нужно два падения подряд; проверьте `webhook:`/секцию `telegram` |

## 9. Безопасность

Дашборд и API слушают все интерфейсы. В домашней сети это удобно; при открытии наружу — обязательно `api_token` и лучше файрволл или reverse-proxy с HTTPS. Для SSH используйте ключи, не пароли в конфиге. В Termux локальные `/dev/ttyUSB*` видны только с root — читайте порт через `ssh_exec` на машине, где он есть.