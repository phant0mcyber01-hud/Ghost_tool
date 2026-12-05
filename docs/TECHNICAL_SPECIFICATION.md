# TECHNICAL SPECIFICATION
# Network Security Monitor (NSM) — Personal Linux Edition

**Version:** 2.0 (Refined Production Specification)  
**Target Platform:** Linux (Ubuntu, Debian, Linux Mint, Fedora, Arch Linux)  
**Architecture:** Local-First, Privacy-First, Unprivileged User-Space + Optional Minimal-Privilege Helper  
**Language & Stack:** Python 3.11+, PySide6, PyQtGraph, psutil, SQLite3 (WAL), Pydantic v2 / Dataclasses, fpdf2  

---

## 1. Project Overview & Core Principles

**Network Security Monitor (NSM)** — персональный инструмент класса *Defensive Cybersecurity* для Linux-десктопов. Приложение объединяет прозрачный мониторинг сетевой активности, инвентаризацию соединений и процессов, обнаружение аномалий на основе объяснимых правил и локальную отчётность.

### Ключевые принципы
1. **Local-First & Zero Telemetry:** Никаких облачных API, сторонних серверов, встроенной телеметрии или автоматических обновлений без ведома пользователя.
2. **Privacy-First:** По умолчанию не сохраняется payload пакетов (DPI отключён), пароли, cookies или содержимое пользовательских файлов.
3. **Least Privilege:** Основной backend и UI работают от обычного пользователя. Повышенные привилегии (при необходимости, например, для чужих PID или пассивного анализа) выносятся в изолированный helper с минимальными Linux capabilities (`cap_net_raw,cap_net_admin=eip`) или `pkexec`/Unix socket с проверкой `SO_PEERCRED`.
4. **Passive & Non-Destructive:** Приложение **не** блокирует IP автоматически, **не** разрывает соединения и **не** сканирует чужие сети.
5. **Explainable Detection:** Любое предупреждение сопровождается причиной срабатывания (`detection_reason`), оценкой уверенности (`confidence_score`) и рекомендацией по проверке (`recommended_investigation`). Одиночная аномалия не помечает устройство как «заражённое».
6. **Low Footprint:** Ограниченная частота опроса, кольцевые буферы в памяти для графиков, автоматическая очистка старых данных в SQLite.

---

## 2. Target Environment & Compatibility

### Поддерживаемые дистрибутивы (Tier 1)
- Ubuntu 22.04+ / 24.04+
- Debian 12+
- Linux Mint 21+
- Fedora 39+
- Arch Linux (rolling)

### Системные требования
- Python >= 3.11
- X11 или Wayland (PySide6 поддерживает оба через `xcb` / `wayland` QPA)
- `libnotify` / D-Bus (`org.freedesktop.Notifications`) для нативных уведомлений Linux (с fallback на `QSystemTrayIcon.showMessage`)
- Опционально: `zeek` (для Phase 3 пассивного анализа логов), `polkit` (для разового запуска helper)

### Кроссплатформенная совместимость для разработки
Слой сбора метрик изолируется через `PlatformAdapter`, что позволяет разрабатывать и тестировать ядро, БД, движок правил, Demo Mode и UI также на Windows/macOS, сохраняя Linux-специфичные оптимизации (`/proc/net`, `ip neigh`, D-Bus) как основной путь.

---

## 3. System Architecture

```
+-------------------------------------------------------------------+
|                      Desktop Interface (PySide6)                  |
|  Overview | Network | Connections | Processes | Devices | Threats |
|  Alerts | Reports | Settings | System Tray                        |
+---------------------------------+---------------------------------+
                                  | Qt Signals / Thread-Safe Queue
+---------------------------------v---------------------------------+
|                        Core Orchestrator                          |
|  - Lifecycle & Polling Scheduler (pause/resume/interval)          |
|  - Demo Mode Engine (deterministic scenario playback)             |
+----+--------------+--------------+---------------+----------------+
     |              |              |               |
     v              v              v               v
+---------+  +------------+  +-----------+  +---------------+
| Network |  |  Process   |  |  Device   |  |    Zeek/Log   |
|Collector|  |  Monitor   |  |  Monitor  |  |Adapter (opt.) |
+----+----+  +-----+------+  +-----+-----+  +-------+-------+
     |             |               |                |
     +-------------+-------+-------+----------------+
                           |
                           v
              +-------------------------+
              |    Traffic Analyzer     |
              |  (rates, baselines,     |
              |   connection lifecycle) |
              +------------+------------+
                           |
                           v
              +-------------------------+
              |    Detection Engine     |
              |  (rule evaluators,      |
              |   cooldown, confidence) |
              +------------+------------+
                           |
             +-------------+-------------+
             |                           |
             v                           v
+-------------------------+   +-------------------------+
|      Alert Manager      |   |   Local Database        |
|  (lifecycle, ack, FP,   |   |   SQLite3 (WAL mode,    |
|   Notification Manager) |   |   retention cleanup)    |
+-------------------------+   +-------------------------+
```

### Разделение ответственности модулей
1. **Network Collector (`nsm/collectors/network.py`)**: Чтение интерфейсов, счётчиков байтов/пакетов, активных TCP/UDP сокетов через `psutil`. Вычисление скоростей Download/Upload (B/s).
2. **Process Monitor (`nsm/collectors/processes.py`)**: Сопоставление сетевых сокетов с PID, именем процесса, пользователем, путём к бинарнику и количеством открытых соединений.
3. **Device Monitor (`nsm/collectors/devices.py`)**: Пассивный сбор видимых узлов из таблицы соседей ОС (`ip neigh` / ARP cache) и удалённых эндпоинтов. Без активного сканирования подсетей.
4. **Traffic Analyzer (`nsm/analysis/traffic.py`)**: Расчёт скользящих средних (baseline), отслеживание жизненного цикла соединений (`first_seen`, `last_seen`), агрегация статистики по интерфейсам и процессам.
5. **Detection Engine (`nsm/detection/engine.py` + `rules.py`)**: Независимый набор детерминированных, прозрачных правил с дедупликацией (cooldown) и расчётом `confidence_score`.
6. **Alert Manager & Notification Manager (`nsm/alerts/`)**: Управление статусами событий (`NEW`, `ACKNOWLEDGED`, `FALSE_POSITIVE`, `RESOLVED`), фильтрация по серьёзности, отправка системных уведомлений с учётом настроек пользователя.
7. **Local Database (`nsm/storage/database.py`)**: SQLite в режиме `WAL` (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`), потокобезопасная запись, автоматическая очистка записей старше `retention_days`.
8. **Reports Exporter (`nsm/reports/exporter.py`)**: Генерация Daily, Weekly, Security Events и Application Activity отчётов в форматах `JSON`, `CSV`, `PDF`.
9. **Desktop Interface (`nsm/ui/`)**: Тёмная тема, 9 разделов навигации, графики реального времени (`PyQtGraph` или встроенный лёгкий canvas fallback), System Tray.

---

## 4. Database Schema (SQLite)

### Таблицы
1. `network_stats`:
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `timestamp` TEXT (ISO-8601 UTC)
   - `interface` TEXT NOT NULL
   - `bytes_sent` INTEGER NOT NULL
   - `bytes_recv` INTEGER NOT NULL
   - `download_bps` REAL NOT NULL
   - `upload_bps` REAL NOT NULL
   - `active_connections` INTEGER NOT NULL
   - Индекс: `(timestamp, interface)`

2. `connections`:
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `conn_key` TEXT UNIQUE NOT NULL (`proto|laddr:lport|raddr:rport|pid`)
   - `protocol` TEXT NOT NULL (`TCP`/`UDP`)
   - `local_address` TEXT NOT NULL
   - `local_port` INTEGER NOT NULL
   - `remote_address` TEXT NOT NULL
   - `remote_port` INTEGER NOT NULL
   - `status` TEXT NOT NULL
   - `process_name` TEXT
   - `pid` INTEGER
   - `first_seen` TEXT NOT NULL
   - `last_seen` TEXT NOT NULL
   - `is_active` INTEGER NOT NULL DEFAULT 1
   - Индекс: `(is_active, last_seen)`

3. `devices`:
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `ip_address` TEXT UNIQUE NOT NULL
   - `mac_address` TEXT
   - `device_name` TEXT
   - `first_seen` TEXT NOT NULL
   - `last_seen` TEXT NOT NULL
   - `bytes_total` INTEGER NOT NULL DEFAULT 0
   - `event_count` INTEGER NOT NULL DEFAULT 0

4. `security_events`:
   - `event_id` TEXT PRIMARY KEY (UUID)
   - `timestamp` TEXT NOT NULL
   - `category` TEXT NOT NULL (6 категорий из ТЗ)
   - `event_type` TEXT NOT NULL
   - `severity` TEXT NOT NULL (`INFO` | `LOW` | `MEDIUM` | `HIGH` | `CRITICAL`)
   - `description` TEXT NOT NULL
   - `detection_reason` TEXT NOT NULL
   - `confidence_score` REAL NOT NULL (0.0 .. 1.0)
   - `related_process` TEXT
   - `related_pid` INTEGER
   - `remote_address` TEXT
   - `recommended_investigation` TEXT NOT NULL
   - `status` TEXT NOT NULL DEFAULT `NEW` (`NEW` | `ACKNOWLEDGED` | `FALSE_POSITIVE` | `RESOLVED`)
   - `updated_at` TEXT NOT NULL
   - Индексы: `(severity, status)`, `(timestamp)`

5. `app_settings`:
   - `key` TEXT PRIMARY KEY
   - `value` TEXT NOT NULL (JSON-encoded)
   - `updated_at` TEXT NOT NULL

---

## 5. Detection Engine Rules & Scoring

Каждое правило возвращает `Optional[SecurityEvent]` и имеет `cooldown_seconds` для предотвращения спама одинаковых предупреждений.

### Категории и базовые правила v1.0
1. **Traffic Anomalies (`TRAFFIC_SPIKE`)**:
   - Условие: текущая скорость Download или Upload превышает скользящее среднее (минимум за 10 сэмплов) более чем в `N` раз (по умолчанию 5.0x) И превышает минимальный порог (например, 1 MB/s).
   - Severity: `MEDIUM` (или `HIGH` при >10x и >10 MB/s).
2. **Unusual Connection Patterns (`HIGH_CONNECTION_FANOUT` / `SENSITIVE_PORT_EXPOSURE`)**:
   - Условие A: один процесс открыл более `threshold` (по умолчанию 40) уникальных внешних IP за окно наблюдения.
   - Условие B: исходящее соединение на нестандартные/потенциально опасные порты (`4444`, `5555`, `6667`, `31337`, `1337`, `9001` и т.п.) или входящий `LISTEN` на `0.0.0.0` для несистемного процесса.
3. **Suspicious DNS Metadata (`SUSPICIOUS_DNS_PATTERN`)**:
   - Анализ длины/энтропии доменных имён (при наличии метаданных из Demo Mode, Zeek `dns.log` или локального DNS-кэша): высокая энтропия (DGA-подобные имена) или аномально длинные поддомены (>50 символов).
4. **Unexpected Network Changes (`INTERFACE_STATE_CHANGE` / `NEW_GATEWAY_OR_DEVICE`)**:
   - Условие: смена активного шлюза/интерфейса или появление нового MAC/IP устройства в локальной таблице соседей. Severity: `INFO` / `LOW`.
5. **Known Malicious Indicators (`IOC_MATCH`)**:
   - Локальный встроенный (офлайн) список тестовых/известных индикаторов (IP/порты/хеши/домены, включая документационные/тестовые диапазоны для Demo Mode).
6. **Unusual Application Network Activity (`UNEXPECTED_PROCESS_NETWORK`)**:
   - Условие: процесс из подозрительной директории (`/tmp/`, `/dev/shm/`, `/var/tmp/`) или скрипт-интерпретатор устанавливает внешние соединения впервые за сессию.

### Правило доверия
- `confidence_score` от `0.1` до `1.0`.
- Статус устройства/процесса **никогда** не выставляется как «compromised/infected» по одному событию; интерфейс показывает *подозрительную активность* и шаги проверки.

---

## 6. User Interface Specification (PySide6)

### Тема и визуальная иерархия
- **Палитра:**
  - Фон: `#0F1419` (основной), `#161C24` (карточки/панели), `#1E2631` (hover/выделение)
  - Текст: `#E6EDF3` (основной), `#8B949E` (вторичный)
  - Акценты: `#3B82F6` (синий основной), `#10B981` (норма/зелёный), `#F59E0B` (MEDIUM/LOW), `#EF4444` (только CRITICAL / ошибка)
- **Навигация (левый сайдбар, 9 разделов):**
  1. `Overview` — KPI-карточки (Status, Interface, Down/Up Speed, Total Down/Up, Active Connections, Events, Alerts, Last Activity) + live-график скорости.
  2. `Network` — выбор интерфейса (Auto / Manual), детальные счётчики, история трафика.
  3. `Connections` — таблица TCP/UDP соединений, поиск, фильтр по протоколу/статусу.
  4. `Processes` — сетевая активность по процессам (Name, PID, User, Connections count, Path).
  5. `Devices` — инвентарь обнаруженных устройств в локальной видимости.
  6. `Threat Detection` — список правил обнаружения, включение/выключение правил, пороги, кнопка запуска Demo-аномалий.
  7. `Alerts` — центр предупреждений: фильтры по серьёзности/статусу, поиск, кнопки `Acknowledge`, `False Positive`, `Resolve`, панель деталей.
  8. `Reports` — генерация Daily / Weekly / Security / App Activity отчётов, экспорт в JSON, CSV, PDF.
  9. `Settings` — интервал обновления, срок хранения БД, уведомления (вкл/выкл, минимальный уровень), Demo Mode toggle, сворачивание в трей, ручная очистка истории.

### System Tray
- Постоянный статус мониторинга (Active / Paused).
- Счётчик непрочитанных предупреждений.
- Действия: Open Dashboard, Pause/Resume Monitoring, Quit.

---

## 7. Demo Mode

Demo Mode работает полностью автономно без доступа к реальной сети и воспроизводит реалистичный поток данных:
- Симуляция интерфейсов (`eth0`, `wlan0`) с базовым трафиком.
- Набор нормальных соединений (`firefox`, `systemd-resolved`, `apt`).
- Периодическая или ручная инъекция сценариев:
  1. Всплеск трафика (`TRAFFIC_SPIKE`).
  2. Подозрительный процесс из `/tmp/update_helper` на порт `4444`.
  3. Подозрительный DNS-запрос с высокой энтропией (`x9k2m8p1q7z4v3n6b5c2.example.invalid`).
  4. Обнаружение нового локального устройства в подсети.

---

## 8. Project Structure

```
network-security-monitor/
├── docs/
│   └── TECHNICAL_SPECIFICATION.md
├── nsm/
│   ├── __init__.py
│   ├── main.py                  # Точка входа (GUI + CLI flags: --demo, --headless)
│   ├── core/
│   │   ├── config.py            # Настройки приложения и пути XDG
│   │   ├── models.py            # Dataclasses: InterfaceStats, ConnectionInfo, ProcessNetInfo, DeviceInfo, SecurityEvent
│   │   └── demo.py              # Demo Mode генератор телеметрии и сценариев
│   ├── storage/
│   │   └── database.py          # SQLite WAL storage + retention cleanup
│   ├── collectors/
│   │   ├── network.py           # psutil интерфейсы и соединения
│   │   ├── processes.py         # psutil процессы с сетью
│   │   ├── devices.py           # ip neigh / ARP / endpoint inventory
│   │   └── zeek_adapter.py      # Опциональный парсер Zeek логов (conn.log, dns.log)
│   ├── analysis/
│   │   └── traffic.py           # Расчёт скоростей, baseline и жизненного цикла соединений
│   ├── detection/
│   │   ├── rules.py             # Прозрачные правила обнаружения (6 категорий)
│   │   └── engine.py            # DetectionEngine с cooldown и дедупликацией
│   ├── alerts/
│   │   ├── manager.py           # AlertManager (ack, false_positive, resolve)
│   │   └── notifier.py          # Linux notify-send / D-Bus / Qt Tray уведомления
│   ├── reports/
│   │   └── exporter.py          # Экспорт в JSON, CSV, PDF
│   ├── service/
│   │   └── monitor_service.py   # Главный координатор backend-цикла
│   └── ui/
│       ├── theme.py             # Dark Theme QSS
│       ├── main_window.py       # Главное окно + сайдбар + System Tray
│       └── pages/               # 9 рабочих страниц UI
├── scripts/
│   ├── install.sh               # Установка на Ubuntu/Debian/Mint/Fedora/Arch
│   ├── uninstall.sh             # Удаление
│   └── nsm.desktop              # Desktop entry для Linux
├── tests/
│   ├── test_database.py
│   ├── test_detection.py
│   ├── test_alerts.py
│   ├── test_reports.py
│   └── test_service_demo.py
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## 9. Acceptance Criteria Checklist

- [x] Автоопределение сетевых интерфейсов и ручной выбор
- [x] Реальные показатели скорости (Down/Up) и суммарного трафика
- [x] Мониторинг TCP/UDP соединений с привязкой к процессам
- [x] Пассивный Device Inventory без скрытого сканирования
- [x] Локальное хранение в SQLite с настраиваемым retention и ручной очисткой
- [x] Объяснимый Detection Engine по 6 категориям с уровнями INFO–CRITICAL
- [x] Alert Center с Ack / False Positive / Resolve и Linux уведомлениями
- [x] Экспорт отчётов в PDF, CSV, JSON
- [x] Полноценный Demo Mode без подключения к сети
- [x] Работа без root и без облачных сервисов
- [x] Скрипты установки/удаления для Linux и автотесты
