<p align="center">
  <a href="https://t.me/phant0m_BIO_channel">
    <img src=".github/banner.png" alt="Ghost_tool" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://t.me/phant0m_BIO_channel"><img src="https://img.shields.io/badge/Telegram-@phant0m__BIO__channel-161b22?style=flat-square&logo=telegram&logoColor=38bdf8&labelColor=0d1117" alt="Telegram Channel" /></a>
  &nbsp;
  <a href="https://t.me/whoami_user01"><img src="https://img.shields.io/badge/Contact-@whoami__user01-161b22?style=flat-square&logo=telegram&logoColor=94a3b8&labelColor=0d1117" alt="Author" /></a>
  &nbsp;
  <a href="https://phant0mcyber01-hud.github.io"><img src="https://img.shields.io/badge/Portfolio-Live_Site-161b22?style=flat-square&logo=google-chrome&logoColor=e2e8f0&labelColor=0d1117" alt="Portfolio" /></a>
</p>

---

```text
  #####  #    #   ####   #####  ######     ######  ####   ####  #
 #       #    #  #    # #         ##         ##   #    # #    # #
 #  ###  ######  #    #  ####     ##         ##   #    # #    # #
 #    #  #    #  #    #      #    ##         ##   #    # #    # #
  #####  #    #   ####  #####     ##         ##    ####   ####  ######
```

<div align="center">

### **OVERWATCH · CH 141 — Zenmap-Grade Terminal Recon & Personal Network Security Monitor**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-1F2937?style=flat-square)](docs/TECHNICAL_SPECIFICATION.md)
[![Interface](https://img.shields.io/badge/UI-Textual%20TUI%20%2B%20PySide6%20GUI-E2E8F0?style=flat-square&labelColor=0F172A)](nsm/tui/app.py)
[![Privacy](https://img.shields.io/badge/Telemetry-Zero%20%7C%20Local--First-10B981?style=flat-square)](docs/TECHNICAL_SPECIFICATION.md)
[![License](https://img.shields.io/badge/License-MIT-64748B?style=flat-square)](LICENSE)

*Локальный инструмент класса **Defensive Cybersecurity** в стиле «призрачный белый дым».*  
*Объединяет интерактивную Zenmap-оболочку прямо в терминале, гибридный сканер портов с анализом рисков и фоновый мониторинг сети без облака и без `root`.*

</div>

---

## Зачем нужен Ghost Tool

Обычный `nmap` выдаёт сухой список портов, в котором новичку сложно понять, что опасно, а что нормально.  
**Ghost Tool** переводит сетевой аудит на понятный язык и добавляет постоянную защиту:

- **Понятная Zenmap-оболочка в терминале (`Textual` + `Rich`):** левая панель устройств/служб, живой спарклайн трафика `▁▂▄▆█`, вкладки отчёта, карты сети, досье устройства и активных программ на ПК.
- **Объяснение каждого порта простыми словами:** вместо сухого `6379/tcp open` программа сразу показывает уровень риска (`🟢 Норма` → `🔴 КРИТИЧНО`), оценку защищённости устройства (`0–100`) и конкретный совет, что закрыть.
- **TLS / SSL и HTTP Security Inspector:** проверяет версию TLS, срок и доверенность сертификата, заголовки безопасности (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`) и `<title>` веб-панелей.
- **«Было / Стало» (Scan Diff):** сохраняет историю проверок в локальную SQLite-базу и при повторном скане подсвечивает новые открытые/закрытые порты.
- **Встроенный NSM (Network Security Monitor):** отслеживает скорость трафика, соединения процессов, пассивную таблицу устройств (`ip neigh` / ARP), опциональные логи **Zeek** (`conn.log`, `dns.log`) и срабатывает по 7 прозрачным правилам.
- **Опциональный PySide6 Desktop GUI + System Tray:** полноценное графическое окно с графиками, уведомлениями и экспортом отчётов в `PDF`, `CSV`, `JSON` и `Markdown`.

---

## Как выглядит в терминале

```text
◈ GHOST TOOL   Проверка безопасности сети, портов и активных программ         OVERWATCH · CH 141
🟢 БЕЗОПАСНО  │  Устройств: 4  │  Открытых портов: 12  │  Защита: 74/100    Сеть (eth0): ▁▂▃▅▃▂▁ ↓142.3 ↑18.4 КБ/с
Цель: [ 192.168.1.0/24 ]  [📡 Моя сеть]   Режим: [ ⚡ Быстрая проверка ▼ ]  [ ▶ НАЧАТЬ ПРОВЕРКУ ]  [ 💾 Отчёт ]
──────────────────────────────────────────────────────────────────────────────────────────────────────────────────
 Устройства | Службы        │ [1. Итог проверки] [2. Открытые порты] [3. Карта сети] [4. Разбор] [5. Было/Стало]
 ◈ Все устройства (12)      │
 🟢 hesh-gateway.local      │                     [ GHOST TOOL // OVERWATCH — КАРТА СЕТИ ]
    192.168.1.1 · 95/100    │                                        │
 🔴 keegan-relay.local      │                     ├── [●] hesh-gateway.local (192.168.1.1) | Защита: 95/100
    192.168.1.214 · 26/100  │                     └── [●] keegan-relay.local (192.168.1.214) | Статус: КРИТИЧНО
```

---

## Быстрый старт

### Windows (PowerShell)

Достаточно одной команды — скрипт сам создаст `.venv`, установит зависимости и запустит терминальный интерфейс:

```powershell
git clone https://github.com/phant0mcyber01-hud/Ghost_tool.git
cd Ghost_tool
.\scripts\run.ps1
```

### Linux (Ubuntu / Debian / Linux Mint / Fedora / Arch)

Установка в пользовательское пространство (без `root` и без Docker):

```bash
git clone https://github.com/phant0mcyber01-hud/Ghost_tool.git
cd Ghost_tool
bash scripts/install.sh
```

После установки команда `ghost-tool` доступна из любого терминала (удаление: `bash scripts/uninstall.sh`).

### Полезные команды запуска

```bash
ghost-tool                                        # Интерактивная Zenmap-оболочка в терминале
ghost-tool --lan                                  # Автоматически подставить твою домашнюю сеть (/24)
ghost-tool --demo                                 # Учебная сеть (пример из 4 устройств отряда Ghosts)
ghost-tool --scan 127.0.0.1 --profile local_audit # Быстрая проверка портов этого ПК в консоли
ghost-tool --scan lan --nmap                      # Использовать системный nmap + анализ рисков Ghost Tool
ghost-tool --gui                                  # Запустить десктопный GUI (PySide6 + System Tray)
```

### Горячие клавиши в терминальном интерфейсе

| Клавиша | Действие |
|---|---|
| `F5` | Начать проверку указанной цели |
| `F7` | **Моя сеть** — автоматически определить локальный IP и подсеть `/24` |
| `F6` | Запустить учебную сеть (`Demo Recon`) |
| `Ctrl + E` | Сохранить досье проверки сразу в `JSON`, `CSV` и `Markdown` |
| `F1` | Открыть встроенную справку простыми словами |
| `Ctrl + Q` | Выход |

---

## Архитектура

```mermaid
flowchart TB
    UI["Terminal TUI (Textual / Rich) & Desktop GUI (PySide6)"] --> MS["MonitorService & GhostScanner"]
    MS --> NET["Network & Process Collectors (psutil)"]
    MS --> DEV["Device Collector (ip neigh / ARP)"]
    MS --> ZEEK["Zeek Adapter (conn.log, dns.log)"]
    MS --> INSP["TLS/SSL & HTTP Security Inspector"]
    MS --> HLP["Optional HelperClient (/run/nsm-helper.sock)"]
    MS --> DET["Detection Engine (7 explainable rules)"]
    DET --> ALT["Alert Manager & Linux Notifications"]
    MS --> DB[("SQLite WAL Storage + Scan History")]
    MS --> EXP["Report & Dossier Exporter (JSON / CSV / PDF / MD)"]
```

- **Least Privilege:** основной интерфейс и коллекторы работают от обычного пользователя. Для расширенного чтения сокетов на Linux предусмотрен изолированный read-only демон [nsm-helper.service](scripts/nsm-helper.service) с `CAP_NET_ADMIN`, `CAP_NET_RAW` и проверкой `SO_PEERCRED`.
- **Privacy-First:** нулевая телеметрия, нет облачных API, содержимое трафика/пакетов и пароли не сохраняются, автоматическая блокировка IP отключена.

---

## Правила обнаружения (NSM Detection Engine)

| Правило | Категория | Что отслеживает | Уровень |
|---|---|---|---|
| `traffic_spike` | Traffic Anomalies | Резкий скачок Download/Upload относительно скользящего baseline | `MEDIUM` / `HIGH` |
| `suspicious_port` | Unusual Connection Patterns | Соединения на порты `4444`, `5555`, `6667`, `1337`, `31337`, `9001` (+ свои) | `HIGH` |
| `high_fanout` | Unusual Connection Patterns | Один процесс открыл слишком много уникальных внешних подключений | `MEDIUM` |
| `suspicious_dns` | Suspicious DNS Metadata | Длинные поддомены с высокой энтропией Шеннона (DGA / туннелирование) | `MEDIUM` |
| `network_changes` | Unexpected Network Changes | Изменение состояния интерфейса или появление нового устройства в локальной сети | `INFO` / `LOW` |
| `known_ioc` | Known Malicious Indicators | Совпадение удалённого IP с локальным офлайн-списком индикаторов (+ свои IOC) | `CRITICAL` |
| `untrusted_process_path` | Unusual Application Activity | Сетевая активность процесса, запущенного из `/tmp/`, `/dev/shm/`, `/var/tmp/` | `HIGH` |

---

## Структура проекта

```text
Ghost_tool/
├── .github/workflows/ci.yml      # GitHub Actions (pytest на Ubuntu & Windows)
├── docs/
│   └── TECHNICAL_SPECIFICATION.md # Полная инженерная спецификация v2.0
├── nsm/
│   ├── core/                     # Конфигурация XDG, модели данных, Demo Mode
│   ├── scanner/                  # Гибридный сканер, профили рисков, TLS/HTTP инспектор
│   ├── tui/                      # Zenmap-подобный терминальный интерфейс (Textual + Rich)
│   ├── ui/                       # Десктопный GUI на PySide6 + System Tray
│   ├── collectors/               # psutil (сеть/процессы), ip neigh/ARP, Zeek парсер
│   ├── analysis/                 # Расчёт скоростей и скользящих средних
│   ├── detection/                # 7 объяснимых правил обнаружения и cooldown
│   ├── alerts/                   # Жизненный цикл тревог и уведомления Linux
│   ├── storage/                  # SQLite WAL, история сканов и retention cleanup
│   ├── reports/                  # Экспорт отчётов (JSON, CSV, PDF)
│   ├── helper/                   # Ограниченный read-only Unix-socket helper для Linux
│   └── service/                  # Координатор MonitorService
├── scripts/                      # install.sh, uninstall.sh, run.ps1, systemd/polkit
└── tests/                        # 17 автотестов (pytest)
```

---

## Тестирование

```bash
pytest -v
```

Подробная документация архитектуры, схемы БД и критериев приёмки — в [docs/TECHNICAL_SPECIFICATION.md](docs/TECHNICAL_SPECIFICATION.md).  
Распространяется под лицензией [MIT](LICENSE).
