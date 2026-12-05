# Ghost Tool — Network Security Monitor (Linux Edition)

Локальный инструмент класса **Defensive Cybersecurity** для Linux-десктопов (Ubuntu, Debian, Linux Mint, Fedora, Arch Linux) в стиле «призрачный белый дым».  
Никакого облака, никакой телеметрии, без Docker и без запуска всего интерфейса от `root`.

---

## Архитектура

```
Desktop UI (PySide6 + System Tray)
        │
        ▼
MonitorService (orchestrator + Demo Mode)
  ├── NetworkCollector (psutil)  ◄── optional HelperClient (/run/nsm-helper.sock)
  ├── ProcessCollector (psutil)
  ├── DeviceCollector  (ip neigh / passive ARP, без активного сканирования)
  ├── ZeekAdapter      (опциональный парсер conn.log и dns.log)
  ├── TrafficAnalyzer  (скорость B/s + скользящий baseline)
  ├── DetectionEngine  (7 объяснимых правил с cooldown и confidence score)
  ├── AlertManager     (NEW / ACKNOWLEDGED / FALSE_POSITIVE / RESOLVED + notify-send)
  ├── LocalDatabase    (SQLite WAL + retention cleanup)
  └── ReportExporter   (JSON / CSV / PDF)
```

- **Разделение ответственности:** UI отвечает только за отображение и действия пользователя; вся аналитика и правила обнаружения находятся в backend.
- **Минимальные привилегии:** приложение работает от обычного пользователя. Если нужен просмотр системных сокетов других пользователей, можно отдельно включить ограниченный read-only сервис [nsm-helper.service](scripts/nsm-helper.service) (`CAP_NET_ADMIN`, `CAP_NET_RAW`, проверка `SO_PEERCRED`).

---

## Правила обнаружения (Explainable Detection)

Каждое событие содержит **причину срабатывания**, **confidence score (0.0–1.0)** и **рекомендацию по проверке**. Одиночная аномалия никогда не помечает устройство как «заражённое».

| Правило | Категория | Что проверяет | Базовый уровень |
|---|---|---|---|
| `traffic_spike` | Traffic Anomalies | Резкий скачок Download/Upload выше скользящего среднего (настраиваемый множитель и порог MB/s) | `MEDIUM` / `HIGH` |
| `suspicious_port` | Unusual Connection Patterns | Исходящее соединение на отслеживаемые нестандартные порты (`4444`, `5555`, `6667`, `1337`, `31337`, `9001` + пользовательские) | `HIGH` |
| `high_fanout` | Unusual Connection Patterns | Один процесс открыл соединения к большому числу уникальных внешних IP (по умолчанию `>= 40`) | `MEDIUM` |
| `suspicious_dns` | Suspicious DNS Metadata | Длинные поддомены с высокой энтропией Шеннона (DGA / DNS-туннелирование) | `MEDIUM` |
| `network_changes` | Unexpected Network Changes | Изменение состояния интерфейса (UP/DOWN) или появление нового устройства в пассивной таблице соседей | `INFO` / `LOW` |
| `known_ioc` | Known Malicious Indicators | Совпадение удалённого IP с локальным офлайн-списком индикаторов (+ пользовательские IOC) | `CRITICAL` |
| `untrusted_process_path` | Unusual Application Activity | Сетевая активность бинарника из временных каталогов (`/tmp/`, `/dev/shm/`, `/var/tmp/`) | `HIGH` |

---

## Принципы приватности и безопасности

- Не отправляет данные в интернет и не использует сторонние облачные API.
- Не сохраняет содержимое пакетов, пароли, cookies или пользовательские файлы.
- Не блокирует IP и не разрывает соединения автоматически.
- Не сканирует сторонние сети — работает строго на локальной пассивной телеметрии.
- Хранит историю локально в `~/.local/share/nsm/nsm.db` с автоматической очисткой (`retention_days`) и кнопкой ручной очистки.

---

## Быстрый старт

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Интерактивная Zenmap-подобная оболочка прямо в терминале (TUI)
ghost-tool

# Терминальная оболочка в Demo Recon режиме (офлайн-топология отряда Ghosts)
ghost-tool --demo

# Быстрый консольный скан с таблицей рисков и ASCII-топологией
ghost-tool --scan 127.0.0.1 --profile local_audit

# Классический PySide6 Desktop GUI (опционально)
ghost-tool --gui --demo

# Автотесты
pytest -v
```

### Установка и удаление на Linux (без root)

```bash
bash scripts/install.sh
bash scripts/uninstall.sh
```

Подробная инженерная спецификация находится в [docs/TECHNICAL_SPECIFICATION.md](docs/TECHNICAL_SPECIFICATION.md).
