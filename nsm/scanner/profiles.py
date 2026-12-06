"""Zenmap-style scan profiles and plain-language defensive port intelligence (RU)."""

from __future__ import annotations

from dataclasses import dataclass

from nsm.core.models import Severity


@dataclass(frozen=True, slots=True)
class ScanProfile:
    profile_id: str
    name: str
    description: str
    ports: tuple[int, ...]
    concurrency: int
    timeout_sec: float
    grab_banners: bool
    nmap_args: str
    is_demo: bool = False


COMMON_PORTS_QUICK: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 587, 993, 995, 1433, 1883, 2375, 3000,
    3306, 3389, 4444, 5000, 5432, 5900, 6379, 8000,
    8080, 8443, 8888, 9000, 9090, 9200, 27017, 31337,
)

COMMON_PORTS_INTENSE: tuple[int, ...] = tuple(
    sorted(
        set(COMMON_PORTS_QUICK)
        | {
            67, 68, 69, 111, 123, 161, 389, 514, 631, 636,
            873, 1080, 1194, 1521, 2049, 2181, 2222, 2376,
            3128, 4000, 4200, 5001, 5353, 5555, 5601, 5672,
            6443, 6667, 7001, 8008, 8081, 8181, 8500, 9001,
            9100, 9443, 10000, 11211, 50000,
        }
    )
)

SCAN_PROFILES: dict[str, ScanProfile] = {
    "quick": ScanProfile(
        profile_id="quick",
        name="⚡ Быстрая проверка",
        description="Быстро проверяет 35 главных портов, определяет программы и оценивает безопасность.",
        ports=COMMON_PORTS_QUICK,
        concurrency=64,
        timeout_sec=0.6,
        grab_banners=True,
        nmap_args="-sV -T4 -F",
    ),
    "intense": ScanProfile(
        profile_id="intense",
        name="🔍 Полный разбор",
        description="Глубокая проверка 70+ портов, веб-сайтов, SSL-сертификатов и баннеров служб.",
        ports=COMMON_PORTS_INTENSE,
        concurrency=80,
        timeout_sec=1.0,
        grab_banners=True,
        nmap_args="-sV -T4 --top-ports 200",
    ),
    "local_audit": ScanProfile(
        profile_id="local_audit",
        name="🏠 Проверить мой ПК",
        description="Проверяет этот компьютер (127.0.0.1): какие порты и службы открыты прямо сейчас.",
        ports=COMMON_PORTS_INTENSE,
        concurrency=100,
        timeout_sec=0.35,
        grab_banners=True,
        nmap_args="-sV -T4 127.0.0.1",
    ),
    "stealth": ScanProfile(
        profile_id="stealth",
        name="👻 Тихий обход",
        description="Медленная и аккуратная проверка без лишней нагрузки на роутер и сеть.",
        ports=COMMON_PORTS_QUICK,
        concurrency=12,
        timeout_sec=1.2,
        grab_banners=False,
        nmap_args="-sT -T2 -F",
    ),
    "demo": ScanProfile(
        profile_id="demo",
        name="🎮 Учебная сеть (Ghosts)",
        description="Наглядный пример домашней сети из 4 устройств (с безопасными и опасными портами).",
        ports=COMMON_PORTS_QUICK,
        concurrency=32,
        timeout_sec=0.1,
        grab_banners=True,
        nmap_args="--demo-recon",
        is_demo=True,
    ),
}

# (Понятное название службы, Уровень риска, Понятное объяснение простыми словами)
PORT_INTELLIGENCE: dict[int, tuple[str, Severity, str]] = {
    21: ("ftp (файлы)", Severity.HIGH, "Старая передача файлов без шифрования (пароли видно в сети). Лучше выключить и заменить на SFTP."),
    22: ("ssh (удалённый вход)", Severity.LOW, "Удалённый доступ к терминалу. Безопасно, если сложный пароль или вход по ключу."),
    23: ("telnet (устарел!)", Severity.CRITICAL, "КРИТИЧНО: открытый доступ к консоли без шифрования! Срочно отключи Telnet."),
    25: ("smtp (почта)", Severity.LOW, "Почтовый сервер. Проверь, чтобы через него нельзя было рассылать чужой спам."),
    53: ("dns (имена сайтов)", Severity.INFO, "Служба перевода адресов сайтов (обычно открыта на домашнем роутере — это норма)."),
    80: ("http (веб-сайт)", Severity.LOW, "Обычный веб-интерфейс (например, панель роутера) без шифрования HTTPS."),
    135: ("msrpc (Windows)", Severity.MEDIUM, "Системная служба Windows. Внутри домашней сети допустимо, в интернет открывать нельзя."),
    139: ("netbios (общие папки)", Severity.MEDIUM, "Старый протокол общих папок Windows. Если не пользуешься общими папками — закрой."),
    443: ("https (защищённый веб)", Severity.INFO, "Зашифрованный веб-сайт или панель управления. Это безопасный стандарт."),
    445: ("smb (общие диски)", Severity.HIGH, "Общие папки Windows/Samba. Часто атакуют вирусы-шифровальщики — закрой файрволом от внешней сети!"),
    1433: ("mssql (база данных)", Severity.HIGH, "База данных SQL Server не должна торчать в общую сеть — оставь доступ только локально."),
    1883: ("mqtt (умный дом)", Severity.MEDIUM, "Сервер датчиков умного дома без шифрования. Проверь, включён ли пароль."),
    2375: ("docker-api (КРИТИЧНО)", Severity.CRITICAL, "Открытое управление Docker без защиты — даёт полный доступ к системе! Закрой немедленно."),
    3000: ("dev-сервер (разработка)", Severity.LOW, "Локальный сайт разработчика (Node/React). Закрой после завершения работы."),
    3306: ("mysql (база данных)", Severity.HIGH, "База данных MySQL открыта по сети. Привяжи её к 127.0.0.1, если доступ извне не нужен."),
    3389: ("rdp (удалённый стол)", Severity.HIGH, "Удалённый рабочий стол Windows. Защити сложным паролем и никогда не открывай напрямую в интернет."),
    4444: ("подозрительный порт", Severity.CRITICAL, "КРИТИЧНО: порт 4444 часто используют трояны и удалённые шеллы! Срочно проверь, какая программа его держит."),
    5000: ("локальный веб-сервис", Severity.LOW, "Локальное веб-приложение (Python/Flask/UPnP). Убедись, что ты сам его запустил."),
    5432: ("postgresql (база данных)", Severity.HIGH, "База PostgreSQL доступна по сети. Ограничь доступ только для своего ПК (127.0.0.1)."),
    5900: ("vnc (удалённый экран)", Severity.HIGH, "Удалённое управление экраном (часто слабая защита). Разрешай только через VPN/SSH."),
    6379: ("redis (база без пароля!)", Severity.CRITICAL, "КРИТИЧНО: база Redis часто работает вообще без пароля! Закрой порт 6379 от сети."),
    6667: ("irc-чат", Severity.MEDIUM, "Редкий протокол чата (иногда используется ботнетами). Проверь программу."),
    8000: ("альт. веб-сервер", Severity.LOW, "Дополнительный веб-сервер или тестовый сайт."),
    8080: ("веб-панель / прокси", Severity.LOW, "Альтернативный веб-порт или прокси. Убедись, что вход на панель закрыт паролем."),
    8443: ("https-панель", Severity.INFO, "Защищённая веб-панель управления."),
    9001: ("нестандартный сервис", Severity.MEDIUM, "Редкий сетевой порт (Tor / локальная служба). Проверь в списке соединений, чей он."),
    9200: ("elasticsearch", Severity.HIGH, "Поисковая база открыта в сеть. Закрой доступ снаружи и включи авторизацию."),
    11211: ("memcached", Severity.HIGH, "Кэш-сервер открыт по сети — привяжи только к 127.0.0.1."),
    27017: ("mongodb (база данных)", Severity.HIGH, "База MongoDB открыта по сети. Обязательно включи пароль и закрой внешний доступ."),
    31337: ("хакерский порт!", Severity.CRITICAL, "КРИТИЧНО: классический порт бэкдоров! Немедленно проверь процесс во вкладке «Соединения ПК»."),
}


SEVERITY_RU_LABEL: dict[Severity, str] = {
    Severity.INFO: "Норма",
    Severity.LOW: "Низкий риск",
    Severity.MEDIUM: "Внимание",
    Severity.HIGH: "Опасно",
    Severity.CRITICAL: "КРИТИЧНО",
}


def severity_ru(sev: Severity) -> str:
    return SEVERITY_RU_LABEL.get(sev, sev.value)


def get_port_intelligence(port: int, detected_service: str = "") -> tuple[str, Severity, str]:
    if port in PORT_INTELLIGENCE:
        svc, sev, hint = PORT_INTELLIGENCE[port]
        return detected_service or svc, sev, hint
    return (
        detected_service or "неизвестная служба",
        Severity.INFO,
        "Обычный или редкий порт. Если не знаешь эту программу — посмотри вкладку «Соединения ПК».",
    )
