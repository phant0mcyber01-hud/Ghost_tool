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

# Ghost Tool

Терминальный инструмент защитного мониторинга сети и аудита портов для **Linux** и **Windows** без облака, без телеметрии и без обязательного `root`.

## Что делает

- **Сканер портов с понятным объяснением рисков:** находит открытые порты, определяет службы, присваивает оценку защиты (`0–100`), уровень опасности (`Норма` → `КРИТИЧНО`) и подсказывает, что нужно закрыть.
- **Проверка TLS и веб-панелей:** проверяет версию TLS, сертификаты и базовые HTTP-заголовки безопасности.
- **Карта сети и «Было / Стало»:** строит дерево устройств в локальной сети и сравнивает повторные проверки (показывает новые или закрытые порты).
- **Мониторинг ПК в реальном времени:** скорость сети, активные программы и соединения, 7 правил обнаружения аномалий, экспорт отчётов в `JSON`, `CSV`, `Markdown` и `PDF`.
- **Гибридный движок:** работает самостоятельно или через установленный `nmap` (`--nmap`), плюс встроенная учебная сеть (`--demo`).

---

## Как скачать и запустить

### Linux (Ubuntu / Debian / Mint / Fedora / Arch)

```bash
git clone https://github.com/phant0mcyber01-hud/Ghost_tool.git
cd Ghost_tool
bash scripts/install.sh
```

Запуск из любого места:
```bash
ghost-tool            # интерактивный интерфейс в терминале
ghost-tool --lan      # автоматически подставить твою локальную сеть (/24)
ghost-tool --scan lan # быстрая проверка сети в консоль
```

Удаление: `bash scripts/uninstall.sh`.

### Windows (PowerShell)

```powershell
git clone https://github.com/phant0mcyber01-hud/Ghost_tool.git
cd Ghost_tool
.\scripts\run.ps1
```

Скрипт сам создаст `.venv`, установит зависимости и запустит программу. Можно передавать флаги: `.\scripts\run.ps1 --lan` или `.\scripts\run.ps1 --demo`.

---

## Клавиши в интерфейсе

| Клавиша | Действие |
|---|---|
| `F5` | Начать проверку указанной цели |
| `F7` | **Моя сеть** — автоопределение локального IP и подсети `/24` |
| `F6` | Учебная сеть (пример из 4 устройств для наглядного теста) |
| `Ctrl + E` | Сохранить отчёт (`JSON`, `CSV`, `Markdown`) |
| `F1` | Встроенная справка |
| `Ctrl + Q` | Выход |
