# Установка

## 1. Платформы и требования

Python 3.10+; macOS с Homebrew или Debian/Ubuntu с apt. В Linux для системных пакетов нужны root или sudo. Docker предоставляет альтернативное Linux-окружение. Нативный установщик Windows отсутствует. При установке необходим доступ к репозиториям пакетов и источникам инструментов.

## 2. macOS и Linux

Из корня распакованного проекта:

```bash
./install.sh
./tech-stack-discovery
```

В macOS Homebrew устанавливает Python, Nmap, Retire.js и Syft. Linux использует apt для Python, venv, Nmap, CA-сертификатов, Node.js и npm; при необходимости установщик подготавливает локальный Node 22. Создаётся `.venv`, устанавливается `requirements.txt`, проверяются и устанавливаются обязательные инструменты. Локальные инструменты могут размещаться в `bin/` и не входят в исходный архив.

## 3. Docker

```bash
docker build -t tech-stack-discovery .
docker run --rm -it -v "$PWD/Results:/app/Results" tech-stack-discovery
```

Образ использует Python 3.12 и Node 22, устанавливает Nmap и необходимые инструменты. Без аргументов запускается `--help`. Для исследования передай явный актив или входной файл согласно [CLI](cli.md). Входные файлы подключай только для чтения, результаты — с разрешением записи.

## 4. Первый запуск и проверка готовности

```bash
./tech-stack-discovery --version
./tech-stack-discovery --check-tools
./tech-stack-discovery --help
```

Для обычного live-запуска необходимы Retire.js, Syft и Nmap. Launcher предпочитает `.venv/bin/python`, иначе `python3`, если интерпретатор не переопределён. HAR не требует проверки готовности live-инструментов.

## 5. Обновление и устранение проблем

Устанавливай приложение в чистую директорию, конфиденциальные результаты сохраняй отдельно. При ошибках готовности проверь Python-зависимости и инструменты; используй `./install.sh` или `./tech-stack-discovery --check-tools --install-missing --require-all-tools`. При проблемах сертификатов укажи доверенный PEM CA bundle в конфигурации. Не отключай системные средства безопасности глобально. См. [CLI](cli.md) и [результаты](output.md).

## 6. Лицензирование

[MIT License](../../LICENSE) · [Лицензии сторонних компонентов](../../THIRD_PARTY_NOTICES.md).
