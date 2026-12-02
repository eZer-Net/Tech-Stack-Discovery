# Архитектура

## 1. Обзор и принципы

Модульный монолит Python: orchestration отделена от сервисов, инфраструктуры и UI. Коллекция сохраняет артефакты, анализ читает их, Reporting принимает AnalysisResult. Каждый запуск получает собственные сервисы через wiring.

## 2. Структура исходного кода

```text
main.py / app.py / tech-stack-discovery # точки входа
install.sh / Dockerfile        # подготовка окружения
config/                        # политики и каталоги
schemas/                       # JSON-контракты
examples/                      # примеры входа и выхода
src/techfingerprint/           # пакет приложения
  app/                         # bootstrap, CLI, wiring, сценарии
  services/input/              # парсинг, нормализация, валидация
  services/scope/              # Scope и маршрутизация
  services/collection/         # очередь, бюджет, discovery, транспорт, формы, пробы
  services/artifacts/          # хранилище, source maps, каталог путей
  services/analysis/           # реестр, анализаторы, адаптеры, inference, агрегация
  services/reporting/          # валидация и запись экспорта
  infrastructure/              # конфигурация, ФС, инструменты, runtime, события, workspace
  ui/                          # консоль, presenter, представления, компоненты
  shared/                      # модели, события, URL, ошибки
  pipeline/ and artifacts/     # модули совместимости
tests/                         # модульные, интеграционные, регрессионные, контрактные, архитектурные тесты и фикстуры
tools/                         # импорт каталогов, benchmark, манифест
.github/workflows/             # CI и аудит установки
```

## 3. Application Layer

`app/cli.py` разбирает аргументы; `bootstrap.py` загружает политику и проверяет готовность; `wiring.py` создаёт сервисы; `workflows/scan.py` оркестрирует live-запуск, `har_import.py` импортирует офлайн-захват.

## 4. Service Layer

Input, Scope, Collection, Artifacts, Analysis и Reporting разделяют ответственность. CollectionPolicy и Budget ограничивают сбор; ServiceRouter связывает активы с endpoint; AnalysisResult — контракт передачи в Reporting.

## 5. Подсистемы технологий и артефактов

AnalyzerRegistry регистрирует supports/analyze, обработчики связанных зависимостей и подготовительные hooks. ArtifactStore хранит содержимое и происхождение. См. [определение технологий](technology-detection.md) и [артефакты](artifacts.md).

## 6. Infrastructure Layer

Разрешение путей поддерживает исходную и установленную раскладку; ToolManager находит и устанавливает инструменты; CommandRunner фиксирует процессы; workspace создаёт каталоги запуска; filesystem и event writers сериализуют данные.

## 7. UI и Shared Components

Типизированные события и presenter связывают результаты сценария с консолью. Общие модели включают AssetReport и ServiceEndpoint; URL-функции нормализуют origin и публичные URL.

## 8. Зависимости и потоки данных

```mermaid
flowchart TD
 CLI --> Wiring
 Wiring --> Collection
 Collection --> ArtifactStore
 ArtifactStore --> Analysis
 Analysis --> EvidenceStore
 EvidenceStore --> Aggregation
 Aggregation --> Reporting
 Wiring --> Infrastructure
 CLI --> UI
 Reporting --> UI
```

## 9. Ошибки и расширяемость

Ошибки валидации предотвращают невалидный экспорт; частичные наблюдения сохраняются в журналах. Расширяй контракты регистрации анализаторов и адаптеров, не связывая сбор с детектированием. Сохраняй схемы, происхождение и границы Scope.

## 10. Тестирование

Запуск: `PYTHONPATH=src python -m unittest discover -v` в окружении с зависимостями проекта. CI задаёт Ubuntu/macOS и Python 3.10/3.12/3.13; контрактные и golden-тесты проверяют экспорт и наблюдаемое поведение. Локальным интеграционным тестам могут требоваться loopback-сокеты. См. [benchmark](fingerprinting-benchmark.md).
