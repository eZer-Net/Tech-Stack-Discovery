# Результаты

## 1. Обзор и структура

Каждый запуск создаёт каталог `Results/scan-<timestamp>_<asset>/` (при совпадении имени добавляется суффикс). Основной файл импорта отделён от диагностики.

```text
Results/scan-.../
├── technologies.json
└── logs/
    ├── input.json
    ├── normalized-assets.json
    ├── run.json
    ├── tools.json
    ├── pipeline-events.jsonl
    ├── commands.jsonl
    ├── errors.jsonl
    ├── analyzer-events.jsonl
    ├── scope.jsonl
    ├── evidence/evidence.jsonl
    ├── scanners/
    ├── detections/
    ├── assets/
    └── artifacts/
        ├── inventory.jsonl
        ├── references.jsonl
        ├── forms.jsonl
        ├── http/exchanges.jsonl
        ├── network/services.jsonl
        ├── captured-requests.jsonl
        ├── path-catalog-matches.json
        └── <content categories>/
```

Часть файлов создаётся только при наличии соответствующего события или режима.

## 2. Назначение файлов

| File | Назначение |
|---|---|
| `technologies.json` | Импорт Dashboard |
| `logs/input.json, normalized-assets.json` | Ввод и нормализованные активы |
| `logs/run.json` | Настройки, покрытие, счётчики и проблемы запуска |
| `logs/tools.json` | Инвентарь готовности инструментов |
| `logs/pipeline-events.jsonl, scope.jsonl` | События сценария и Scope |
| `logs/commands.jsonl, errors.jsonl, analyzer-events.jsonl` | Диагностика процессов и анализаторов |
| `logs/evidence/evidence.jsonl` | Отдельные доказательства технологий |
| `logs/artifacts/inventory.jsonl, references.jsonl` | Метаданные артефактов и решения по ссылкам |
| `logs/artifacts/http/exchanges.jsonl, network/services.jsonl` | HTTP-обмены и сетевые наблюдения |
| `logs/scanners/` | Вывод внешних анализаторов |

## 3. Основной контракт импорта

Схема: [technology-report.schema.json](../../schemas/technology-report.schema.json). Корневой объект содержит `technologies` (до 1000 записей). `name` обязателен (1–160 символов); `version` опционален (до 80); `source` до 1000; `confidence` — certain/likely/unsure; `position` — неотрицательное целое; `bindToAsset` содержит type/value; для IP может присутствовать `bindToPort` с port/protocol. Пример иллюстративный.

```json
{
  "technologies": [
    {
      "name": "React",
      "confidence": "likely",
      "source": "Where detected: https://example.com/app.js\nDetected by: Static Analyzer\nDetection method: JavaScript signature",
      "bindToAsset": {
        "type": "domain",
        "value": "example.com"
      },
      "position": 0
    }
  ]
}
```

## 4. Диагностический отчёт

`logs/run.json` фиксирует покрытие, результаты активов, причины, проблемы анализаторов и счётчики. Evidence хранит отдельные наблюдения; невалидный экспорт сохраняется в `logs/unexported-technologies.json` вместо итогового отчёта.

## 5. Офлайн-отчёт по путям

В HAR-режиме `--path-catalog` опционально создаёт `logs/artifacts/path-catalog-matches.json`. Сопоставление наблюдаемых путей с локальным каталогом не выполняет запросы и не является импортом Dashboard.

## 6. Журналы, метаданные и хранение

Blobs по хешу и JSONL сохраняют происхождение. Ввод и сырые тела могут содержать учётные или персональные данные. Храни результаты приватно и проверяй перед передачей. Корень workspace создаётся с mode 0700 на поддерживаемых системах.

## 7. Частичные результаты и счётчики

Завершённый запуск может иметь частичное покрытие. Запросы, ссылки, артефакты, доказательства и уникальные технологии считаются раздельно. Изначально пустой отчёт не доказывает завершение агрегации. При прерывании проверь run.json и журналы.
