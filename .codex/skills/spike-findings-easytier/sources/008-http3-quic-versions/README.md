---
spike: "008"
idea: dpi-transport-resilience
name: http3-quic-versions
type: comparison
validates: "Дано один локальный UDP-путь, один HTTPS-сертификат и независимый HTTP/3-стек, когда обе стороны ограничены QUICv1 или QUICv2, тогда фактическая версия в обе стороны, ALPN, HTTP 200 и SHA-256 подтверждают сравнимые контроли."
verdict: VALIDATED
related: ["001", "005"]
tags: [dpi, quic, h3]
---

# Spike 008 — HTTP/3 по QUICv1 и QUICv2

## What This Validates

На одном IPv4 loopback-пути клиент и сервер используют `aioquic` 1.3.0 и ALPN `h3`. В каждом запуске одна пара адресов и портов, общий сертификат и один ресурс 256 КиБ. В положительных попытках обе стороны разрешают ровно одну версию QUIC. Два отрицательных сценария меняют версию только у одной стороны.

UDP-наблюдатель пересылает локальные датаграммы и записывает их длину и инвариантный заголовок первого пакета в каждой датаграмме с длинным заголовком. Он читает четыре байта версии и CID прямо из датаграмм. Отдельная проверка сопоставляет клиентский и серверный Initial и результаты TLS и HTTP. Захват ограничен синтетическим трафиком `127.0.0.1`.

## Research

Spike 005 подтвердил QUICv1 в существующем лабораторном HTTP/3-контроле. Зафиксированный там Quinn отклонял QUICv2 до отправки датаграммы. Для контрольной пары выбран независимый стек `aioquic`, который реализует обе версии. Стандарт QUICv2 определяет номер `0x6b3343cf` и собственное кодирование типов длинных пакетов. [Spike 005](../005-udp-http3-controls/interop/README.md) · [aioquic 1.3.0](https://pypi.org/project/aioquic/1.3.0/) · [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)

## How to Run

Воспроизведение на macOS ARM64 с CPython 3.12.12 использует локальный набор колёс с зафиксированными SHA-256. Временный каталог с оригинальными колёсами измерения находится в `/private/tmp/easytier-dpi008-h3/wheels`. Если нужны новые копии, подготовьте этот набор отдельно из PyPI с `pip download --require-hashes --only-binary=:all:` и тем же файлом зависимостей. Запуски ниже используют только локальные колёса и loopback.

```sh
dpi008_dir="$(mktemp -d)"
python3.12 -m venv "$dpi008_dir/venv"
"$dpi008_dir/venv/bin/python" -m pip --isolated install --no-index \
  --find-links /private/tmp/easytier-dpi008-h3/wheels --require-hashes \
  -r requirements-macos-arm64-cp312.txt
"$dpi008_dir/venv/bin/python" -B compare.py --trials 12 --seed 20261202 \
  --output "$dpi008_dir/main.json"
"$dpi008_dir/venv/bin/python" -B compare.py --trials 6 --seed 20261203 \
  --output "$dpi008_dir/replay.json"
jq -e -f verify.jq "$dpi008_dir/main.json" "$dpi008_dir/replay.json"
```

Для проверки приложенных файлов запустите команды из каталога spike.

```sh
shasum -a 256 -c evidence/SHA256SUMS
jq -e -f verify.jq evidence/main.json evidence/replay.json
```

## What to Expect

JSON для каждой попытки содержит наблюдаемую версию из обеих сторон UDP, CID, ALPN каждой стороны, проверенный SHA-256 сертификата и результат HTTP. Совпадающие версии дают ровно один запрос, код 200 и 262144 байта с SHA-256 `5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c`. При несовпадении ожидается ответ Version Negotiation с версией 0 в заголовке, объявленной версией сервера и теми же CID в обратном порядке. Согласованный HTTP/3 и приложение в этой попытке отсутствуют. Таймаут каждой попытки 4 секунды.

## Results

| Сценарий на macOS ARM64 | Основная серия | Повторная серия |
|---|---:|---:|
| QUICv1 в обе стороны, `0x00000001` | 12/12 | 6/6 |
| QUICv2 в обе стороны, `0x6b3343cf` | 12/12 | 6/6 |
| QUICv1 клиент, QUICv2 сервер | 1/1 ожидаемый отказ | 1/1 ожидаемый отказ |
| QUICv2 клиент, QUICv1 сервер | 1/1 ожидаемый отказ | 1/1 ожидаемый отказ |

Во всех 36 успешных соединениях получены `h3` на обеих сторонах, проверенный сертификат, HTTP 200 и совпадающий SHA-256. В четырёх несовместимых попытках клиент завершился с `ConnectionError` без согласованного ALPN и данных приложения. Независимая проверка обеих серий прошла. [Основная серия](../../../../../.planning/spikes/008-http3-quic-versions/evidence/main.json) · [Повторная серия](../../../../../.planning/spikes/008-http3-quic-versions/evidence/replay.json) · [Диагностика несовместимых версий](../../../../../.planning/spikes/008-http3-quic-versions/evidence/main.stderr.log) · [Контрольные суммы](../../../../../.planning/spikes/008-http3-quic-versions/evidence/SHA256SUMS)

Тот же сценарий на Ubuntu ARM64, Python 3.12.3, дал 12/12 и 6/6 успешных передач **для каждой версии**. Все четыре несовместимых соединения завершились до передачи HTTP-данных. В сумме на macOS и Linux успешны 36/36 передач для QUICv1 и 36/36 для QUICv2. [Linux, основная серия](../../../../../.planning/spikes/008-http3-quic-versions/linux/evidence/main.json) · [Linux, повторная серия](../../../../../.planning/spikes/008-http3-quic-versions/linux/evidence/replay.json)

**VALIDATED.** Обе версии готовы как независимые лабораторные HTTP/3-контроли. Проверка касается локального транспорта. Устойчивость под DPI оператора и поддержка QUICv2 самим EasyTier требуют отдельных проверок.
