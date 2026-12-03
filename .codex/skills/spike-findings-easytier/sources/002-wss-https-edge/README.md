---
spike: "002"
idea: dpi-transport-resilience
name: wss-https-edge
type: standard
validates: "Дано изолированное соединение с доступным TCP, когда сравниваем прямой WSS и строгий WSS за HTTPS reverse proxy при контролируемых ограничениях, тогда проверяем доставку через TUN, ответы HTTPS-входа и отличия от контрольного WebSocket."
verdict: VALIDATED
related: ["001"]
tags: [dpi, network, transport, wss]
---

# Spike 002 — DPI-1. WSS за обычным HTTPS-входом

## What This Validates

Сравниваем прямой EasyTier WSS и WSS на HTTPS-входе с проверкой имени и цепочки сертификата. На входе проверяем обычный HTTPS, контрольный WebSocket, запрос без Upgrade, неверный маршрут и подключение с неверными учётными данными overlay. Регистрация HTTP 101 и допуск узла в overlay дают отдельные результаты. Успешная сессия проверяется передачей и SHA-256 в обе стороны через TUN.

## Research

DPI-0 подтвердил двустороннюю доставку через WSS при полном запрете исходящего IPv4 UDP в лаборатории. DPI-1 сравнивает два способа размещения WSS на том же изолированном стенде и добавляет сценарий потерь. [Гипотеза DPI-1](../../../../../docs/dpi-resilience-research-2026-12-02.md#dpi-1-wss-за-обычным-https-входом) · [Результаты DPI-0](../001-dpi-baseline/README.md#results)

Go `net/http/httputil.ReverseProxy` восстанавливает заголовки `Connection` и `Upgrade` для переключения протокола и после ответа HTTP 101 передаёт поток в обе стороны. Обычная страница и маршрут Upgrade могут обслуживаться одним TLS-сервером, а backend EasyTier доступен внутри серверного namespace. EasyTier включает строгую проверку для `#easytier-tls=verify` и умеет использовать локально заданный CA. [WSS-адаптер EasyTier](../../../../../easytier/src/tunnel/protocol/adapters/websocket.rs#L63)

## How to Run

Стенд использует Ubuntu ARM64 QCOW2, QEMU AArch64 и `hdiutil` на macOS. Бинарники `easytier-core` и `easytier-cli` взяты из того же официального артефакта `dd29164c`, что и в DPI-0. Для HTTPS-входа достаточно стандартной библиотеки Go. [Бинарники EasyTier](../001-dpi-baseline/README.md#how-to-run) · [Код HTTPS-входа](https-edge/README.md)

Из Git-корня EasyTierAwg можно запустить тот же опыт.

```sh
(cd .planning/spikes/002-wss-https-edge/https-edge && \
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/dpi1-https-edge .)
python3 .planning/spikes/001-dpi-baseline/run_vm.py \
  --lab-dir .planning/spikes/002-wss-https-edge \
  --base-lab .planning/spikes/001-dpi-baseline/run_lab.py \
  --edge-bin /tmp/dpi1-https-edge \
  --base /path/to/noble-server-cloudimg-arm64.img \
  --core /path/to/easytier-core --cli /path/to/easytier-cli \
  --output /path/to/new-dpi1-run --trials 20 --seed 20261202 --workers 4
python3 -B .planning/spikes/002-wss-https-edge/verify_evidence.py \
  /path/to/new-dpi1-run/evidence --edge-sha256 "$(shasum -a 256 /tmp/dpi1-https-edge | cut -d ' ' -f 1)"
```

В обоих вариантах клиент проверяет сертификат с SAN `dpi-edge.test` через один стендовый CA и использует Secure Mode с закреплённым ключом ответчика. Прямой вариант завершает TLS в EasyTier. Во втором варианте TLS завершает HTTPS-вход, а тот проксирует WebSocket в EasyTier, слушающий на `127.0.0.1`. Для каждого варианта есть открытый путь, запрет исходящего IPv4 UDP и тот же запрет с `netem`. В последнем случае настроены 20 мс задержки и случайная потеря 1% на исходящем тестовом интерфейсе каждого узла.

## What to Expect

Отчёт по сессиям и контролям, видимые параметры TLS и характеристики первых пакетов, задержка до полезных данных и полезная скорость. Результаты относятся к контролируемому пути в Ubuntu ARM64 VM без внешнего интерфейса.

Контроли HTTPS и WebSocket использовали отдельный клиент Python с проверкой CA и ALPN `http/1.1`. Захват фиксирует видимые поля TLS и размеры данных TCP первой попытки каждого сценария. Метрика `first_useful_ms` включает запуск EasyTier и ожидание допуска. `goodput_mbit_s` считается по завершившемуся обмену 256 КиБ в каждую сторону. Различимость на независимых браузерных или операторских трассах требует отдельной выборки.

## Investigation Trail

- В качестве основы выбран изолированный стенд DPI-0 с проверяемой доставкой и эталонной сборкой EasyTier.
- Go 1.24.13 собрал статический Linux ARM64 HTTPS-вход из стандартной библиотеки. Восемь проверок на loopback подтвердили HTTPS, маршрутизацию Upgrade и передачу кадров. SHA-256 бинарника двух итоговых прогонов — `17ea872a66a36f85350bdfc27994a7e6aca03d2e855ffe62fbf159ea635f71b2`.
- Предварительный прогон подтвердил прямой строгий WSS и выявил две ошибки обвязки. Linux показывал loopback-привязку с суффиксом `%lo`, а исходящий UDP-пробник мог получать `EPERM` при срабатывании фильтра. Итоговый стенд принимает обе формы loopback и проверяет запрет по счётчику DROP.

## Results

**VALIDATED.** Прямой строгий WSS и WSS за HTTPS-входом доставили 256 КиБ в каждую сторону через TUN во всех 120 попытках основной серии. Повтор в новой VM с теми же бинарниками подтвердил 36 из 36. Все хеши совпали. В конфигурации с прокси на клиенте наблюдался `wss`, а ответчик принимал `ws` на локальном backend.

| Условие | Прямой WSS | WSS через HTTPS-вход | p95 до данных, прямой / через вход |
| --- | ---: | ---: | ---: |
| Чистый IPv4 | 20/20 | 20/20 | 802 / 611 мс |
| Запрет исходящего IPv4 UDP | 20/20 | 20/20 | 794 / 879 мс |
| Запрет UDP и `netem` | 20/20 | 20/20 | 1507 / 1191 мс |

При `netem` зафиксированы реальные потери на обоих концах. Медианная полезная скорость в основной серии снизилась примерно до 4 Мбит/с в обоих вариантах. Направление разницы p95 с потерями изменилось при повторе. Эти прогоны подтверждают доставку и дают оценку влияния потерь в стенде.

В обеих сериях обычный HTTPS вернул `200` и тело с проверенным хешем, GET без Upgrade и запрос Upgrade на незнакомый путь получили `404`, корректный Upgrade получил `101` с ожидаемым `Sec-WebSocket-Accept`. Варианты с неверным именем и без доверия к тестовому CA остановились на TLS. С верным TLS и неверным секретом EasyTier отклонил допуск по `invalid network secret proof`. Во всех трёх отрицательных случаях peer не появился ни на одной стороне. Контроль с верными настройками передал проверенные данные.

На захватах обоих прогонов прямой EasyTier и EasyTier через HTTPS-вход предлагали TLS 1.3 и 1.2, отправляли SNI `dpi-edge.test`, согласовывали TLS 1.3 и не предлагали ALPN в ClientHello. Клиент Python предлагал `http/1.1`. Первые данные TCP на захвате составляли 240 байт у EasyTier и 517 байт у контрольного клиента. Переход на reverse proxy сам по себе сохранил наблюдаемый профиль ClientHello EasyTier. Захваты сделаны на `veth`, поэтому размеры относятся к наблюдению в стенде.

HTTPS-вход подходит для следующего пилота доступности WSS на контролируемых маршрутах. Для оценки устойчивости к распознаванию нужны замеры реальных браузеров и операторов. В обеих сериях контроль WebSocket был синтетическим.

- Основная серия. [Сводка](../../../../../.planning/spikes/002-wss-https-edge/evidence/main-summary.json) · [Независимая проверка](../../../../../.planning/spikes/002-wss-https-edge/evidence/main-verification.json) · [JSONL, PCAP и журналы](../../../../../.planning/spikes/002-wss-https-edge/evidence/main.tar.gz)
- Повторная серия. [Сводка](../../../../../.planning/spikes/002-wss-https-edge/evidence/replay-summary.json) · [Независимая проверка](../../../../../.planning/spikes/002-wss-https-edge/evidence/replay-verification.json) · [JSONL, PCAP и журналы](../../../../../.planning/spikes/002-wss-https-edge/evidence/replay.tar.gz)
