---
phase: 06-quicv2-v-upstream-quinn
plan: "02"
subsystem: networking
tags: [quic, quinn, tls, version-negotiation]
requirements-completed: [QUINN-01, QUINN-02, QUINN-06]
completed: 2026-12-05
status: complete
---

# 06-02 · Прямой QUICv2 с version_information

В локальной ветке Quinn `upstream/quic-v2` коммит `fb63b881f7040be3b382d216159ccbd177182ea7` добавляет аутентифицированный транспортный параметр `0x11`. Клиент и сервер проверяют его до принятия соединения приложением. В проверке Quinn ↔ Quinn данные переданы в обе стороны на v2 с Retry и без него.

- Opt-in использует `EndpointConfig::supported_versions`, а `ClientConfig::version` выбирает версию первого Initial. Начальная версия по умолчанию — v1. Публичный пример компилируется как doctest.
- TP сохраняет порядок объявленных версий клиента, ограничивает длину фактическими входными данными и проверяет поля по роли. В прямом сценарии клиент объявляет совместимой только исходную версию. В 06-03 проверяется аутентификация версии после нового Initial. Объявление другой совместимой версии относится к отложенному 06-05.
- `TransportParameters` владеет списком версий и реализует `Clone` вместо `Copy`. Для пользовательских TLS-адаптеров, копировавших параметры через разыменование, потребуется явный `.clone()`. Версия `quinn-proto` в этой ветке — 0.12.0.

## Проверки

| Команда в checkout Quinn | Результат |
|---|---|
| `cargo test --locked --offline -p quinn-proto explicit_quic_v2_version_information` | 1 тест прошёл |
| `cargo test --locked --offline -p quinn-proto quic_version_` | 5 тестов прошли |
| `cargo test --locked --offline -p quinn-proto` | 370 тестов и 3 doctest прошли |
| `cargo test --locked -p quinn --doc` | 2 doctest прошли |
| `cargo fmt --check -p quinn-proto -p quinn` и `git diff --check` | прошли |

Оба фильтра были предварительно проверены через `cargo test … -- --list`. Независимое ревью повторило шесть целевых тестов и проверило границы декодирования. Независимый peer и эталонные векторы RFC входят в 06-06. Эта запись покрывает часть AC-01, AC-02 и AC-06, запланированную для 06-02.
