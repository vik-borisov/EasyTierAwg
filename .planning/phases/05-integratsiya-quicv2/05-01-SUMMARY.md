---
phase: 05-integratsiya-quicv2
plan: "01"
subsystem: networking
tags: [quic, quinn, tun, interop]
requirements-completed: [QUIC-02]
completed: 2026-12-05
---

# 05-01 · Нативный QUICv2 на актуальном main

Код сохранён в локальной ветке `feat/quic-v2-native` на `1829525f28c7755a38dd1dae958245115e2dc2ac`. Исходная ревизия `f578a6fcde86d9e3bf7800b83482df590c6040f0` подтверждена запросом удалённого `main`. Бинарники `easytier-core` и `easytier-cli` собраны из чистого checkout на Rust 1.95.0 и Zig 0.14.1 под Linux ARM64 MUSL. [Контракт](../../labs/05-quic-integration/design.json) · [Манифест сборки](../../labs/05-quic-integration/builds.json)

Клиент с обычным `quic://адрес:443` выбирает v1. Параметр `?version=2` выбирает v2. Слушатель с `?allow_v2=true` принимает v1 и v2. Адрес, полученный из объявления слушателя, сохраняет v1 по умолчанию. Явный клиентский выбор сохраняется при перезагрузке конфигурации и повторном подключении. Настройки TLS и допуска используются из штатного транспорта.

Закреплён `quinn-proto 0.11.19` с локальным патчем RFC 9369 и лицензиями. Приёмник UDP распознаёт Initial v2. Правила для прежних форматов сохранены. [Независимые векторы и обмен с aioquic](../../labs/05-quic-integration/evidence/rfc9369.json)

## QUICv1 по умолчанию

3 из 3 холодных попыток согласовали `0x00000001`. Полная передача в обе стороны заняла 282,9, 266,9 и 294,8 мс от запуска клиента.

## QUICv2 с явным включением

3 из 3 холодных попыток согласовали `0x6b3343cf`. Полная передача в обе стороны заняла 278,7, 275,6 и 286,0 мс от запуска клиента.

Во всех попытках в чистой VM подтверждены процессы новой сборки, активные UDP-сокеты, допуск по ключу peer и маршруты через TUN. Каждая сторона получила 262 144 байта с ожидаемым SHA-256. Дедлайн 4 секунды соблюдён. [Пересчёт захватов и квитанций](../../labs/05-quic-integration/evidence/smoke/result.json)

## Команды проверки

Команда Linux release из продуктового checkout. При кросс-сборке задан локальный Cargo-конфиг с sysroot и Zig. Точные версии инструментов, SHA-256 конфигурации и команды 43 целевых тестов в манифесте сборки.

```sh
cargo +1.95.0 --config "$QUIC_CROSS_CONFIG" build --locked --offline --jobs 4 \
  --release --target aarch64-unknown-linux-musl --target-dir "$QUIC_BUILD_TARGET" \
  -p easytier --bin easytier-core --bin easytier-cli --features mimalloc,amneziawg,quic
```

Пересчёт из планирующего checkout.

```sh
python3 -B .planning/labs/05-quic-integration/verify.py --design
python3 -B .planning/labs/05-quic-integration/verify.py --self-test
python3 -B .planning/labs/05-quic-integration/verify.py --smoke \
  .planning/labs/05-quic-integration/evidence/smoke
```
