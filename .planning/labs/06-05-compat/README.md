# GSD 06-05 · Проверка согласования QUIC v1 ↔ v2

Стенд запускает Quinn и ngtcp2 в отдельных процессах и пишет UDP-трассу через loopback relay. При проверке прямого, Retry и HRR сценариев relay задерживает следующий клиентский UDP-полёт после полного ClientHello, который должен вызвать серверный Finished. Декодер сверяет TLS Finished, версию Handshake и пакетную защиту 1-RTT независимо от вывода процессов. Оба приложения проверяют содержимое 65 536 байт в каждом направлении.

## Сборка

Quinn берётся из отдельного checkout `.worktrees/quinn-upstream-quic-v2-06-05`, базовая ревизия `7dff5e3ac390a10d70ad11fdc32b99fa5edf0469`. Для сборки нужен Cargo и опубликованный архив rustls 0.23.48. Проверочный скрипт ищет его в Cargo cache или скачивает с crates.io, сверяет SHA-256 и применяет закреплённый патч в отдельный каталог. Для офлайн-режима архив можно передать в `QUINN_0605_RUSTLS_ARCHIVE`. `QUINN_0605_BASELINE_ARCHIVE` аналогично задаёт архив 0.23.46 для исторической пробы. Rustls подключается через локальный Cargo path override. Базовые пробы и тесты используют Cargo lockfile и офлайн-кеш зависимостей.

Сборка ngtcp2 использует v1.26.0, commit `6a22a4d7a111f6b52391910e40ad3681a09cfb9c` и GnuTLS. Скрипту нужны CMake, C++20, GnuTLS и pkg-config. Вариант с готовым бинарником принимает `--ngtcp2-peer`, проверяет версию и фиксирует его SHA-256 в отчёте. [Исходники ngtcp2 v1.26.0](https://github.com/ngtcp2/ngtcp2/releases/tag/v1.26.0)

## Включение в Quinn

Обе стороны должны явно разрешить совместимое согласование. Сервер выбирает по порядку `supported_versions`, клиент по умолчанию посылает первый Initial в v1.

```rust
let mut endpoint = quinn::EndpointConfig::default();
endpoint
    .supported_versions(vec![quinn::QUIC_VERSION_2, 1])
    .compatible_version_negotiation(true);
```

Для первого Initial в v2 дополнительно используется `ClientConfig::version(quinn::QUIC_VERSION_2)`. Конфигурация с отключённым совместимым согласованием продолжает поддерживать прямой v2 при явном выборе.

## Команды

Запуск из корня EasyTier. Для UDP требуется Python 3.9+ с `cryptography`. Прогоны ведутся с `cryptography==45.0.7`.

```sh
lab=.planning/labs/06-05-compat
bash "$lab/check-provider.sh"
bash "$lab/check-provider.sh" --quinn-pair quic_compatible_switch_
bash "$lab/check-provider.sh" --quinn-pair quic_compatible_state_
bash "$lab/check-provider.sh" --quinn-regressions

quinn_0605_evidence="$(mktemp -d)"
python3 -B "$lab/run.py" --check --evidence "$quinn_0605_evidence"
```

Первый вызов проверяет сохранённую пробу 0.23.46 и порт 0.23.48 на ring и AWS-LC. Для конкретного UDP-сценария добавить `--case q-c-12-plain`, чтобы прогнать Quinn-клиент v1→v2 и его прямой контроль. `--backend rustls-ring` или `--backend rustls-aws-lc-rs` ограничивает сборку. Полный результат требует обе сборки и все сценарии.

Принимаются только захваты с полным набором TLS-событий, двусторонним обменом и ожидаемыми причинными полётами. Папка результата содержит `summary.json`, PCAP, декодированные события и вывод обеих сторон. Журнал TLS secrets используется в отдельном временном каталоге синтетических сессий. [План GSD и матрица](../../phases/06-quicv2-v-upstream-quinn/follow-ups/06-05-PLAN.md)
