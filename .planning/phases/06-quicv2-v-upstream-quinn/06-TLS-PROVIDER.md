# Фаза 06 · Повтор пробы TLS-провайдера

База Quinn — `c6ef924d`. Проверен rustls 0.23.46 с провайдером ring. SHA-256 исходного crates.io архива — `48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf`; SHA-256 патча клиентской пробы — `0d1022a07184a452046d32af173c00f0b0bd3aa2d64b836064e2b0a723c8cb09`.

| Сценарий | Штатный rustls | Локальная клиентская точка |
|---|---|---|
| v1 → v1 и v2 → v2 | Обе стороны успешно проверяют данные с ключами Handshake и 1-RTT | Контроли успешно повторены |
| v1 → v2 и v2 → v1 | Проверка данных не проходит ни в одном направлении на обеих стадиях | После смены версии между ClientHello и обработкой ServerHello проверка проходит в обе стороны на обеих стадиях |
| Выдачи непустых TLS-блоков | Клиент 2, сервер 3 | Клиент 2, сервер 3 |

Обе команды завершились с кодом 0. В штатном прогоне несовпадение ключей в смешанных парах является ожидаемым результатом. В экспериментальном прогоне сервер создаётся с заранее известной итоговой версией. Проба подтверждает клиентскую точку выбора версии и сохранение одного TLS-рукопожатия в памяти. Серверный выбор по ClientHello, сетевые полёты, Retry и resumption проверяются отдельно.

```sh
cargo run --locked --offline --quiet --manifest-path .planning/labs/06-quinn-rustls/Cargo.toml
```

Команды эксперимента из чистой копии лаборатории и распакованного архива rustls:

```sh
patch -d rustls-local -p1 < client-version-hook.patch
cargo --config 'patch.crates-io.rustls.path="rustls-local"' update --offline -p rustls
cargo --config 'patch.crates-io.rustls.path="rustls-local"' run --locked --offline --quiet --features probe-version-hook
```

[Исследование](06-RESEARCH.md) · [Код пробы](../../labs/06-quinn-rustls/src/main.rs)
