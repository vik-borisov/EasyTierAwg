---
phase: 06-quicv2-v-upstream-quinn
plan: "04"
subsystem: networking
tags: [quic, quinn, rustls, tokens, resumption]
requirements-completed: [QUINN-04, QUINN-05]
completed: 2026-12-06
status: complete
---

# 06-04 · Версионная изоляция токенов и TLS

В Quinn `9c103606` добавляет хранение `NEW_TOKEN` по имени сервера и версии. Сервер сверяет аутентифицированную версию токена с версией Initial. Старый формат токена и методы пользовательского `TokenStore` сохраняют поведение v1. Для v2 старая реализация даёт промах. После допустимого VN новый Initial начинает обычную проверку адреса с пустым токеном, а полученный позже токен хранится под согласованной версией.

В Quinn `6c36a3cb` v2 использует полное TLS-рукопожатие через публичные настройки официального rustls 0.23.46. Клиент v2 не предлагает и не сохраняет билеты, сервер v2 их не выдаёт и не принимает, 0-RTT выключен. Для v1 сохраняются исходные конфигурации и пользовательские stateful и stateless пути. Серверный тест предъявляет проверяемый билет v1 на попытке v2 и подтверждает возврат к полному handshake. Для пути v2 → v1 отсутствие выпуска и клиентской записи v2 билетов подтверждается отдельно.

| Проверка интегрированного `6c36a3cb` | Результат |
|---|---|
| `cargo test --locked --offline -p quinn-proto quic_versioned_` | 5 проверок NEW_TOKEN и 2 проверки resumption прошли, все найдены через `--list` |
| `cargo test --locked --offline -p quinn-proto` | ring 384 unit tests и 3 doctest прошли |
| `cargo test --locked --offline -p quinn-proto --no-default-features --features rustls-aws-lc-rs` | AWS-LC 376 unit tests и 3 doctest прошли |
| Сборка, формат, diff | `Cargo.toml` и `Cargo.lock` совпадают с исходной веткой; `cargo fmt --check` и `git diff --check` прошли |

Штатный crate rustls закреплён в `Cargo.lock` с SHA-256 `48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf`.
