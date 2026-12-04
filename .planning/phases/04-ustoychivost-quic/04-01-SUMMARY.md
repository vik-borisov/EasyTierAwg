---
phase: 04-ustoychivost-quic
plan: "01"
subsystem: transport
tags: [quic, interop, rfc9369]
requirements-completed: []
completed: 2026-12-04
---

# Нативный QUICv2 и независимая реализация

Опытный Linux ARM64 core собран из `f3aae41a` с Quinn, quinn-proto 0.11.18 и Rustls 0.23.46. У стандартного URI `quic://` меняется выбор транспортной версии. Код проверки TLS, обработчики потока и допуск EasyTier используются в прежнем виде. SHA-256 статического ELF — `5c5e5b179c2d5df84cd9f5eb8bea6ec20a280b456585c796f8f4a2ad3ec1e80b`. [Сборка](../../labs/04-quic/native/README.md) · [Манифест](../../labs/04-quic/native/build.json)

На loopback обе роли Quinn успешно обменялись запросом и ответом с независимым aioquic 1.3.0. В каждой роли стенд потребовал стандартный Retry, проверил сертификат и DNS-имя сервера и подтвердил версию `0x6b3343cf`. Совпали полные клиентский и серверный Initial и тег Retry из приложения A. Стендовый бинарник использует ту же копию quinn-proto и настройки транспорта из исходников EasyTier. Два самостоятельных процесса EasyTier и проверка ключа peer входят в план 04-02. [Результаты](../../labs/04-quic/native/interop/results.json) · [Векторы RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html#appendix-A)

У опытного профиля фиксированная версия v2. Автоматический выбор между v1 и v2 и 0-RTT остаются вне этого результата.
