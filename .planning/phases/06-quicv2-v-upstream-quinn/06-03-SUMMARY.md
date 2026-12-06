---
phase: 06-quicv2-v-upstream-quinn
plan: "03"
subsystem: networking
tags: [quic, quinn, version-negotiation]
requirements-completed: [QUINN-03]
completed: 2026-12-06
status: complete
---

# 06-03 · Несовместимый Version Negotiation

Локальный Quinn `0706b30a` позволяет клиенту выбрать общую разрешённую версию после допустимого Version Negotiation. Клиент отправляет новый Initial с новыми CID и запускает отдельную TLS-сессию внутри одного публичного `Connecting`. Такой сценарий может добавить RTT.

- Пакеты VN проверяются по CID, исходной версии, состоянию рукопожатия и однократности попытки. При отсутствии общей локально разрешённой версии соединение завершается.
- Выбор проверяется по аутентифицированным TLS transport parameters. Исключение RFC 9368 §8 применяется для старого v1. Несогласованное объявление завершает соединение до его принятия приложением.
- Повторная попытка сбрасывает раннее состояние исходной версии. Тест по UDP loopback с возобновлением исходного v1, новым v2 Initial, v2 Retry и меньшим лимитом приёма подтвердил отклонение исходных 0-RTT данных и передачу новых данных после рукопожатия.

| Команда в Quinn | Результат |
|---|---|
| `cargo test --locked --offline -p quinn-proto quic_incompatible_vn_` | 7 тестов прошло, обнаружение подтверждено через `--list` |
| `cargo test --locked --offline -p quinn-proto` | 377 unit tests и 3 doctest прошли |
| `cargo test --locked --offline -p quinn --lib` | 49 прошло, 3 штатно пропущено |
| `cargo fmt --check -p quinn-proto -p quinn` и `git diff --check` | прошли |

Ревью подтвердило границы проверки VN, сохранение одного `Connecting` и сброс состояния ранних потоков. Источник rustls остался crates.io, версия 0.23.46. Совместимое переключение относится к отложенному [06-05](06-05-DEFERRED.md).
