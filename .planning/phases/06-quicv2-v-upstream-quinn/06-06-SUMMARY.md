---
phase: 06-quicv2-v-upstream-quinn
plan: "06"
subsystem: networking
tags: [quic, quinn, aioquic, interop]
requirements-completed: [QUINN-01, QUINN-02, QUINN-03, QUINN-04, QUINN-05, QUINN-06]
completed: 2026-12-06
status: complete
---

# 06-06 · Приёмка на штатном rustls

Финальный checkout Quinn `7dff5e3a` прошёл тесты ring и AWS-LC, три эталонных вектора RFC 9369 и восемь UDP loopback сценариев с aioquic 1.2.0. Работа с конкретным коммитом и бинарником зафиксирована в [раннере и доказательствах](../../labs/06-quic-interop/README.md).

- Прямой v2 передал по 64 КиБ в обе стороны в каждой роли Quinn, с Retry и без него. Пятая пара v2 повторила Initial после потери первого пакета.
- Оба направления несовместимого VN показали отдельный новый Initial с новыми CID. Стандартная конфигурация клиента с разрешённым v2 сохранила первый Initial v1.
- `NEW_TOKEN` привязан к версии. Для v2 штатный адаптер Quinn проводит полный TLS без билетов и 0-RTT. Сценарии stateful и stateless подтвердили поведение v1 и отказ принять билет v1 на v2.

Результаты AC-01–06 и границы измерений в [06-VERIFICATION.md](06-VERIFICATION.md). AC-07 остаётся в [06-05-DEFERRED.md](06-05-DEFERRED.md), публикация ветки и upstream PR не выполнялись.
