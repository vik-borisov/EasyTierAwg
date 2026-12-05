---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 06
current_phase_name: QUICv2 в upstream Quinn
current_plan: 3
status: paused
stopped_at: Завершены 06-01 и 06-02. Реализация приостановлена перед завершением 06-03, требования обновлены для штатного rustls.
last_updated: "2026-12-05T15:32:23.000Z"
last_activity: 2026-12-05
last_activity_desc: Согласован объём фазы 06 на штатном rustls 0.23.46. Совместимое переключение отложено.
state_head: 16636e677ad6b3e3bcb24c5e59ac22b9d0c64e92
progress:
  total_phases: 6
  completed_phases: 3
  total_plans: 27
  completed_plans: 23
  percent: 50
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** Интеграция QUICv2 проверена на чистом стенде. Полевые проверки WSS и AWG отложены. [Приёмка фазы 05](phases/05-integratsiya-quicv2/05-VERIFICATION.md)

## Current Position

Phase: 06 (QUICv2 в upstream Quinn) — PAUSED
Current Plan: 3
Total Plans in Phase: 5
Status: Paused after 06-02
Last activity: 2026-12-05 — требования обновлены для штатного rustls. Два активных плана из пяти завершены.

Progress: [█████░░░░░] 50%

## Accumulated Context

- Фаза 1 завершена. Все 120 измерений и 104 контроля пригодны. Для WSS и QUIC подтверждены отказы. У обычного AWG доставка прошла в обоих режимах. [Отчёт](labs/01-dpi/REPORT.md)
- Допуск нативного WSS с ECH прошёл 5/5 проверок. При неверном ключе стороны приняли ECH, затем EasyTier отклонил peer. Два захвата подтвердили внешнее имя в ClientHello. При измерении стоимости с ECH доставлены все 127 попыток кандидата. Бюджет скорости нарушен во всех четырёх сравнениях. [Отчёт WSS](labs/02-wss/REPORT.md)
- Сравнение на одном ELF показало, что буферизация убирает мелкие записи перед серверным TLS и восстанавливает основную часть скорости при 256 МиБ на направление. [План 02-05](phases/02-ustoychivost-wss/02-05-SUMMARY.md)
- У буферизованной сборки подтверждены все 254 доставки и пять проверок допуска. Общий бюджет чистого пути провален из-за p95 первого байта. [План 02-06](phases/02-ustoychivost-wss/02-06-SUMMARY.md)
- Синхронный вызов `TlsConnector::connect` до первого `.await` добавил 116,02 и 115,15 мс на двух VM. Новые серии бюджета ожидают исправления с подтверждённым эффектом. [Диагностика](phases/02-ustoychivost-wss/02-07-SUMMARY.md) · [Решение](phases/02-ustoychivost-wss/02-08-SUMMARY.md)
- С новой измерительной сборкой доставлены все 64 передачи. Монотонные замеры указывают на `setup_sealer`. Три расхождения часов вышли за заранее заданную погрешность. Бюджетные серии 02-10 получили `not_run`. [Диагностика](phases/02-ustoychivost-wss/02-09-SUMMARY.md) · [Решение](phases/02-ustoychivost-wss/02-10-SUMMARY.md)
- В 02-11 пригодны все 64 хронометража. Синхронный вызов генерации временного ключа добавил 115,14 и 115,59 мс и объяснил не менее 99,91% задержки до ClientHello. [Диагностика HPKE](phases/02-ustoychivost-wss/02-11-SUMMARY.md)
- В 02-12 пригодны 64 процесса и 512 генераций. `RAND_bytes` объяснил не менее 99,99% избытка первого вызова. Предварительное обращение перенесло задержку с изменением полного интервала менее чем на 0,6 мс. [Диагностика RNG](phases/02-ustoychivost-wss/02-12-SUMMARY.md)
- В первом пилоте QUICv2 легитимный Initial отклонил UDP-обработчик самого EasyTier. После исправления QUICv1 и QUICv2 на чистом пути прошли по 10/10 доставок в каждом из двух блоков. В восьми контролях проверено одинаковое поведение со штатным сетевым секретом и явным ключом peer. [Отчёт QUIC](labs/04-quic/REPORT.md)
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. Для WSS/AWG прошли 18 из 18 контролей. [Принятый пилот](labs/01-dpi/evidence/pilot/README.md)
- Suricata сочла DNS на UDP/443 трафиком QUIC. В отдельном пилоте nDPI DNS доставлен в обоих режимах, а правило QUIC остановило HTTP/3 в ON. Все 8 контролей прошли. [Пилот Suricata](labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Пилот nDPI](labs/01-dpi/evidence/pilot-quic/README.md)
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

### Roadmap Evolution

- Добавлена фаза 05 «Интеграция QUICv2». Она переносит проверенный прототип на актуальный `main` и оставляет v1 версией по умолчанию.
- Добавлена фаза 06 «QUICv2 в upstream Quinn» для требований RFC 9369 и задач [Quinn #2740](https://github.com/quinn-rs/quinn/issues/2740) и [#1235](https://github.com/quinn-rs/quinn/issues/1235).
- В [спецификации 06](phases/06-quicv2-v-upstream-quinn/06-SPEC.md) зафиксированы явное включение v2, первый Initial v1 по умолчанию и повторная попытка после допустимого VN. Совместимое переключение в одной TLS-сессии перенесено в [06-05](phases/06-quicv2-v-upstream-quinn/06-05-DEFERRED.md).

## Deferred Verification

| Phase | State | Resume |
|---|---|---|
| 02 | verification_deferred_gaps | `$gsd-plan-phase 02 --gaps` после продовых замеров [FIELD-02](spikes/field-candidate-comparison/wss-production-observability.md) |
| 03 | verification_deferred_gaps | `$gsd-plan-phase 03 --gaps` при воспроизводимом исходном отказе [AWG-01](phases/03-ustoychivost-awg/03-VERIFICATION.md) |

## Session Continuity

Last session: 2026-12-05
[Парное сравнение доставки](labs/02-wss/evidence/ech-paired/result.json) и [два блока ротации ECH](labs/02-wss/evidence/ech-rotation/result.json) пересчитаны по первичным данным.
Stopped at: 06-01 и 06-02 завершены. Незавершённый черновик несовместимого VN остался в локальном checkout Quinn поверх `fb63b881`. Изменения адаптера TLS убраны из checkout.
Resume file: .planning/phases/06-quicv2-v-upstream-quinn/06-03-PLAN.md

[Парная доставка QUICv2](labs/04-quic/paired/evidence/result.json) и [12 чистых бюджетов](labs/04-quic/cost/evidence/result.json) подтверждены по двум отдельным сериям.

[05-01](phases/05-integratsiya-quicv2/05-01-SUMMARY.md) завершён. Открытые проверки [WSS-01](phases/02-ustoychivost-wss/02-VERIFICATION.md) и [AWG-01](phases/03-ustoychivost-awg/03-VERIFICATION.md) ожидают оговорённых условий на реальной сети.
