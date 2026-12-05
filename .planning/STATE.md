---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 05
current_phase_name: Интеграция QUICv2
current_plan: 1
status: executing
last_updated: "2026-12-05T06:49:11.651Z"
last_activity: 2026-12-05
last_activity_desc: Добавлена и спланирована фаза 05. QUICv1 сохраняется по умолчанию, QUICv2 включается явно.
state_head: 2f96a42d9d7835b3ccfa019dc6d98ac10e131af4
progress:
  total_phases: 5
  completed_phases: 2
  total_plans: 23
  completed_plans: 20
  percent: 40
stopped_at: Фаза 05 готова к исполнению. Первая волна переносит QUICv2 на актуальный main, вторая проверяет обновление клиента и сервера по одному.
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** Интегрировать QUICv2 на актуальном `main` с сохранением v1 по умолчанию. В фазе 05 проверяется совместимость при обновлении клиента и сервера по одному. [Решения фазы 05](phases/05-integratsiya-quicv2/05-CONTEXT.md)

## Current Position

Phase: 05 (Интеграция QUICv2) — READY TO EXECUTE
Current Plan: 1
Total Plans in Phase: 2
Status: Ready to execute
Last activity: 2026-12-05 — спланированы интеграция QUICv2 и проверка поэтапного обновления.

Progress: [████░░░░░░] 40%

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

- Добавлена фаза 05 «Интеграция QUICv2». Она переносит проверенный прототип на актуальный `main` и проверяет обновление по одному узлу.

## Deferred Verification

| Phase | State | Resume |
|---|---|---|
| 02 | verification_deferred_gaps | `$gsd-plan-phase 02 --gaps` после продовых замеров [FIELD-02](spikes/field-candidate-comparison/wss-production-observability.md) |
| 03 | verification_deferred_gaps | `$gsd-plan-phase 03 --gaps` при воспроизводимом исходном отказе [AWG-01](phases/03-ustoychivost-awg/03-VERIFICATION.md) |

## Session Continuity

Last session: 2026-12-05
[Парное сравнение доставки](labs/02-wss/evidence/ech-paired/result.json) и [два блока ротации ECH](labs/02-wss/evidence/ech-rotation/result.json) пересчитаны по первичным данным.

[Парная доставка QUICv2](labs/04-quic/paired/evidence/result.json) и [12 чистых бюджетов](labs/04-quic/cost/evidence/result.json) подтверждены по двум отдельным сериям.

Следующий исполняемый план — [05-01](phases/05-integratsiya-quicv2/05-01-PLAN.md). Решения по предыдущим фазам — [WSS-01](phases/02-ustoychivost-wss/02-VERIFICATION.md), [AWG-01](phases/03-ustoychivost-awg/03-VERIFICATION.md) и [QUIC-01](phases/04-ustoychivost-quic/04-VERIFICATION.md).
