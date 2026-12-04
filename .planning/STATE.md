---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 02
current_phase_name: Устойчивость WSS
status: verifying
last_updated: "2026-12-04T14:21:49.000Z"
last_activity: 2026-12-04
last_activity_desc: Подтверждена задержка при синхронном создании TLS-клиента WSS. Повторная приёмка ожидает исправления с измеренным эффектом.
state_head: 46ee08fb1dc05a86a32e13fabb5df1fbb844d87d
progress:
  total_phases: 4
  completed_phases: 1
  total_plans: 13
  completed_plans: 12
  percent: 25
stopped_at: План 02-08 завершён по ветви остановки до бюджетных серий. Внутренние операции конструктора TLS ещё не измерены.
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** Измерить генерацию начальной доли ключа, создание состояния ECH и формирование ClientHello внутри `TlsConnector::connect` с учётом времени CPU потока. WSS с ECH и буфером 16 КиБ прошёл бюджеты скорости и внешних байтов. p95 первого полезного байта составил 164,02–177,20% базы при лимите 125%. Прирост доставки WSS и QUICv2 при включённом правиле остаётся неизмеренным. Для AWG необходим воспроизводимый отказ исходного профиля.

## Current Position

Phase: 02 (Устойчивость WSS)
Plan: 8 of 8 — решение о повторной приёмке
Status: Verifying
Last activity: 2026-12-04 — сверены 208 опытов первого байта и 32 опыта клиентских стадий. Приёмка фазы остаётся открытой.

Progress: [███░░░░░░░] 25%

## Accumulated Context

- Фаза 1 завершена. Все 120 измерений и 104 контроля пригодны. Для WSS и QUIC подтверждены отказы. У обычного AWG доставка прошла в обоих режимах. [Отчёт](labs/01-dpi/REPORT.md)
- Допуск нативного WSS с ECH прошёл 5/5 проверок. При неверном ключе стороны приняли ECH, затем EasyTier отклонил peer. Два захвата подтвердили внешнее имя в ClientHello. При измерении стоимости с ECH доставлены все 127 попыток кандидата. Бюджет скорости нарушен во всех четырёх сравнениях. [Отчёт WSS](labs/02-wss/REPORT.md)
- Сравнение на одном ELF показало, что буферизация убирает мелкие записи перед серверным TLS и восстанавливает основную часть скорости при 256 МиБ на направление. [План 02-05](phases/02-ustoychivost-wss/02-05-SUMMARY.md)
- У буферизованной сборки подтверждены все 254 доставки и пять проверок допуска. Общий бюджет чистого пути провален из-за p95 первого байта. [План 02-06](phases/02-ustoychivost-wss/02-06-SUMMARY.md)
- Синхронный вызов `TlsConnector::connect` до первого `.await` добавил 116,02 и 115,15 мс на двух VM. Новые серии бюджета ожидают исправления с подтверждённым эффектом. [Диагностика](phases/02-ustoychivost-wss/02-07-SUMMARY.md) · [Решение](phases/02-ustoychivost-wss/02-08-SUMMARY.md)
- В первом пилоте QUICv2 легитимный Initial отклонил UDP-обработчик самого EasyTier. После исправления QUICv1 и QUICv2 на чистом пути прошли по 10/10 доставок в каждом из двух блоков. В восьми контролях проверено одинаковое поведение со штатным сетевым секретом и явным ключом peer. [Отчёт QUIC](labs/04-quic/REPORT.md)
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. Для WSS/AWG прошли 18 из 18 контролей. [Принятый пилот](labs/01-dpi/evidence/pilot/README.md)
- Suricata сочла DNS на UDP/443 трафиком QUIC. В отдельном пилоте nDPI DNS доставлен в обоих режимах, а правило QUIC остановило HTTP/3 в ON. Все 8 контролей прошли. [Пилот Suricata](labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Пилот nDPI](labs/01-dpi/evidence/pilot-quic/README.md)
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

## Session Continuity

Last session: 2026-12-04
Решения по требованиям и основания для продолжения — [WSS-01](phases/02-ustoychivost-wss/02-VERIFICATION.md), [AWG-01](phases/03-ustoychivost-awg/03-BASELINE.md) и [QUIC-01](phases/04-ustoychivost-quic/04-VERIFICATION.md).
