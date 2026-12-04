---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 02
current_phase_name: Устойчивость WSS
status: executing
last_updated: "2026-12-04T09:33:14.479Z"
last_activity: 2026-12-04
last_activity_desc: Подготовлены планы 02-03 и 02-04 для диагностики и повторной приёмки WSS.
state_head: db9caf8529ad0528d78e272b181fd1aedbc48319
progress:
  total_phases: 4
  completed_phases: 1
  total_plans: 9
  completed_plans: 6
  percent: 25
stopped_at: Готов план 02-03. У прежней сборки нарушен бюджет скорости WSS, доставка кандидата при включённом правиле остаётся неизмеренной.
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** Результаты стендовой приёмки сохранены. У нативного WSS с ECH нарушен бюджет скорости. Нативный QUICv2 прошёл доставку и допуск на чистом пути. Прирост при включённом правиле для этих кандидатов остаётся неизмеренным.

## Current Position

Phase: 02 (Устойчивость WSS) — READY TO EXECUTE
Plan: 3 of 4 — диагностика потери скорости WSS
Status: Ready to execute
Last activity: 2026-12-04 — подготовлены планы 02-03 и 02-04. Следующий шаг — `$gsd-execute-phase 02 --gaps-only`.

Progress: [███░░░░░░░] 25%

## Accumulated Context

- Фаза 1 завершена. Все 120 измерений и 104 контроля пригодны. Для WSS и QUIC подтверждены отказы. У обычного AWG доставка прошла в обоих режимах. [Отчёт](labs/01-dpi/REPORT.md)
- Допуск нативного WSS с ECH прошёл 5/5 проверок. При неверном ключе стороны приняли ECH, затем EasyTier отклонил peer. Два захвата подтвердили внешнее имя в ClientHello. При измерении стоимости с ECH доставлены все 127 попыток кандидата. Бюджет скорости нарушен во всех четырёх сравнениях. [Отчёт WSS](labs/02-wss/REPORT.md)
- В первом пилоте QUICv2 легитимный Initial отклонил UDP-обработчик самого EasyTier. После исправления QUICv1 и QUICv2 на чистом пути прошли по 10/10 доставок в каждом из двух блоков. В восьми контролях проверено одинаковое поведение со штатным сетевым секретом и явным ключом peer. [Отчёт QUIC](labs/04-quic/REPORT.md)
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. Для WSS/AWG прошли 18 из 18 контролей. [Принятый пилот](labs/01-dpi/evidence/pilot/README.md)
- Suricata сочла DNS на UDP/443 трафиком QUIC. В отдельном пилоте nDPI DNS доставлен в обоих режимах, а правило QUIC остановило HTTP/3 в ON. Все 8 контролей прошли. [Пилот Suricata](labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Пилот nDPI](labs/01-dpi/evidence/pilot-quic/README.md)
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

## Session Continuity

Last session: 2026-12-04
Решения по требованиям и основания для продолжения — [WSS-01](phases/02-ustoychivost-wss/02-VERIFICATION.md), [AWG-01](phases/03-ustoychivost-awg/03-BASELINE.md) и [QUIC-01](phases/04-ustoychivost-quic/04-VERIFICATION.md).
