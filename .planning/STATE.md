---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 02
current_phase_name: Устойчивость WSS
status: verifying
last_updated: "2026-12-04T11:12:28Z"
last_activity: 2026-12-04
last_activity_desc: План 02-05 подтвердил причину просадки WSS и эффект объединения записей перед TLS.
state_head: e2f2f3174b4609b9635fb4c0d8b834efa1ae3893
progress:
  total_phases: 4
  completed_phases: 1
  total_plans: 10
  completed_plans: 9
  percent: 25
stopped_at: План 02-05 завершён. Причинный контроль подтвердил вклад дробления серверных TLS-записей. Для WSS-01 остаются полная проверка бюджета новой сборки и две серии доставки.
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** На чистом стенде подтверждён основной механизм просадки WSS с ECH. Объединение записей перед серверным TLS повысило скорость на 32,50% и 38,11% в двух блоках. Прирост доставки WSS и QUICv2 при включённом правиле остаётся неизмеренным. Для AWG необходим воспроизводимый отказ исходного профиля.

## Current Position

Phase: 02 (Устойчивость WSS)
Plan: 5 of 5 — профиль операций на серверном сокете WSS
Status: Verifying Phase 2
Last activity: 2026-12-04 — независимый пересчёт подтвердил результат причинного контроля.

Progress: [███░░░░░░░] 25%

## Accumulated Context

- Фаза 1 завершена. Все 120 измерений и 104 контроля пригодны. Для WSS и QUIC подтверждены отказы. У обычного AWG доставка прошла в обоих режимах. [Отчёт](labs/01-dpi/REPORT.md)
- Допуск нативного WSS с ECH прошёл 5/5 проверок. При неверном ключе стороны приняли ECH, затем EasyTier отклонил peer. Два захвата подтвердили внешнее имя в ClientHello. При измерении стоимости с ECH доставлены все 127 попыток кандидата. Бюджет скорости нарушен во всех четырёх сравнениях. [Отчёт WSS](labs/02-wss/REPORT.md)
- Сравнение на одном ELF показало, что буферизация убирает мелкие записи перед серверным TLS и восстанавливает основную часть скорости при 256 МиБ на направление. [План 02-05](phases/02-ustoychivost-wss/02-05-SUMMARY.md)
- В первом пилоте QUICv2 легитимный Initial отклонил UDP-обработчик самого EasyTier. После исправления QUICv1 и QUICv2 на чистом пути прошли по 10/10 доставок в каждом из двух блоков. В восьми контролях проверено одинаковое поведение со штатным сетевым секретом и явным ключом peer. [Отчёт QUIC](labs/04-quic/REPORT.md)
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. Для WSS/AWG прошли 18 из 18 контролей. [Принятый пилот](labs/01-dpi/evidence/pilot/README.md)
- Suricata сочла DNS на UDP/443 трафиком QUIC. В отдельном пилоте nDPI DNS доставлен в обоих режимах, а правило QUIC остановило HTTP/3 в ON. Все 8 контролей прошли. [Пилот Suricata](labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Пилот nDPI](labs/01-dpi/evidence/pilot-quic/README.md)
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

## Session Continuity

Last session: 2026-12-04
Решения по требованиям и основания для продолжения — [WSS-01](phases/02-ustoychivost-wss/02-VERIFICATION.md), [AWG-01](phases/03-ustoychivost-awg/03-BASELINE.md) и [QUIC-01](phases/04-ustoychivost-quic/04-VERIFICATION.md).
