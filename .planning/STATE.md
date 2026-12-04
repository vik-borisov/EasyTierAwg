---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 02
current_phase_name: Устойчивость WSS
status: executing
stopped_at: Phase 1 complete, ready to execute Phase 02
last_updated: "2026-12-04T07:17:22.911Z"
last_activity: 2026-12-04
last_activity_desc: Phase 1 complete, transitioned to Phase 02
state_head: d6988e112f0bbdd59e1916c81f1374d13708272b
progress:
  total_phases: 4
  completed_phases: 1
  total_plans: 5
  completed_plans: 3
  percent: 25
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** Phase 1 — Исходная доставка и методика измерений

## Current Position

Phase: 02 — Устойчивость WSS
Plan: Not started
Status: Ready to execute
Last activity: 2026-12-04 — Phase 1 complete, transitioned to Phase 02

Progress: [███░░░░░░░] 25%

## Accumulated Context

- Сначала сравниваем исходные сборки трёх протоколов с выключенным и включённым правилом. Выбор кандидата для конкретного протокола зависит от воспроизводимости его исходного сбоя.
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. Для WSS/AWG прошли 18 из 18 контролей. [Принятый пилот](labs/01-dpi/evidence/pilot/README.md)
- Suricata сочла DNS на UDP/443 трафиком QUIC. В отдельном пилоте nDPI DNS доставлен в обоих режимах, а правило QUIC остановило HTTP/3 в ON. Все 8 контролей прошли. [Пилот Suricata](labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Пилот nDPI](labs/01-dpi/evidence/pilot-quic/README.md)
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

## Session Continuity

Last session: 2026-12-04T06:49:00Z
Stopped at: Phase 1 complete, ready to execute Phase 02
Resume file: .planning/phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-03-PLAN.md
