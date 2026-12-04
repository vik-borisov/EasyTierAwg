---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 1
current_phase_name: Исходная доставка и методика измерений
status: executing
stopped_at: "Фаза 1: оба пилота приняты, выполняется план 01-03."
last_updated: "2026-12-04T06:49:00Z"
last_activity: 2026-12-04
last_activity_desc: Приняты оба пилота и первый блок WSS/AWG.
state_head: a487c1f2
progress:
  total_phases: 4
  completed_phases: 0
  total_plans: 3
  completed_plans: 2
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** Phase 1 — Исходная доставка и методика измерений

## Current Position

Phase: 1 (Исходная доставка и методика измерений) — EXECUTING
Plan: 3 of 3
Status: Executing Phase 1
Last activity: 2026-12-04 — прошли пилоты обоих движков и первый блок WSS/AWG, выполняется основная серия.

Progress: [░░░░░░░░░░] 0%

## Accumulated Context

- Сначала сравниваем исходные сборки трёх протоколов с выключенным и включённым правилом. Выбор кандидата для конкретного протокола зависит от воспроизводимости его исходного сбоя.
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. Для WSS/AWG прошли 18 из 18 контролей. [Принятый пилот](labs/01-dpi/evidence/pilot/README.md)
- Suricata сочла DNS на UDP/443 трафиком QUIC. В отдельном пилоте nDPI DNS доставлен в обоих режимах, а правило QUIC остановило HTTP/3 в ON. Все 8 контролей прошли. [Пилот Suricata](labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Пилот nDPI](labs/01-dpi/evidence/pilot-quic/README.md)
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

## Session Continuity

Last session: 2026-12-04T06:49:00Z
Stopped at: Основная серия после допуска обеих групп.
Resume file: .planning/phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-03-PLAN.md
