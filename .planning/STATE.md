---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
current_phase: 1
current_phase_name: Исходная доставка и методика измерений
status: executing
stopped_at: "Фаза 1: пересчёт GSD 014 завершён, проверяется повторный пилот DPI после исключения посторонних блокировок."
last_updated: "2026-12-04T06:17:08.361Z"
last_activity: 2026-12-04
last_activity_desc: GSD 014 пересчитан, исходы первого пилота сохранены, выполняется повторный пилот.
state_head: 672bf3497bfa663393054468936dab587b46ede5
progress:
  total_phases: 4
  completed_phases: 0
  total_plans: 3
  completed_plans: 1
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-03)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** Phase 1 — Исходная доставка и методика измерений

## Current Position

Phase: 1 (Исходная доставка и методика измерений) — EXECUTING
Plan: 1 of 3
Status: Executing Phase 1
Last activity: 2026-12-04 — GSD 014 пересчитан, исходы первого пилота сохранены, выполняется повторный пилот.

Progress: [░░░░░░░░░░] 0%

## Accumulated Context

- Сначала сравниваем исходные сборки трёх протоколов с выключенным и включённым правилом. Выбор кандидата для конкретного протокола зависит от воспроизводимости его исходного сбоя.
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. В [первом пилоте](labs/01-dpi/evidence/pilot01-diagnostic/README.md) выполнены все 28 попыток. Для перехода к основной серии требуется повторная проверка контролей.
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

## Session Continuity

Last session: 2026-12-04T06:17:08.339Z
Stopped at: Фаза 1: пересчёт GSD 014 завершён, проверяется повторный пилот DPI после исключения посторонних блокировок.
Resume file: .planning/phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-01-PLAN.md
