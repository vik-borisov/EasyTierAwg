---
gsd_state_version: "1.0"
milestone: v1.0
milestone_name: Устойчивость протоколов к DPI
status: Awaiting next milestone
stopped_at: v1.0 закрыта с принятым исключением AWG-01. Возврат к AWG требует воспроизводимого отказа обычного профиля между двумя EasyTier.
last_updated: "2026-12-10T19:15:25.763Z"
last_activity: 2026-12-11
last_activity_desc: v1.0 закрыта и архивирована с переносом AWG-01
state_head: d813c0c1c7a2efac2785b78bb93eaa48d5216d48
progress:
  total_phases: 6
  completed_phases: 5
  total_plans: 27
  completed_plans: 27
  percent: 83
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-11)

**Core value:** повысить долю доставок через WSS, AWG и QUIC при фильтрации с соблюдением бюджетов на чистой сети.
**Current focus:** v1.0 архивирована, следующий этап ожидает планирования. [Запись об этапе](MILESTONES.md) · [Аудит закрытия](milestones/v1.0-MILESTONE-AUDIT.md)

Для релизов EasyTierAwg используем штатную сборку с опубликованными версиями Quinn из crates.io. Результаты экспериментов QUICv2 остаются в архиве v1.0. К включению QUICv2 вернёмся после появления поддержки в релизе Quinn.

## Current Position

Phase: Milestone v1.0 complete
Plan: —
Status: Awaiting next milestone
Last activity: 2026-12-11 — v1.0 архивирована с переносом AWG-01.

## Accumulated Context

- Фаза 1 завершена. Все 120 измерений и 104 контроля пригодны. Для WSS и QUIC подтверждены отказы. У обычного AWG доставка прошла в обоих режимах. [Отчёт](labs/01-dpi/REPORT.md)
- Допуск нативного WSS с ECH прошёл 5/5 проверок. При неверном ключе стороны приняли ECH, затем EasyTier отклонил peer. Два захвата подтвердили внешнее имя в ClientHello. При измерении стоимости с ECH доставлены все 127 попыток кандидата. Бюджет скорости нарушен во всех четырёх сравнениях. [Отчёт WSS](labs/02-wss/REPORT.md)
- Сравнение на одном ELF показало, что буферизация убирает мелкие записи перед серверным TLS и восстанавливает основную часть скорости при 256 МиБ на направление. [План 02-05](phases/02-ustoychivost-wss/02-05-SUMMARY.md)
- У буферизованной сборки подтверждены все 254 доставки и пять проверок допуска. Общий бюджет чистого пути провален из-за p95 первого байта. [План 02-06](phases/02-ustoychivost-wss/02-06-SUMMARY.md)
- Синхронный вызов `TlsConnector::connect` до первого `.await` добавил 116,02 и 115,15 мс на двух VM. Новые серии бюджета ожидают исправления с подтверждённым эффектом. [Диагностика](phases/02-ustoychivost-wss/02-07-SUMMARY.md) · [Решение](phases/02-ustoychivost-wss/02-08-SUMMARY.md)
- С новой измерительной сборкой доставлены все 64 передачи. Монотонные замеры указывают на `setup_sealer`. Три расхождения часов вышли за заранее заданную погрешность. Бюджетные серии 02-10 получили `not_run`. [Диагностика](phases/02-ustoychivost-wss/02-09-SUMMARY.md) · [Решение](phases/02-ustoychivost-wss/02-10-SUMMARY.md)
- В 02-11 пригодны все 64 хронометража. Синхронный вызов генерации временного ключа добавил 115,14 и 115,59 мс и объяснил не менее 99,91% задержки до ClientHello. [Диагностика HPKE](phases/02-ustoychivost-wss/02-11-SUMMARY.md)
- В 02-12 пригодны 64 процесса и 512 генераций. `RAND_bytes` объяснил не менее 99,99% избытка первого вызова. Предварительное обращение перенесло задержку с изменением полного интервала менее чем на 0,6 мс. [Диагностика RNG](phases/02-ustoychivost-wss/02-12-SUMMARY.md)
- На VDSina параллельный прогрев AWS-LC ухудшил холодный p95 на 55,84 мс. В отдельной серии BoringSSL HPKE дал p95 63,14 мс против 65,89 мс штатного WSS. Для разрыва в одинаковом возрасте процесса p95 восстановления составил 343,64 и 345,69 мс соответственно. [Замеры](phases/02-ustoychivost-wss/02-VERIFICATION.md)
- Расширенный тест BoringSSL ECH подтвердил все три бюджета на 20 парах для каждого размера. На 256 КиБ p95, скорость и байты составили 106,77%, 88,75% и 99,58% штатного WSS. На 256 МиБ они составили 113,55%, 95,22% и 100,05%. Четыре негативных и два положительных сценария допуска прошли. [Патч](labs/02-wss/bench/boringssl-hpke/README.md) · [Стоимость и допуск](phases/02-ustoychivost-wss/02-VERIFICATION.md)
- Два новых блока доставки дали 10/10 у BoringSSL ECH и 0/10 у штатного WSS при включённом правиле в каждом блоке. Независимый повтор объёмной нагрузки на VDSina также прошёл все бюджеты. [Завершение 02-02](phases/02-ustoychivost-wss/02-02-SUMMARY.md)
- За 24 часа журнал VDSina показал два допуска и два удаления WSS. Для полевой классификации холодных запусков и p95 требуются метки инициатора. Полевых квалифицированных пар AWG по-прежнему 0. [Полевое окно WSS](spikes/field-candidate-comparison/wss-production-observability.md) · [AWG-01](phases/03-ustoychivost-awg/03-VERIFICATION.md)
- В первом пилоте QUICv2 легитимный Initial отклонил UDP-обработчик самого EasyTier. После исправления QUICv1 и QUICv2 на чистом пути прошли по 10/10 доставок в каждом из двух блоков. В восьми контролях проверено одинаковое поведение со штатным сетевым секретом и явным ключом peer. [Отчёт QUIC](labs/04-quic/REPORT.md)
- [Пересчёт GSD 014](phases/01-ishodnaya-dostavka-i-metodika-izmereniy/01-02-SUMMARY.md) подтвердил стоимость на историческом наборе. Для WSS/AWG прошли 18 из 18 контролей. [Принятый пилот](labs/01-dpi/evidence/pilot/README.md)
- Suricata сочла DNS на UDP/443 трафиком QUIC. В отдельном пилоте nDPI DNS доставлен в обоих режимах, а правило QUIC остановило HTTP/3 в ON. Все 8 контролей прошли. [Пилот Suricata](labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Пилот nDPI](labs/01-dpi/evidence/pilot-quic/README.md)
- Полевые измерения отложены до появления маршрута с воспроизводимым сбоем. [Границы v1](REQUIREMENTS.md)

### Roadmap Evolution

- Добавлена фаза 05 «Интеграция QUICv2». Она переносит проверенный прототип на актуальный `main` и оставляет v1 версией по умолчанию.
- Добавлена фаза 06 «QUICv2 в upstream Quinn» для требований RFC 9369 и задач [Quinn #2740](https://github.com/quinn-rs/quinn/issues/2740) и [#1235](https://github.com/quinn-rs/quinn/issues/1235).
- В [спецификации 06](phases/06-quicv2-v-upstream-quinn/06-SPEC.md) зафиксированы явное включение v2, первый Initial v1 по умолчанию и повторная попытка после допустимого VN. Совместимое переключение в одной TLS-сессии перенесено в [06-05](phases/06-quicv2-v-upstream-quinn/06-05-DEFERRED.md).

### Quick Tasks Completed

| # | Description | Date | Commit | Status | Directory |
|---|-------------|------|--------|--------|-----------|
| 261210-c8h | Оптимизация EasyTier вне QUIC | 2026-12-10 | 656053e8 | gaps_found | [261210-c8h-easytier-non-quic-performance](./quick/261210-c8h-easytier-non-quic-performance/) |

## Carryover

- AWG-01 перенесено при закрытии v1.0. Сравнение кандидата возобновляется при воспроизводимом отказе обычного AWG между двумя EasyTier. [Проверка](phases/03-ustoychivost-awg/03-VERIFICATION.md)

[FIELD-02](spikes/field-candidate-comparison/wss-production-observability.md) относится к v2. Для корреляции стадий WSS на рабочем маршруте нужны метки инициатора.

## Session Continuity

Last session: 2026-12-10T19:15:25.763Z

[Стендовая доставка и бюджеты BoringSSL ECH](phases/02-ustoychivost-wss/02-02-SUMMARY.md) и [два блока ротации ECH](labs/02-wss/evidence/ech-rotation/result.json) проверены.
Stopped at: v1.0 закрыта по решению владельца с переносом AWG-01.
Resume file: .planning/milestones/v1.0-MILESTONE-AUDIT.md

[Парная доставка QUICv2](labs/04-quic/paired/evidence/result.json) и [12 чистых бюджетов](labs/04-quic/cost/evidence/result.json) подтверждены по двум отдельным сериям.

[05-01](phases/05-integratsiya-quicv2/05-01-SUMMARY.md) завершён. Открытая проверка [AWG-01](phases/03-ustoychivost-awg/03-VERIFICATION.md) ожидает оговорённых условий на реальной сети.

## Operator Next Steps

- Start the next milestone with $gsd-new-milestone
