---
phase: "06"
slug: "quicv2-v-upstream-quinn"
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-12-05"
---

# Фаза 06 · Стратегия проверки

План проверки требований из [06-SPEC.md](06-SPEC.md). Статус `draft` сохраняется до выполнения проверок.

## Test Infrastructure

| Параметр | Значение |
|---|---|
| Тесты | Cargo, симулятор `quinn-proto::tests::util::Pair`, независимый loopback peer и трасса UDP |
| Checkout Quinn | `../../.worktrees/quinn-upstream-quic-v2` от корня EasyTierAwg, база `c6ef924d` |
| Быстрый прогон | Точный фильтр задачи по карте ниже |
| Регрессии | `cargo test --locked --manifest-path ../../.worktrees/quinn-upstream-quic-v2/Cargo.toml -p quinn-proto` и `cargo test --locked --manifest-path ../../.worktrees/quinn-upstream-quic-v2/Cargo.toml -p quinn --lib` |
| Вторая TLS-конфигурация | `cargo test --locked --manifest-path ../../.worktrees/quinn-upstream-quic-v2/Cargo.toml -p quinn-proto --no-default-features --features rustls-aws-lc-rs` |

## Sampling Rate

- После каждой задачи выполнить её `<automated>` из PLAN.md. Префикс `cargo` в карте предполагает checkout Quinn, если не указан другой путь.
- Перед фильтрованным прогоном проверить через `cargo test … -- --list`, что Cargo нашёл тесты с требуемым именем. Успешный запуск с нулём тестов не засчитывается.
- После волны запускать тесты изменённых пакетов. Перед приёмкой прогнать регрессии, второй TLS-провайдер и loopback-проверку.
- До совместимого переключения и интеграции TLS tickets проверить результат 06-01. Клиентская проба из [исследования](06-RESEARCH.md) является измеренным исходным ограничением, а не зелёной отметкой для будущих тестов.

## Per-Task Verification Map

| Задача | План | Волна | Требования | Риск | Что проверяется | Тип | Команда или фильтр | Наличие / статус |
|---|---|---:|---|---|---|---|---|---|
| 06-01-01 | 01 | 1 | QUINN-02, QUINN-07 | T-06-01 | Ключи Handshake и 1-RTT в обе стороны и наблюдаемое ограничение | Лабораторный | `cargo run --locked --offline --quiet --manifest-path .planning/labs/06-quinn-rustls/Cargo.toml` и повтор локальной подмены по 06-RESEARCH | Проба выполнена в исследовании |
| 06-01-02 | 01 | 1 | QUINN-02, QUINN-05, QUINN-07 | T-06-01 | Пригодность клиентского и серверного контракта, включая выдачу билета | Лабораторный | Команды прогона и `provider_gate` в `06-TLS-PROVIDER-RESULT.md` | Добавляется 06-01 |
| 06-02-01 | 02 | 1 | QUINN-01, QUINN-02 | T-06-02 | Прямой v2 и аутентифицированный обмен параметром | Pair | `cargo test --locked -p quinn-proto explicit_quic_v2_version_information` | Тест добавляется 06-02 |
| 06-02-02 | 02 | 1 | QUINN-02, QUINN-06 | T-06-02 | Границы параметра и opt-in в публичном API | Unit / doc | `cargo test --locked -p quinn-proto quic_version_`, `cargo test --locked -p quinn --doc` | Тесты добавляются 06-02 |
| 06-03-01 | 03 | 2 | QUINN-03 | T-06-03 | Одна повторная попытка после допустимого VN | Pair | `cargo test --locked -p quinn-proto quic_incompatible_vn_valid` | Тест добавляется 06-03 |
| 06-03-02 | 03 | 2 | QUINN-02, QUINN-03, QUINN-06 | T-06-03 | Игнорируемые VN, аутентификация и исключение для старого v1 | Pair / API | `cargo test --locked -p quinn-proto quic_incompatible_vn_`, `cargo test --locked -p quinn --lib` | Тесты добавляются 06-03 |
| 06-04-01 | 04 | 3 | QUINN-04 | T-06-04 | Версия `NEW_TOKEN`, старый TokenStore, обычная валидация адреса | Unit / Pair | `cargo test --locked -p quinn-proto quic_versioned_token_` | Тесты добавляются 06-04 |
| 06-04-02 | 04 | 3 | QUINN-05 | T-06-04 | Тот же номер версии возобновляется, другая версия проходит полный TLS | Pair | `cargo test --locked -p quinn-proto quic_versioned_resumption_` | Тесты добавляются 06-04 |
| 06-05-01 | 05 | 4 | QUINN-02, QUINN-06, QUINN-07 | T-06-05 | v1→v2 внутри одной попытки и проверка ключей | Pair | `cargo test --locked -p quinn-proto quic_compatible_switch_v1_to_v2` | Тест добавляется 06-05 |
| 06-05-02 | 05 | 4 | QUINN-02, QUINN-05, QUINN-07 | T-06-05 | Обратный переход, Retry, 0-RTT, итоговая версия выданного состояния | Pair | `cargo test --locked -p quinn-proto quic_compatible_switch_` | Тесты добавляются 06-05 |
| 06-06-01 | 06 | 5 | QUINN-01 | T-06-06 | RFC-векторы и независимый v2 в обеих ролях с Retry и без него | Vector / interop | `cargo test --locked -p quinn-proto quic_v2_rfc9369_`, `python3 -B .planning/labs/06-quic-interop/run.py --check` | Добавляется 06-06 |
| 06-06-02 | 06 | 5 | QUINN-01–07 | T-06-06 | Версия и полёты пакетов, матрица регрессий, обе TLS-конфигурации | Suite / trace | Полный прогон из Test Infrastructure и `python3 -B .planning/labs/06-quic-interop/run.py --check` | Приёмка 06-06 |

## Wave 0 Requirements

- [x] Существуют `Pair`, базовый тест прямого QUICv2, и воспроизводимая проба rustls 0.23.46.
- [ ] 06-01 фиксирует команды и временный checkout для проверки серверного контракта. Без `provider_gate: PASS` задачи 06-04–05, которые меняют TLS, остаются незачтёнными.
- [ ] Каждый новый тест добавляется в начало задачи, которая реализует соответствующее поведение. Loopback-раннер и подтверждённая конфигурация независимого peer принадлежат 06-06.

## Manual-Only Verifications

| Поведение | Граница проверки | Критерий |
|---|---|---|
| Читаемость трассы для ревью | Сверка отчёта AC-07 с сохранёнными pcap и логами обеих сторон | Совпадают начальный и итоговый номера версий, попытка и различие между Retry и дополнительным полётом из-за переговоров |

## Validation Sign-Off

- [ ] Проходят автоматические проверки задач и обе конфигурации TLS.
- [ ] AC-01 подтверждён независимым peer в обеих ролях.
- [ ] AC-02–06 имеют отмеченные PASS с результатами.
- [ ] AC-07 подтверждён трассой. TLS-проба отдельно остаётся доказательством уровня ключей.
- [ ] Статус и `nyquist_compliant` обновлены после фактической проверки.
