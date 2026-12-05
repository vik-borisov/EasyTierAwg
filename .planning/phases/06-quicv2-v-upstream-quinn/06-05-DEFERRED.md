---
phase: 06-quicv2-v-upstream-quinn
plan: "05"
type: deferred
status: deferred
deferred_reason: "Совместимое переключение требует изменения контракта rustls; текущая фаза ограничена штатным rustls 0.23.46."
wave: 4
depends_on: ["06-01", "06-02", "06-03", "06-04"]
files_modified:
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/crypto.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/crypto/rustls.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/connection/mod.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/connection/spaces.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/endpoint.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/config/mod.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/tests/mod.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/tests/util.rs
  - ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/tests/token.rs
autonomous: false
requirements: ["QUINN-02", "QUINN-05", "QUINN-06", "QUINN-07"]
must_haves:
  truths:
    - "D-02: сервер выбирает совместимую версию в порядке локального предпочтения. Порядок его Available Versions на проводе не задаёт клиенту предпочтение."
    - "Обе стороны переходят на итоговые Handshake и 1-RTT ключи внутри того же соединения. Retry, ключи исходного Initial, 0-RTT и возобновление остаются привязаны к версии по RFC."
  artifacts:
    - path: "../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/connection/mod.rs"
      provides: "Проверяемое состояние исходной, предложенной и подтверждённой версии"
  key_links:
    - from: "../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/connection/mod.rs"
      to: "../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/crypto/rustls.rs"
      via: "выбор версии до вывода ключей, подтверждение в TLS до принятия"
---

# Отложенный план 06-05 · Совместимое переключение v1 ↔ v2

Документ сохраняет первоначальный объём и детали для будущего решения о TLS-провайдере. Он исключён из активного поиска `*-PLAN.md`. Условие `provider_gate`, зависимости, команды и критерии ниже принадлежат отложенному объёму. Действующая фаза использует штатный rustls 0.23.46 и отдельный Initial после несовместимого Version Negotiation.

<objective>
Реализовать совместимое переключение обеих версий в той же попытке и TLS-сессии. Использовать контракт, проверенный в 06-01 и подключённый в 06-04, серверный порядок D-02, версионную модель ключей и требования AC-07.
</objective>

<execution_context>
@.codex/gsd-core/workflows/execute-plan.md
@.codex/gsd-core/templates/summary.md
Команды запускаются из корня EasyTierAwg. Кодовый checkout Quinn: `../../.worktrees/quinn-upstream-quic-v2`, исходная точка `c6ef924d`. Перед изменениями сверить статус и ревизию checkout; изменения кода относятся к Quinn, журналы и результаты проверки — к GSD.
</execution_context>

<context>
@.planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md
@.planning/phases/06-quicv2-v-upstream-quinn/06-CONTEXT.md
@.planning/phases/06-quicv2-v-upstream-quinn/06-RESEARCH.md
@.planning/phases/06-quicv2-v-upstream-quinn/06-VALIDATION.md
</context>

<threat_model>
| Threat ID | Category | Component | Severity | Disposition | Mitigation |
|---|---|---|---|---|---|
| T-06-05 | Tampering | Выбор совместимой версии и переключение ключей | high | mitigate | Применять провайдер только с PASS 06-01. Использовать допустимый кандидат для криптографии, подтвердить его по TLS до принятия приложения и сохранить корректную версию для Retry и ранних данных. |
</threat_model>

<tasks>

<task type="auto">
  <name>Довести v1 → v2 внутри первой попытки</name>
  <files>../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/crypto.rs, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/crypto/rustls.rs, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/endpoint.rs, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/connection/mod.rs, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/tests/mod.rs</files>
  <read_first>.planning/phases/06-quicv2-v-upstream-quinn/06-TLS-PROVIDER-RESULT.md, .planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md, .planning/phases/06-quicv2-v-upstream-quinn/06-CONTEXT.md</read_first>
  <action>Собрать tracer quic_compatible_switch_v1_to_v2: оба узла явно включают v2, первый Initial v1, сервер применяет локальный порядок, клиент предварительно выбирает разрешённого кандидата и подтверждает его через TLS. Взять контракт провайдера из 06-04, сохранить один transcript и подтвердить передачу 1-RTT.</action>
  <verify><automated>rg -qx 'provider_gate: PASS' .planning/phases/06-quicv2-v-upstream-quinn/06-TLS-PROVIDER-RESULT.md && cargo test --locked --manifest-path ../../.worktrees/quinn-upstream-quic-v2/Cargo.toml -p quinn-proto quic_compatible_switch_v1_to_v2 -- --list | rg -q 'quic_compatible_switch_v1_to_v2[^ ]*: test$' && cargo test --locked --manifest-path ../../.worktrees/quinn-upstream-quic-v2/Cargo.toml -p quinn-proto quic_compatible_switch_v1_to_v2 -- --nocapture</automated></verify>
  <done>Тест фиксирует один handshake без нового Initial первого полёта и действительно использует ключи v2 для Handshake и 1-RTT.</done>
</task>

<task type="auto">
  <name>Проверить обратный переход, Retry, 0-RTT и выдачу состояния</name>
  <files>../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/connection/spaces.rs, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/connection/mod.rs, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/tests/mod.rs, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/tests/token.rs</files>
  <read_first>.planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md, ../../.worktrees/quinn-upstream-quic-v2/quinn-proto/src/tests/util.rs, .planning/phases/06-quicv2-v-upstream-quinn/06-TLS-PROVIDER-RESULT.md</read_first>
  <action>Добавить v2 → v1 и оба перехода с Retry. Retry сохраняет исходную версию, чужая версия Retry игнорируется. Сервер хранит исходные receive keys до валидного Handshake выбранной версии. После перехода следить за раздельными Initial и Handshake key paths, не принимать неверную версию. В обоих направлениях выполнить первое обновление 1-RTT-ключей и повторную передачу в обе стороны, чтобы проверить сохранение согласованной версии в Secrets. Исходная версия управляет 0-RTT, итоговая версия записывается для новых TLS tickets и NEW_TOKEN. Проверить односторонний opt-in, несовместимую версию, очередность и потерю пакетов. Тесты quic_compatible_switch_* измеряют счёт полётов пакетов без переподключения.</action>
  <verify><automated>cargo test --locked --manifest-path ../../.worktrees/quinn-upstream-quic-v2/Cargo.toml -p quinn-proto quic_compatible_switch_ -- --list | rg -q 'quic_compatible_switch_[^ ]*: test$' && cargo test --locked --manifest-path ../../.worktrees/quinn-upstream-quic-v2/Cargo.toml -p quinn-proto quic_compatible_switch_ -- --nocapture</automated></verify>
  <done>AC-07 доказан внутри симулятора обеих ролей, включая Retry и версию выданного состояния. Независимую проверку собирает 06-06.</done>
</task>

</tasks>

<verification>
Прогнать проверки задач и записать ревизию Quinn, источник TLS-зависимости, команды и фактический результат. Сопоставить результаты с картой `06-VALIDATION.md`.
</verification>

<success_criteria>
- D-02: сервер выбирает совместимую версию в порядке локального предпочтения. Порядок его Available Versions на проводе не задаёт клиенту предпочтение.
- Обе стороны переходят на итоговые Handshake и 1-RTT ключи внутри того же соединения. Retry, ключи исходного Initial, 0-RTT и возобновление остаются привязаны к версии по RFC.
</success_criteria>

<output>
Создать `.planning/phases/06-quicv2-v-upstream-quinn/06-05-SUMMARY.md` с результатами и открытыми зависимостями.
</output>
