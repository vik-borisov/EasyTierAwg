# Phase 06 · QUICv2 в upstream Quinn — Context

**Gathered:** 2026-12-05
**Status:** Ready for planning

<domain>

## Phase Boundary

Фаза развивает патч Quinn `c6ef924d` до поддержки QUICv2 по утверждённой спецификации. GSD-документы находятся в EasyTierAwg, а исходный код для реализации — в отдельном checkout Quinn.

</domain>

<spec_lock>

## Requirements (locked via SPEC.md)

Зафиксированы семь требований QUINN-01–07. Перед исследованием, планированием и реализацией прочитать [.planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md](06-SPEC.md).

**Входит в фазу**

- `quinn-proto`, доступ к функции через публичную конфигурацию Quinn и проверка протокола в обеих ролях.
- Обязательная часть RFC 9369 и согласование по RFC 9368 для v1 и v2, включая совместимое переключение в обоих направлениях.
- Проверяемые результаты для проволочного формата, надёжности согласования, Retry, возобновления сессий и совместимости.

**За границами фазы**

- Настройки EasyTier, измерения DPI и передача через TUN принадлежат фазам 04–05.
- Совместимое переключение на черновые или будущие версии QUIC требует отдельного объёма.
- Публикация upstream PR выполняется автором отдельно от подготовки патча и тестов.

</spec_lock>

<decisions>

## Implementation Decisions

### Публичная конфигурация

- **D-01.** Использовать существующие `EndpointConfig::supported_versions(...)` для списка разрешённых версий endpoint и `ClientConfig::version(...)` для явного выбора первого Initial. Добавить примеры настройки в документацию существующего API. Проверку допустимости исходной версии выполнять относительно локальной конфигурации.

### Приоритет версий сервера

- **D-02.** При совместимом переключении сервер применяет заданный ему порядок предпочтения среди локально разрешённых версий, которые клиент объявил совместимыми с его первым полётом пакетов. Порядок серверного поля Available Versions на проводе приоритета не выражает. При несовместимом согласовании после пакета Version Negotiation клиент применяет свою политику выбора по RFC 9368 §2.1 и §4.

### Совместимость пользовательских хранилищ

- **D-03.** Сохранить публичные методы `TokenStore::insert` и `TokenStore::take` и их поведение для v1. Для v2 использовать версионный путь с ключом «имя сервера и версия QUIC». Реализация только старого API продолжает работать для v1. Для такой реализации путь v2 даёт промах кеша и обычную валидацию адреса. Методы и формат совместимого расширения исследуются при планировании.

</decisions>

<canonical_refs>

## Canonical References

### Спецификация и стандарты

- [.planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md](06-SPEC.md) — обязательные требования и AC-01–07.
- [.planning/REQUIREMENTS.md](../../REQUIREMENTS.md#требования-фазы-06) — трассировка фазы.
- [RFC 9368 §§2–5 и §8](https://www.rfc-editor.org/rfc/rfc9368.html#section-2) — совместимое и несовместимое согласование, роль предпочтений, аутентификация выбора и исключение для старого v1.
- [RFC 9369 §§3–5 и Appendix A](https://www.rfc-editor.org/rfc/rfc9369.html#section-3) — формат v2, правила Retry, ранних данных и возобновления.
- [Quinn #2740](https://github.com/quinn-rs/quinn/issues/2740) · [Quinn #1235](https://github.com/quinn-rs/quinn/issues/1235) — раздельная трассировка поддержки v2 и согласования версий.

### База для реализации

- [vik-borisov/quinn@c6ef924d](https://github.com/vik-borisov/quinn/commit/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89) — рабочая точка на ветке `upstream/quic-v2`.
- [.planning/phases/05-integratsiya-quicv2/05-VERIFICATION.md](../05-integratsiya-quicv2/05-VERIFICATION.md) — ранее проверенные сценарии явного v2 в EasyTier.
- [rustls 0.23.46, QUIC ClientConnection](https://docs.rs/rustls/0.23.46/rustls/quic/struct.ClientConnection.html) · [QUIC ServerConnection](https://docs.rs/rustls/0.23.46/rustls/quic/struct.ServerConnection.html) — контракт публичного TLS API.

</canonical_refs>

<code_context>

## Existing Code Insights

Пути этого раздела относятся к репозиторию Quinn. Локальный checkout — `.worktrees/quinn-upstream-quic-v2` от корня общего рабочего пространства.

### Переиспользуемые части

- [`quinn-proto/src/config/mod.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/config/mod.rs) содержит обе настройки D-01. Значение `ClientConfig::version` по умолчанию равно `1`.
- [`quinn-proto/src/tests/util.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/tests/util.rs) предоставляет `Pair` для симуляции. [`quinn-proto/src/tests/mod.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/tests/mod.rs) проверяет текущий Version Negotiation, а [`quinn-proto/src/tests/token.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/tests/token.rs) — прямой v2 и Retry.

### Точки интеграции

- [`quinn-proto/src/transport_parameters.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/transport_parameters.rs) — кодек и проверки параметров TLS. Здесь нужно проследить ввод и вывод `version_information`.
- [`quinn-proto/src/endpoint.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/endpoint.rs) определяет версию первого пакета, выпускает Version Negotiation и получает Initial-ключи по версии заголовка.
- [`quinn-proto/src/connection/mod.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/connection/mod.rs#L2828-L2843) сейчас завершает попытку с `VersionMismatch` вместо выбора общей версии. В этом же модуле `NEW_TOKEN` добавляется и извлекается по имени сервера.
- [`quinn-proto/src/token.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/token.rs#L78-L103) определяет публичный `TokenStore`. Следует проверить отдельно клиентскую адресацию кеша, серверную проверку версии и обработку уже сохранённых токенов v1.
- [`quinn-proto/src/crypto/rustls.rs`](https://github.com/vik-borisov/quinn/blob/c6ef924d0b3df7c44a4e61cc1ba6ac54a9b6bf89/quinn-proto/src/crypto/rustls.rs) создаёт TLS-сессию с `Version` и получает из rustls готовые ключи Handshake и 1-RTT. `Cargo.lock` закрепляет rustls 0.23.46.

</code_context>

<specifics>

## Вопросы для исследования перед планированием

1. **Переключение внутри TLS.** Проверить, как существующий публичный API rustls позволяет выбрать согласованную версию до вывода ключей Handshake и 1-RTT, сохранив TLS transcript и исходные Initial-ключи. В rustls 0.23.46 версия передаётся при создании `ClientConnection` или `ServerConnection`. Публичный механизм смены версии в уже начатой сессии пока не найден. Проверить обе роли, момент формирования транспортных параметров сервера и публикацию билетов с итоговой версией. Если одного Quinn недостаточно, описать минимальное изменение контракта TLS-провайдера и адресуемую им проверку AC-07.
2. **Порядок работ.** Исследование TLS выполнить до выбора архитектуры совместимого переключения. Развести в плане кодек и аутентификацию `version_information`, обработку несовместимого VN, совместимый переход ключей и привязку состояния возобновления. Сценарий с новым Initial после несовместимого VN является отдельным путём и не засчитывается в AC-07.
3. **Доказательство на трассе.** Для AC-07 фиксировать исходную и согласованную версии и счёт полётов пакетов с Retry и без него. Для прежнего v1 и отрицательных сценариев сначала использовать `Pair`; независимую реализацию для AC-01 выбрать после сверки её поведения с RFC.

</specifics>

<deferred>

Идей для переноса в другие фазы не возникло.

</deferred>
