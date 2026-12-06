# Phase 06 · QUICv2 в upstream Quinn — Context

**Gathered:** 2026-12-05
**Status:** Активный объём реализован и проверен на штатном rustls

<domain>

## Phase Boundary

Фаза развивает явный QUICv2 в локальном checkout Quinn на штатном rustls 0.23.46. План 06-02 завершён в `fb63b881`. GSD-документы находятся в EasyTierAwg.

</domain>

<spec_lock>

## Requirements (locked via SPEC.md)

В текущую фазу входят QUINN-01–06. QUINN-07 отложено. Перед исследованием, планированием и реализацией прочитать [.planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md](06-SPEC.md).

**Входит в фазу**

- `quinn-proto`, доступ к функции через публичную конфигурацию Quinn и проверка протокола в обеих ролях.
- Прямой QUICv2, `version_information` и аутентифицированная повторная попытка при неподдерживаемой сервером исходной версии.
- Проверяемые результаты для проволочного формата, надёжности согласования, Retry, возобновления сессий и совместимости.

**За границами фазы**

- Настройки EasyTier, измерения DPI и передача через TUN принадлежат фазам 04–05.
- Совместимая смена версии в том же рукопожатии, а также патч, форк или подмена crate rustls.
- Публикация upstream PR выполняется автором отдельно от подготовки патча и тестов.

</spec_lock>

<decisions>

## Implementation Decisions

### Публичная конфигурация

- **D-01:** Использовать существующие `EndpointConfig::supported_versions(...)` для списка разрешённых версий endpoint и `ClientConfig::version(...)` для явного выбора первого Initial. Добавить примеры настройки в документацию существующего API. Проверку допустимости исходной версии выполнять относительно локальной конфигурации.

### Выбор версии

- **D-02:** Если сервер принимает исходную версию, она сохраняется на протяжении рукопожатия. После допустимого пакета Version Negotiation клиент применяет локальный порядок выбора из разрешённых общих версий по RFC 9368 §2.1 и §4. Серверный порядок для совместимой смены версии сохраняется как решение для отложенного QUINN-07.

### Совместимость пользовательских хранилищ

- **D-03:** Сохранить публичные методы `TokenStore::insert` и `TokenStore::take` и их поведение для v1. Для v2 использовать версионный путь с ключом «имя сервера и версия QUIC». Реализация только старого API продолжает работать для v1. Для такой реализации путь v2 даёт промах кеша и обычную валидацию адреса. Методы и формат совместимого расширения исследуются при планировании.

### TLS-провайдер и resumption

- **D-04:** Использовать опубликованный rustls 0.23.46. Сохранить TLS-конфигурацию и возобновление v1. На базовом пути v2 провести полный TLS без отправки, приёма или выдачи билетов и без 0-RTT. Изолированное возобновление v2 допустимо после проверки обеих ролей на публичном API rustls.

</decisions>

<canonical_refs>

## Canonical References

### Спецификация и стандарты

- [.planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md](06-SPEC.md) — обязательные требования AC-01–06 и отложенный AC-07.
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

## Очерёдность оставшихся проверок

1. **06-03.** Проверить одну новую попытку с отдельной TLS-сессией, аутентификацию выбора и совместимость со старым v1.
2. **06-04.** Проверить привязку `NEW_TOKEN`, отсутствие переноса TLS-состояния между v1 и v2 и сохранение пользовательских конфигураций на штатном rustls.
3. **06-06.** Сверить векторы RFC, проверить обе роли с независимым QUICv2 peer и прогнать регрессии. На трассе различать прямое соединение, Retry и повторный Initial после VN.

</specifics>

<deferred>

Совместимое переключение в одном рукопожатии и измерение дополнительного RTT отложены. Актуальный объём фазы не использует экспериментальный патч TLS. [Исторический результат 06-01](06-TLS-PROVIDER-RESULT.md) · [Отложенный план 06-05](06-05-DEFERRED.md).

</deferred>
