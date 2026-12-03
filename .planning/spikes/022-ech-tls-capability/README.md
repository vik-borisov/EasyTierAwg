---
spike: "022"
idea: dpi-transport-resilience
name: ech-tls-capability
type: comparison
validates: "На закреплённой ревизии сравнить ClientHello штатных TLS-профилей WSS с контролем, включающим ECH, и воспроизвести прохождение ECH с проверкой доверия и целостности отдельным Go-стендом."
verdict: PARTIAL
related: ["004"]
tags: [dpi, ech, tls, wss]
---

# GSD 022 — Поддержка ECH на TLS-пути EasyTier

## Результат

На `f3aae41ab55964847e90047597aa58452755aed6` три штатные конфигурации WSS формируют ClientHello с открытым именем `inner.lab.test`. У всех трёх соединений Rustls показывает `NotOffered`. Лабораторный ECH-контроль на том же Rustls и TLS-провайдере ring, с явно добавленным HPKE, показывает `Offered` и открытое имя `public.lab.test`.

| Конфигурация ClientHello | Статус Rustls | Наблюдаемый SNI |
| --- | --- | --- |
| Штатная overlay-пара WSS | `NotOffered` | `inner.lab.test` |
| Встроенные публичные центры доверия | `NotOffered` | `inner.lab.test` |
| Строгий WSS с `[transport_tls]`, корневое хранилище по умолчанию | `NotOffered` | `inner.lab.test` |
| Отдельный Rustls-контроль с ring TLS и AWS-LC HPKE | `Offered` | `public.lab.test` |

Go 1.24.13 на локальном loopback прошёл **21/21** контроль из GSD 004. Для принятого ECH DNS HTTPS-запись содержала `ech`, обе стороны сообщили о принятии, сертификат проверен по `inner.lab.test`, внешнее имя — `public.lab.test`. Получен HTTP 200 и подтверждены содержимое и SHA-256 по 256 КиБ в обе стороны. Проверки повреждённой или устаревшей конфигурации, отсутствия `ech` и ошибок доверия отработали по ожидаемым стадиям. [Данные Go](evidence/go-loopback.json) · [GSD 004](../004-endpoint-ech/README.md)

## Проверенный путь

- WSS-адаптер при строгой настройке выбирает `tls_transport::client_config`, затем WebSocket-слой выбирает готовую конфигурацию или один из двух штатных TLS-конструкторов и передаёт её в `tokio-rustls` до HTTP Upgrade. Хост URL задаёт имя для TLS. [Выбор строгого режима](../../../easytier/src/tunnel/protocol/adapters/websocket.rs#L63) · [TLS и Upgrade](../../../easytier/src/tunnel/websocket.rs#L298)
- Резолвер ручного peer передаёт адреса IP. На конфигурационном пути `[transport_tls]` доступны сертификат, закрытый ключ и пользовательский CA. В проверенных WSS-конструкторах отсутствует передача `ECHConfigList` в Rustls. Вход EasyTier строит обычный TLS-сервер с переданным или временным сертификатом. [Разрешение адреса](../../../easytier-core/src/connectivity/manual/mod.rs#L1443) · [Поля конфигурации](../../../easytier-core/src/config/toml.rs#L324) · [TLS-сервер](../../../easytier/src/tunnel/websocket.rs#L146)
- Основной опыт использует Rust 1.95.0 и Rustls 0.23.46 с признаками `ring`, `std`, `tls12`. Такой набор подтверждён двумя Rustls fingerprint локальной Linux ARM64-сборки из `main`. Конструкторы перенесены в измеритель автоматически через `git show`. Минимальный контекст для `[transport_tls]` выбирает штатное хранилище корней. Полученный ClientHello разбирается из памяти без внешнего соединения. Контроль с `hpke-control` использует AWS-LC 1.18.1 только для HPKE, оставляя TLS-провайдер ring. [Измеритель](probe/src/main.rs) · [Зависимости и конфигурация сборки](probe/Cargo.toml)

Вердикт **PARTIAL**. Интеграционный пробел подтверждён. Rustls-контроль проверяет отправленный ClientHello, Go-контроль подтверждает принятие ECH на отдельном TLS-стеке. Полевой маршрут, HTTP Upgrade с ECH в EasyTier и полезная доставка через его TUN остаются открытыми. Условие перехода к опытной интеграции — воспроизводимая зависимость отказа от TLS-имени на том же доступном IP в GSD 021.

## Воспроизведение

Из Git-корня при наличии Go 1.24.13 и локального Cargo-кэша.

```sh
bash .planning/spikes/022-ech-tls-capability/run.sh /tmp/easytier-gsd022-replay
python3 .planning/spikes/022-ech-tls-capability/verify.py \
  .planning/spikes/022-ech-tls-capability/evidence
(cd .planning/spikes/022-ech-tls-capability/evidence && shasum -a 256 -c SHA256SUMS)
```
