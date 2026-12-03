---
spike: "018"
idea: dpi-transport-resilience
name: h3-capability
type: comparison
validates: "На закреплённых версиях проверить возможности QUICv1 и QUICv2 в EasyTier и доступные примитивы независимого HTTP/3-стека."
verdict: PARTIAL
related: ["005", "006", "008"]
tags: [dpi, quic, h3, masque]
---

# GSD 018 — Стендовая проверка QUIC и HTTP/3

| Проверка | Наблюдение |
| --- | --- |
| Native QUICv1 на конструкторах EasyTier | Через loopback завершилось TLS-рукопожатие и прошёл обмен полезными данными в обе стороны по одному двунаправленному QUIC-потоку. ALPN отсутствовал на обоих концах. |
| Native QUICv2 `0x6b3343cf` | `UnsupportedVersion` при попытке подключения, ноль UDP-датаграмм. Та же ошибка после добавления v2 в список версий endpoint. |
| Независимый HTTP/3 поверх QUICv1 и QUICv2 | По 18/18 ответов HTTP 200 и подтверждённых SHA-256 по 256 КиБ для каждой версии. Четыре несовпадающие пары версий ожидаемо завершились на согласовании версии. |
| Extended CONNECT и H3 DATAGRAM | `aioquic` 1.3.0 поддержал SETTINGS extended CONNECT в четырёх прогонах. H3 DATAGRAM отсутствовал в профиле по умолчанию и работал в обе стороны в режиме `enable_webtransport=True` с QUIC DATAGRAM transport parameter. Пары прошли поверх QUICv1 и QUICv2. |

## Как проверяли

Rust-проба на macOS ARM64 использует выбранные фрагменты TLS и QUIC из `f3aae41ab55964847e90047597aa58452755aed6`, Rust 1.95.0 и зависимости исходного Cargo.lock. Основные версии — Quinn 0.11.12, quinn-proto 0.11.18, Rustls 0.23.46. Native `quic://` закрепляет v1 на клиенте и на endpoint, `udp+quic://` ограничивает endpoint v1. QUICv2 отсутствует и в обработчике версии TLS самой связки Quinn/Rustls, поэтому принудительное расширение endpoint недостаточно. Положительная проба измеряет TLS и QUIC-поток, допуск EasyTier и TUN относятся к ранее проверенному стенду. [Native QUIC](../../../easytier/src/tunnel/quic.rs#L456) · [UDP+QUIC](../../../easytier/src/tunnel/quic_datagram.rs#L101) · [Стенд GSD 005](../005-udp-http3-controls/README.md) · [Результат пробы](evidence/quinn-versions.txt)

HTTP/3 повторён с независимым UDP-наблюдателем GSD 008, который сверяет версию длинных заголовков, CID, ALPN, сертификат и хеш ответа. Обособленный тест возможностей читает принятые SETTINGS обеих сторон и сверяет пару коротких HTTP Datagram в одном лабораторном HTTP-потоке. Для проверки разбора extended CONNECT он отправляет заголовки с `:protocol = connect-udp` на фиксированный локальный путь. Фикстура фиксирует получение заголовков и всегда возвращает HTTP 501. Результат подтверждает доступность примитивов HTTP/3 и оставляет проксирование UDP отдельной гипотезой. [Стенд GSD 008](../008-http3-quic-versions/README.md) · [Результаты SETTINGS и DATAGRAM](evidence/h3-components.json)

**PARTIAL.** Готовность примитивов проверена. Реализация CONNECT-UDP в EasyTier, доставка через неё и выигрыш в проблемном сценарии остаются открытыми. Для прототипа сохраняется условие GSD 017 — подтверждённое преимущество настоящего HTTP/3 над UDP EasyTier в двух независимых окнах. [Критерии поля](../006-field-http3-controls/README.md)

## Воспроизведение

Из Git-корня используйте Rust 1.95.0 с локальным Cargo-кэшем и окружение `aioquic` из GSD 008. Исходные фрагменты в каталоге evidence соответствуют закреплённому коммиту.

```sh
gsd018=.planning/spikes/018-h3-capability
EASYTIER_TLS_SOURCE="$PWD/$gsd018/evidence/easytier-tls.rs" \
EASYTIER_QUIC_SOURCE="$PWD/$gsd018/evidence/easytier-quic.rs" \
CARGO_TARGET_DIR=/tmp/easytier-gsd018-cargo \
  cargo run --locked --offline --manifest-path "$gsd018/quinn-probe/Cargo.toml"
"$AIOQUIC_PYTHON" -B "$gsd018/h3_probe.py"
jq -e -f .planning/spikes/008-http3-quic-versions/verify.jq \
  "$gsd018/evidence/http3-main.json" "$gsd018/evidence/http3-replay.json"
(cd "$gsd018/evidence" && shasum -a 256 -c SHA256SUMS)
```
