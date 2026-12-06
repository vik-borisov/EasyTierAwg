---
phase: 06-quicv2-v-upstream-quinn
verified: 2026-12-06
status: passed
score: 6/6
requirements: [QUINN-01, QUINN-02, QUINN-03, QUINN-04, QUINN-05, QUINN-06]
covered_files:
  - .planning/labs/06-quic-interop/README.md
  - .planning/labs/06-quic-interop/aioquic_peer.py
  - .planning/labs/06-quic-interop/quinn_peer.rs
  - .planning/labs/06-quic-interop/result-summary.json
  - .planning/labs/06-quic-interop/run.py
  - .planning/phases/06-quicv2-v-upstream-quinn/06-01-PLAN.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-01-SUMMARY.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-02-PLAN.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-02-SUMMARY.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-03-PLAN.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-03-SUMMARY.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-04-PLAN.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-04-SUMMARY.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-06-PLAN.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-06-SUMMARY.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-CONTEXT.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-REVIEW.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-SECURITY.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-SPEC.md
  - .planning/phases/06-quicv2-v-upstream-quinn/06-VALIDATION.md
covered_digest: "v4:sha256:cf1ee9ac06fdd1a8d8a3e7aeffbf3a0432a912168ecd05b9523171135b8a5af0"
---

# Приёмка QUICv2 на штатном rustls

Проверен локальный Quinn `7dff5e3ac390a10d70ad11fdc32b99fa5edf0469`. Сборка использовала опубликованный rustls 0.23.46 из crates.io. `Cargo.toml` и `Cargo.lock` совпадают с `c6ef924d`. Источник, checksum, бинарник и пакеты связаны в [манифесте UDP-прогона](../../labs/06-quic-interop/result-summary.json).

| Критерий | Статус | Доказательства |
|---|---|---|
| AC-01, явный v2 и проволочный формат | PASS | Три вектора RFC 9369 Appendix A, отдельное кодирование четырёх видов длинных заголовков, потеря первого Initial и перестановка в Pair. Обе роли Quinn с aioquic передали по 64 КиБ в каждую сторону с Retry и без. |
| AC-02, `version_information` | PASS | Обе стороны передают и проверяют параметр. Проверены длина, нулевой номер, повтор параметра, пустые поля по роли, порядок и несовпадение версии. При недостоверном объявлении после VN соединение отклоняется. |
| AC-03, несовместимый VN | PASS | Семь целевых тестов проверяют выбор, негативные CID и повторы, отсутствие пересечения и исключение старого v1. Публичный loopback Quinn подтвердил отказ от исходного 0-RTT. Независимый peer подтвердил новый Initial и TLS в обоих направлениях. |
| AC-04, `NEW_TOKEN` | PASS | Пять тестов покрывают повторное использование своей версии, отказ по чужому токену, старый TokenStore, общий server name, параллельные пары и пустой токен в новом Initial после VN. |
| AC-05, TLS resumption и 0-RTT | PASS | На stock rustls проверены stateful и stateless v1, включая валидный v1 билет, отвергнутый сервером v2. V2 проходит полный TLS без отправки, выдачи и приёма билетов и 0-RTT. |
| AC-06, настройка и совместимость | PASS | Четыре сочетания настроек сторон с повторным созданием endpoint из общих конфигов. V1 остаётся первым Initial, v2 требует локального разрешения. Отдельный независимый сценарий подтвердил v1 при разрешённых v1 и v2 у клиента. |
| AC-07, совместимая смена версии в одной TLS-сессии | Deferred | [06-05-DEFERRED.md](06-05-DEFERRED.md). |

## Регрессии

| Команда в Quinn | Результат |
|---|---|
| `cargo test --locked --offline -p quinn-proto quic_v2_rfc9369_` | 3 теста прошли, обнаружение подтверждено через `--list` |
| `cargo test --locked --offline -p quinn-proto` | ring 388 unit tests и 3 doctest прошли |
| `cargo test --locked --offline -p quinn-proto --no-default-features --features rustls-aws-lc-rs` | AWS-LC 380 unit tests и 3 doctest прошли |
| `cargo test --locked --offline -p quinn --lib` | 49 прошли, 3 штатно пропущены |
| `cargo test --locked --offline -p quinn --doc` | 2 doctest прошли |
| `cargo fmt --check -p quinn-proto -p quinn` и `git diff --check c6ef924d` | прошли |

## UDP loopback

Два полных прогона на финальном коммите дали по 8 из 8. Для каждой пары `run.py --check` проверил версии по длинным заголовкам, двусторонний Handshake и 1-RTT и завершение обоих процессов с проверенным потоком. [Команды и артефакты](../../labs/06-quic-interop/README.md)

С фиксированной задержкой relay 5 мс на направление VN пришёл примерно через 6,5 мс от первого Initial. Новый Initial появился через 13,4–13,5 мс. Прямые сценарии обходятся без этих двух дополнительных полётов. Это наблюдение по локальной трассе.

В предварительных прогонах при чтении тестового потока до EOF один раз наблюдался `ApplicationClosed` и один раз тайм-аут. Тестовые приложения переведены на чтение заданных размеров сообщения и подтверждения. Оба итоговых прогона завершились с совпадением всех переданных байтов.

### Повторная проверка тайм-аута QUICv2

На Quinn `a884c680394be8526efb0bfd06331dda02254e95` тайм-аут с aioquic 1.2.0 воспроизвёлся без UDP relay. Эта версия aioquic выводила ключ следующей фазы с меткой v1 `quic ku`. Секрет следующей фазы отличался от вектора в приложении A.5 RFC 9369, и aioquic 1.2.0 отверг пакет, защищённый с корректным ключом. Стенд переведён на aioquic 1.7.1. [Причина и команды](../../labs/06-quic-interop/README.md)

При принудительной смене ключей на прямом UDP с одним и тем же бинарником Quinn и Python 3.12.12 aioquic 1.2.0 дал два тайм-аута, по одному для каждой роли Quinn. С aioquic 1.7.1 прошли 20 из 20 прямых проверок. Через UDP relay прошли все 10 сценариев на том же коммите Quinn, включая оба новых сценария со сменой ключей. В них qlog aioquic подтвердил приём пакета с обновлёнными ключами, обе стороны сверили по 65 536 байт. Десять повторов восьми исходных сценариев дали 80 из 80. Результаты прямого сравнения сохранены в `direct-key-update-ab.json` рядом с захватами прогона aioquic 1.7.1.

Фаза завершает согласованный объём на штатном rustls. Совместимое переключение остаётся открытой частью [Quinn #2740](https://github.com/quinn-rs/quinn/issues/2740) и [#1235](https://github.com/quinn-rs/quinn/issues/1235).
