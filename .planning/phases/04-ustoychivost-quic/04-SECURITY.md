---
phase: "04"
slug: "ustoychivost-quic"
status: verified
threats_open: 0
asvs_level: 1
created: "2026-12-04"
---

# Фаза 04 — доверие и допуск узла QUIC

Штатный EasyTier с QUICv1 и исправленный кандидат с QUICv2 показали одинаковые исходы во всех четырёх условиях допуска. Пересчитаны 4/4 попытки второго пилота и 8/8 отдельной серии допуска. В четырёх положительных опытах отдельной серии каждый узел получил по 256 КиБ через TUN в пределах четырёх секунд. В четырёх отрицательных опытах таблицы туннелей остались пустыми, квитанций нет. [Пилот](../../labs/04-quic/measure/evidence/attempt-02/pilot/verification.json) · [Серия допуска](../../labs/04-quic/measure/evidence/attempt-02/admission/verification.json)

## Trust Boundaries

| Boundary | Description | Data Crossing |
|---|---|---|
| UDP → TLS штатного peer | При обычном `quic://` клиент использует `OverlayServerVerifier`. TLS 1.3 проверяет подпись рукопожатия. Сервер генерирует самоподписанный сертификат, клиент принимает его без проверки цепочки CA и имени. Сертификат клиента не запрашивается. [Выбор режима](../../../easytier/src/tunnel/protocol.rs) · [Реализация TLS](../../../easytier/src/tunnel/tls.rs) | Сертификат сервера и подтверждение владения его ключом |
| TLS → допуск EasyTier | Штатный профиль проверяет идентичность сети. При включённом `secure_mode` клиент отдельно сверяет статический Noise-ключ сервера с `[[peer]].peer_public_key`. [Сверка сети](../../../easytier-core/src/peers/peer_manager.rs) · [Сверка ключа](../../../easytier-core/src/peers/conn/peer_conn.rs) | Сетевые учётные данные, публичный ключ peer, затем пользовательский трафик |
| Отдельный Quinn ↔ aioquic | Один клиент доверяет тестовой CA через Rustls, другой использует `CERT_REQUIRED`. В обеих ролях проверяется имя `dpi008.lab.test`. С обязательным Retry получены запрос и ответ. Векторы RFC 9369 A.2–A.4 проверяют клиентский и серверный Initial и Retry. [Код Rust](../../labs/04-quic/native/interop/probe.rs) · [Код Python](../../labs/04-quic/native/interop/run.py) · [Результаты](../../labs/04-quic/native/interop/results.json) | Тестовый сертификат и два контрольных сообщения, без допуска EasyTier |

## Threat Register

| Threat ID | Category | Component | Severity | Disposition | Mitigation | Status |
|---|---|---|---|---|---|---|
| T-04-01 | Spoofing | Вход участника с чужим сетевым секретом | high | mitigate | В обычном профиле без pin обе версии доставили данные при совпадении секретов. При замене только секрета клиента обе стороны в каждой версии зарегистрировали `network identity not match`. Хеши секретов для каждого условия совпали между v1 и v2. [Исходные данные](../../labs/04-quic/measure/evidence/attempt-02/admission/raw.tar.gz) | closed |
| T-04-02 | Spoofing | Подмена статического ключа peer при совпадающем секрете | high | mitigate | При верном pin обе версии доставили данные. При чужом pin клиент каждой версии зарегистрировал `pinned remote static pubkey mismatch`. В каждом отрицательном опыте по обеим точкам захвата прослеживаются три UDP-потока с Initial и Handshake ожидаемой версии. [Исходы и квитанции](../../labs/04-quic/measure/evidence/attempt-02/admission/verification.json) | closed |
| T-04-03 | Tampering | Подмена сборки или приписывание результатов отдельного TLS-клиента обычному URI | high | mitigate | Пилот сверяет образы, SHA-256 исполняемых файлов, запущенные процессы, UDP-сокеты, обе записи трафика и квитанции. Испытание Quinn/aioquic использует отдельный бинарник с собственным хранилищем CA. [Проверяющий](../../labs/04-quic/measure/verify.py) · [Сборка тестового клиента](../../labs/04-quic/native/interop/build.py) | closed |

## Ограничения

Исходный core `a9e4cd79…` и принятый кандидат `ece7a0b4…` собраны из `f3aae41a`. Первый кандидат `5c5e5b17…` получил ноль ответных UDP-пакетов в каждом из трёх случаев v2. До проверки учётных данных попытки не дошли. В исправленном варианте патчи затрагивают версию QUIC, типы пакетов, входной обработчик и поддержку v2 в Quinn. Обработчики допуска сохранены. [Исходная сборка](../../spikes/014-merged-wss/evidence/merged-build.json) · [Первый пилот](../../labs/04-quic/measure/evidence/attempt-01/verification.json) · [Исправленная сборка](../../labs/04-quic/native/build.json)

Каждую пару составляют два процесса одной версии на чистой лабораторной сети. Проверка pin относится к идентификации сервера клиентом. В обычном профиле участники с одним общим секретом могут подтвердить принадлежность к сети. Проверки индивидуальной личности каждого участника, взаимного закрепления ключей, смены ключа и смешанной пары v1/v2 в этой серии нет.

## Accepted Risks Log

| Risk ID | Threat Ref | Rationale | Accepted By | Date |
|---|---|---|---|---|

No accepted risks.

## Security Audit Trail

| Audit Date | Threats Total | Closed | Open | Run By |
|---|---:|---:|---:|---|
| 2026-12-04 | 3 | 3 | 0 | Codex, сверка исходного кода и офлайн-пересчёт пилота и полной серии допуска |

Обе команды проверки выполняются из корня репозитория.

```bash
bench=.planning/labs/04-quic/measure
for mode in pilot admission; do
  python3 -B "$bench/verify.py" --interop "$bench/evidence/attempt-02/$mode" --mode "$mode" || exit 1
done
```
