# Quinn ↔ aioquic на UDP loopback

Два процесса передают по 65 536 байт проверенного содержимого в каждую сторону. Quinn собирается из точного Git-коммита с `Cargo.lock`, aioquic закреплён на 1.7.1. Прогон с этой версией выполнен на macOS arm64 с rustc 1.95.0 и Python 3.12.12. SHA-256 колеса aioquic для arm64 — `2793f1ed86816b5bb613c27e321b0e57b59363974e13542c4f2748ea54d8cb2a`. [Релиз aioquic](https://pypi.org/project/aioquic/1.7.1/)

## Воспроизведение

Из checkout EasyTier. Требуются Python 3.11 или новее, OpenSSL, Cargo и заполненный кеш Cargo для зависимостей Quinn.

```sh
lab=.planning/labs/06-quic-interop
scratch="$(mktemp -d)"
git clone --branch upstream/quic-v2 --single-branch https://github.com/vik-borisov/quinn.git "$scratch/quinn"
git -C "$scratch/quinn" checkout --detach a884c680394be8526efb0bfd06331dda02254e95
python3 -m venv "$scratch/venv"
"$scratch/venv/bin/python" -m pip install 'aioquic==1.7.1'
"$scratch/venv/bin/python" -B "$lab/run.py" --check --checkout "$scratch/quinn" --evidence "$scratch/evidence"
```

Раннер архивирует HEAD указанного checkout Quinn и собирает тестовое приложение в отдельном каталоге. TLS-сертификат и ключ создаются на один прогон. `--case` ограничивает проверку одним или несколькими именами сценариев.

UDP relay привязывается к loopback и добавляет 5 мс в каждом направлении. PCAP содержит исходные UDP payload и время их приёма в relay. IPv4 и UDP заголовки восстанавливаются по loopback-адресу и фактическим портам сокетов. JSON связывает захваты с PID обоих процессов, портами, SHA-256 бинарника Quinn и PCAP. Критерии проверяются по живым данным до записи результата. Захваты и полный JSON прогона с aioquic 1.7.1 сохранены в локальном `.worktrees/phase06-quic-interop-aioquic-171-evidence`. Сводка и захваты из `.worktrees/phase06-quic-interop-evidence-final` относятся к исходной приёмке с aioquic 1.2.0. [Историческая сводка](result-summary.json)

## Сценарии

| Имена | Что проверяется |
|---|---|
| `v2_quinn_client`, `v2_quinn_client_retry` | Quinn-клиент, явный v2, с Retry и без |
| `v2_quinn_server`, `v2_quinn_server_retry` | Quinn-сервер, явный v2, с Retry и без |
| `v2_quinn_client_key_update`, `v2_quinn_server_key_update` | Quinn принудительно обновляет ключи v2 после рукопожатия. qlog aioquic подтверждает приём пакета в новой фазе ключей, обе стороны проверяют передачу данных |
| `v2_first_initial_lost` | Relay теряет первый v2 Initial, клиент повторяет его и передаёт поток |
| `v1_default_with_v2_allowed` | Клиент Quinn разрешает обе версии, первый Initial и соединение остаются v1 |
| `vn_v1_to_v2`, `vn_v2_to_v1` | Сервер принимает только конечную версию. После VN клиент выдаёт новый Initial с новыми CID |

Во всех случаях проверяются двусторонние Handshake и поток 1-RTT. Для Retry проверяются версия, токен и новый DCID. Для VN проверяются отражённые CID, список версий и отдельная попытка без старого токена. Времена относятся к этому loopback с заданной задержкой.

## Тайм-аут после обновления ключей QUICv2

При обновлении ключей aioquic 1.2.0 использует метку HKDF `quic ku` для обеих версий. QUICv2 требует `quicv2 ku`. Когда Quinn меняет фазу ключей, aioquic получает другой ключ и перестаёт расшифровывать пакеты. Первая автоматическая смена ключей Quinn происходит после случайного числа отправленных пакетов, поэтому обычный прогон мог завершиться до сбоя. aioquic 1.7.1 исправляет вычисление ключей. [RFC 9369 §3.3.2](https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3.2) · [Changelog aioquic 1.7.1](https://aioquic.readthedocs.io/en/stable/changelog.html)

На Quinn `a884c680` и Python 3.12.12 принудительная смена ключей по прямому UDP дала два тайм-аута на aioquic 1.2.0, по одному для каждой роли Quinn. С aioquic 1.7.1 прошли 20 из 20 прямых проверок и все 10 сценариев через UDP relay. В новых сценариях qlog aioquic подтвердил приём пакетов с обновлёнными ключами, а оба участника сверили по 65 536 байт данных.
