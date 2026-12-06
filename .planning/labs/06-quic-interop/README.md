# Quinn ↔ aioquic на UDP loopback

Два процесса передают по 65 536 байт проверенного содержимого в каждую сторону. Quinn собирается из точного Git-коммита с `Cargo.lock`, aioquic закреплён на 1.2.0. В испытании использованы macOS arm64, rustc 1.95.0 и Python 3.9.6. SHA-256 колеса aioquic для arm64 — `84d733332927b76218a3b246216104116f766f5a9b2308ec306cd017b3049660`. [Релиз aioquic](https://github.com/aiortc/aioquic/tree/1.2.0)

## Воспроизведение

Из checkout EasyTier. Требуются Python, OpenSSL, Cargo и заполненный кеш Cargo для зависимостей Quinn.

```sh
lab=.planning/labs/06-quic-interop
scratch="$(mktemp -d)"
python3 -m venv "$scratch/venv"
"$scratch/venv/bin/python" -m pip install 'aioquic==1.2.0'
"$scratch/venv/bin/python" -B "$lab/run.py" --check --evidence "$scratch/evidence"
```

По умолчанию Quinn берётся из `../../.worktrees/quinn-upstream-quic-v2` относительно checkout EasyTier. Опция `--checkout` принимает другой checkout. Раннер архивирует его HEAD и собирает только тестовое приложение в отдельном каталоге. TLS-сертификат и ключ создаются на один прогон. `--case` ограничивает проверку одним или несколькими именами сценариев.

UDP relay привязывается к loopback и добавляет 5 мс в каждом направлении. PCAP содержит исходные UDP payload и время их приёма в relay. IPv4 и UDP заголовки восстанавливаются по loopback-адресу и фактическим портам сокетов. JSON связывает захваты с PID обоих процессов, портами, SHA-256 бинарника Quinn и PCAP. Критерии проверяются по живым данным до записи результата. Исходные захваты и полный JSON выбранного прогона сохранены в локальном `.worktrees/phase06-quic-interop-evidence-final`. [Сводка](result-summary.json)

## Сценарии

| Имена | Что проверяется |
|---|---|
| `v2_quinn_client`, `v2_quinn_client_retry` | Quinn-клиент, явный v2, с Retry и без |
| `v2_quinn_server`, `v2_quinn_server_retry` | Quinn-сервер, явный v2, с Retry и без |
| `v2_first_initial_lost` | Relay теряет первый v2 Initial, клиент повторяет его и передаёт поток |
| `v1_default_with_v2_allowed` | Клиент Quinn разрешает обе версии, первый Initial и соединение остаются v1 |
| `vn_v1_to_v2`, `vn_v2_to_v1` | Сервер принимает только конечную версию. После VN клиент выдаёт новый Initial с новыми CID |

Во всех случаях проверяются двусторонние Handshake и поток 1-RTT. Для Retry проверяются версия, токен и новый DCID. Для VN проверяются отражённые CID, список версий и отдельная попытка без старого токена. Времена относятся к этому loopback с заданной задержкой. [Приёмка фазы](../../phases/06-quicv2-v-upstream-quinn/06-VERIFICATION.md)
