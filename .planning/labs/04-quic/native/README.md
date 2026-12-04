# Нативный QUICv2

Стендовая фича `quic-v2-lab` выбирает версию `0x6b3343cf` для `quic://` на клиенте и слушателе EasyTier `f3aae41a`. Приложение использует существующие TLS-конструкторы, двунаправленный поток Quinn и допуск peer. Клиенту и серверу этого профиля требуется QUICv2. Согласование между v1 и v2 по RFC 9368, 0-RTT и совместимость со старыми узлами в испытания не входили.

GSD-018 зафиксировал исходный `UnsupportedVersion` до первой датаграммы. Rustls 0.23.46 предоставляет штатный `quic::Version::V2`. Патч к частной копии quinn-proto 0.11.18 связывает эту реализацию с номером версии, кодами четырёх типов длинного заголовка и параметрами Retry из RFC 9369. Список версий Quinn по умолчанию сохраняется. [Исходная проверка](../../../spikes/018-h3-capability/README.md) · [RFC 9369, раздел 3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3) · [Задача Quinn о поддержке v2](https://github.com/quinn-rs/quinn/issues/2740)

## Сборка

Из корня EasyTier укажите `CRATE` с архивом `quinn-proto-0.11.18.crate`, `WORK` с новым каталогом подготовленной копии и `OFFLINE` с конфигурацией Cargo для ARM64 MUSL по GSD-014. Для измеренной сборки использованы Rust 1.95.0 и Zig 0.14.1. `ZIG` задаёт путь к бинарнику Zig. В конфигурации Cargo закреплены локальный реестр, sysroot Rust для целевой архитектуры, `+crt-static`, обёртки Zig для CC/CXX/AR и пути заголовков KCP. Подготовка сверяет хеш архива с исходным Cargo.lock, создаёт отдельный Git checkout и применяет оба патча только к нему и частной копии зависимости. [Среда исходной сборки](../../../spikes/014-merged-wss/evidence/merged-build.json)

```sh
python3 -B .planning/labs/04-quic/native/prepare.py --crate "$CRATE" --output "$WORK"
cargo +1.95.0 --config "$OFFLINE" build --manifest-path "$WORK/src/Cargo.toml" \
  --locked --offline --jobs 2 --release --target aarch64-unknown-linux-musl --target-dir "$WORK/target" \
  -p easytier --bin easytier-core --features mimalloc,amneziawg,quic-v2-lab > "$WORK/build.log" 2>&1
python3 -B .planning/labs/04-quic/native/record_build.py "$WORK" --cargo-config "$OFFLINE" \
  --zig "$ZIG" --output "$WORK/build.json"
```

Для серии используются CLI исходной сборки и `easytier-core` из `$WORK/target/aarch64-unknown-linux-musl/release/`. Параметры сопоставления — SHA-256 ELF, ревизия, изменённый Cargo.lock и хеши патчей. [Манифест сборки](build.json)

## Приём входящего соединения в EasyTier

В первом пилоте сервер получил по восемь клиентских Initial в каждой из трёх попыток QUICv2 и не отправил ответов. Общий UDP-приёмник EasyTier проверял два бита типа по формату v1 до чтения версии. Исправление передаёт Initial v2 в штатный Quinn Endpoint. Клиент и сервер используют `tunnel_endpoint_config()` для выбора версии. Клиент вызывает `connect_with` с прежним параметром проверки TLS, сервер создаёт контекст через `peer_server_config()`. [Первая сборка и пилот](attempt-01/README.md)

Следующая проверка компилирует чистую и исправленную функции извлечения DCID и подаёт им одинаковые входы. Она сопоставляет клиентские Initial с установленным фиксированным битом на обеих точках первого пилота и отдельно проверяет примеры RFC, v1, ETQ1, неизвестную версию и Version Negotiation. Все 24 захваченных Initial v2 дали ожидаемый DCID после исправления. [Результаты](interop/demux.json)

```sh
python3 -B .planning/labs/04-quic/native/interop/check_demux.py "$WORK" \
  --first-pilot .planning/labs/04-quic/measure/evidence/attempt-01/pilot --output "$WORK/demux.json"
```

На хосте также прошли все 10 существующих тестов группы `udp_layer_` при стандартном наборе фич `easytier-core`. Они проверяют маршрутизацию уже открытой QUIC-сессии, WireGuard, некорректные датаграммы и UDP-сессии EasyTier. [Вывод тестов](interop/udp-tests.txt)

```sh
cargo +1.95.0 --config "$OFFLINE" test --locked --offline --jobs 2 \
  --manifest-path "$WORK/src/Cargo.toml" --target-dir "$WORK/host-tests" -p easytier-core --lib udp_layer_
```

## Независимая совместимость

Соберите локальный стендовый peer из той же частной копии quinn-proto. Проба импортирует из подготовленного EasyTier выбор версии и транспортные параметры. Для независимого обмена обеим сторонам выдаётся временный лабораторный CA, с которым проверяется сертификат имени `dpi008.lab.test`. Переменная `AIO_PYTHON` указывает на Python с зафиксированным окружением aioquic 1.3.0 из GSD-008. [Окружение](../../../spikes/008-http3-quic-versions/README.md)

```sh
python3 -B .planning/labs/04-quic/native/interop/build.py "$WORK"
"$AIO_PYTHON" -B .planning/labs/04-quic/native/interop/run.py \
  --binary "$WORK/interop-target/debug/easytier-quinn-version-probe" --output "$WORK/interop.json"
```

Совпали все байты примеров RFC 9369 для клиентского и серверного Initial и тег Retry. Две прямые loopback-пары выполнили обязательный Retry, завершили TLS без ALPN и обменялись запросом и ответом. Quinn последовательно выступил клиентом и сервером. В каждом случае aioquic подтвердил QUICv2. Проверки полного EasyTier, Noise и полезной нагрузки через TUN относятся к самостоятельной двухузловой серии. [Результаты совместимости](interop/results.json)
