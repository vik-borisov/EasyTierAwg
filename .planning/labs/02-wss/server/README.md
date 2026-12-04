# Приём ECH внутри WSS-сервера EasyTier

Стендовый патч применяется к `f3aae41ab55964847e90047597aa58452755aed6`. При передаче соединения слушателю `wss://` сервер использует сертификат и ключ из `[transport_tls].certificate` и `private_key`. TLS завершается в процессе EasyTier. BoringSSL возвращает результат ECH и имя из принятого ClientHello. Затем тот же сокет проходит существующий WebSocket Upgrade и обычный допуск peer.

| Параметр слушателя | Значение |
|---|---|
| Cargo feature | `wss-ech-server-lab` |
| `EASYTIER_WSS_ECH_SERVER_CONFIG` | Файл с одним двоичным ECHConfig, без внешнего контейнера ECHConfigList |
| `EASYTIER_WSS_ECH_SERVER_KEY` | Файл с 32 байтами закрытого ключа X25519 для данного конфига |

Если оба пути отсутствуют, действует исходная конфигурация WSS. Один путь, недоступные файлы или несовместимая сборка дают ошибку при попытке соединения. Заданный ECH-режим допускает к Upgrade только завершённый TLS 1.3, для которого библиотека сообщила `ech_accepted()`. В журнале EasyTier после TLS появляется `wss_ech=accepted role=server local_addr=… peer_addr=… inner_name=…`.

## Применение

В отдельном экспорте указанной ревизии выполните команды ниже. `LAB` указывает на этот каталог в исследовательском checkout.

```bash
git apply --check "$LAB/integration.patch"
git apply "$LAB/integration.patch"
cp "$LAB/wss_ech_server.rs" easytier/src/tunnel/wss_ech_server.rs
```

Фиксация `boring`, `boring-sys` и `tokio-boring` — 5.6.1. Исходная ревизия `cloudflare/boring` в архивах Cargo — `bc01bd8249003637bbe5d7745fcb8502467f3a0b`. Публичный конструктор ключа в этой версии носит историческое название `HpkeKey::dhkem_p256_sha256` и внутри вызывает `EVP_hpke_x25519_hkdf_sha256`. Загрузку ECHConfig и сверку открытого ключа выполняет `SSL_ECH_KEYS_add`. [Репозиторий Rust-биндингов](https://github.com/cloudflare/boring) · [API сервера BoringSSL](https://boringssl.googlesource.com/boringssl/+/HEAD/include/openssl/ssl.h)

## Кросс-сборка macOS ARM64 → Linux ARM64 musl

Использованы Cargo/Rust 1.95.0 и Zig 0.14.1 из сборки GSD-014, CMake 4.5.1 и libclang из Xcode Command Line Tools. `prepare_registry.py` добавляет семь закреплённых архивов в частную копию локального реестра. Для каждого сверяются SHA-256 архива и запись официального индекса crates.io. В Cargo-конфиге GSD-014 замените путь `local-registry` на эту копию, сохранив параметры целевого линкера и sysroot.

```bash
cp -R "$BASE_REGISTRY" "$REGISTRY"
python3 "$LAB/prepare_registry.py" "$REGISTRY"
mkdir -p "$TOOLS"
install -m 755 "$LAB/zig_driver.py" "$TOOLS/zig-cc"
install -m 755 "$LAB/zig_driver.py" "$TOOLS/zig-cxx"
export CC_aarch64_unknown_linux_musl="$TOOLS/zig-cc"
export CXX_aarch64_unknown_linux_musl="$TOOLS/zig-cxx"
export WSS_LAB_ZIG="$ZIG_DIR/zig"
export LIBCLANG_PATH=/Library/Developer/CommandLineTools/usr/lib
export BORING_BSSL_RUST_CPPLIB=c++
headers="$ZIG_DIR/lib/libc/include"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_musl="-isystem $headers/aarch64-linux-musl -isystem $headers/generic-musl -isystem $headers/any-linux-any"
```

Для первого прохода запустите `cargo check` для `easytier` с указанным Cargo-конфигом, `--offline --release --target aarch64-unknown-linux-musl --features mimalloc,amneziawg,wss-ech-server-lab`. Выходной каталог сборщика `boring-sys` содержит `out/build/CMakeFiles` и `out/boringssl/include`. На этой машине CMake выбрал системный Apple ar, который создал архивы по 96 байт. `package_arm64.py` берёт точные списки входных объектов из двух рецептов CMake, проверяет архитектуру каждого файла, собирает архивы через Zig ar и сверяет число записей. Заголовки берутся из того же каталога исходников после штатного build script.

```bash
python3 "$LAB/package_arm64.py" "$BORING_OUT" "$SDK" "$WSS_LAB_ZIG"
export BORING_BSSL_PATH="$SDK"
export BORING_BSSL_INCLUDE_PATH="$SDK/include"
```

Для сборки двухстороннего кандидата примените также соседний клиентский патч и соберите прежние `easytier-core` и `easytier-cli`, добавив фичи `wss-ech-lab,wss-ech-server-lab`. Все пути к инструментам, конфигу Cargo и SDK должны быть абсолютными. `CMAKE` может указывать на установленный CMake, если он находится вне PATH.

## Проверки модуля

На macOS ARM64 клиент Go 1.24.13 с доверенным тестовым сертификатом и конфигурацией из тестов `boring` получил полезную нагрузку. Обе стороны сообщили о принятии ECH. При обычном TLS сервер остановился до передачи полезной нагрузки. При чужом доверенном корне клиент сообщил `x509: certificate signed by unknown authority`. Фикстура с опубликованным тестовым ключом использовалась только в этой проверке на loopback.

Тот же серверный модуль слинкован в статический ELF Linux AArch64. SHA-256 тестового исполняемого файла — `33c0c5df82fd15a90a451a6639207f7096e4fea92738b852fb0469b7a27eac65`. В SDK 369 объектов в `libcrypto.a` (SHA-256 `496be9baaefa66a9ecc78c6993699b0ba2cb66162481537096af2d9a000f02eb`) и 38 объектов в `libssl.a` (SHA-256 `f61f855ca7d66b7f5c7e0ee23b94a7bbe98dccd082c2435bda62cf2e42746b2f`). Для выводов о доставке через EasyTier используются отдельные серии с двумя полноценными peer в Linux-стенде.
