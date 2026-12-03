---
spike: "007"
idea: dpi-transport-resilience
name: awg-linux-interop
type: standard
validates: "Даны закреплённые версии Go и WireSock на Linux TUN с MTU 1280. Когда узлы обмениваются трафиком при обычном профиле и QUIC-имитации, стенд проверяет целостность доставки, оба вида смены ключей и границу между AWG и overlay EasyTier."
verdict: VALIDATED
related: ["005"]
tags: [dpi, awg, linux, interop]
---

# Spike 007 — AWG на Linux TUN

## What This Validates

Неизменённый Linux-демон amneziawg-go и версия WireSock BoringTun из EasyTier обмениваются IP-пакетами через системные TUN. Отдельно проверяются автоматическая смена сеансового ключа с прежними статическими ключами и настройка двух существующих процессов на новый статический ключ Go. Обычный профиль и фиксированная QUIC-имитация проверяются отдельно. Два запуска с самим EasyTier проверяют границу между AWG-рукопожатием и допуском в overlay.

## How to Run

В опыте участвуют четыре бинарника Linux ARM64.

| Бинарник | Исходники | SHA-256 |
| --- | --- | --- |
| `amneziawg-go` | `08fe3d33bbb116be09a6183d02609311b8b0c9e8`, Go 1.25.0 | `d95ca63e16ffeb3fdcfa54f58da7189230a377d5acc6469779334f4937262704` |
| `wiresock-device` | WireSock `ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d`, Rust 1.95.0 и Zig 0.14.1 | `547f8238323afa99c231673f9314252e9b7cf9fed271f0f3021942f5e8646d43` |
| `easytier-core` | `dd29164cd92f31c0fdf62c3040a2c27459397327`, официальный Linux ARM64 MUSL | `6835afa6dedce505f1ea65ff30c1db8e8b32a57419355e48b80710fe7f917434` |
| `easytier-cli` | тот же GitHub Actions артефакт | `83af61a5b456ab5f6479da499e5b266d5f48eb0903ab0b2f2d764573c9bf59f5` |

Go-бинарник собран в исходном модуле с `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOPROXY=off go build -mod=readonly -buildvcs=true -trimpath`. `go version -m` подтвердил ревизию и чистые исходники.

`wiresock_device.rs` запускает `DeviceHandle` той же ревизии Rust-библиотеки, которую использует EasyTier. Утилита сборки проверяет рабочую копию, создаёт временный манифест с зависимостью `boringtun` и feature `device`, копирует закреплённый lock-файл и вызывает `cargo build --offline --locked --release --target aarch64-unknown-linux-musl`. Повторная офлайн-сборка из чистой копии подтвердила рецепт. Для кросс-сборки задайте ARM64 MUSL линкер и sysroot в окружении Cargo. SHA-256 lock-файла `f7bd7ff3aff2ba8d7e8180b00c47cd857f2a2849e10c4c4e9cefd89d04070327`. [Рецепт сборки](build_wiresock.py) · [Cargo.lock](../../../../../.planning/spikes/007-awg-linux-interop/wiresock_device.Cargo.lock) · [GitHub Actions артефакт EasyTier](https://github.com/vik-borisov/EasyTierAwg/actions/runs/46696846955/artifacts/15516314735)

```sh
python3 build_wiresock.py --source /path/to/pinned/wiresock-boringtun \
  --output /path/to/wiresock-device
```

Запускайте из каталога этого spike. Лаунчер передаёт четыре файла через временный ISO и стартует Ubuntu ARM64 VM в режиме snapshot без сетевого адаптера.

```sh
python3 ../001-dpi-baseline/run_vm.py \
  --base /path/to/ubuntu-arm64.qcow2 --lab-dir "$PWD" \
  --core /path/to/wiresock-device --cli /path/to/amneziawg-go \
  --edge-bin /path/to/easytier-core --ech-bin /path/to/easytier-cli \
  --trials 1 --workers 1 --guest-timeout 200 --host-timeout 420 \
  --output /path/to/new-awg007-run
python3 verify_evidence.py /path/to/new-awg007-run/evidence
```

Для пересобранных бинарников передайте верификатору `--expected-artifacts` с JSON-объектом из четырёх проверенных SHA-256. Ключи объекта `core`, `cli`, `easytier_core` и `easytier_cli` соответствуют Rust-обвязке, Go-демону и двум бинарникам EasyTier.

## Results

Изолированная Ubuntu ARM64 на Linux `6.8.0-147-generic` завершила все восемь сценариев. Внешний IPv4-интерфейс `veth` и оба системных TUN в паре WireSock и Go работали с MTU 1280. Для каждого успешного обмена верификатор восстановил тестовую нагрузку и сверил SHA-256 всех 256 КиБ в каждую сторону.

| Сценарий | Наблюдение |
| --- | --- |
| WireSock ↔ штатный Go, согласованные H/S, `Jc=0` | Двусторонняя передача прошла с защитой заголовков и без неё. В защищённом сценарии прошли все четыре пробы с полным внутренним IP-пакетом 1280 байт и запретом внутренней фрагментации. Проверили IPv4 и IPv6 в обе стороны поверх внешнего IPv4. |
| Автоматическая смена сеансового ключа | После возобновления трафика с таймером 2 с метка завершённого рукопожатия Go продвинулась. Статические ключи, настройки и PID обоих демонов сохранились. Следующий обмен прошёл с совпадающими SHA-256. |
| Замена статического ключа Go | После изменения ключа Go проба со старым ожидаемым ключом не прошла. Обновление ключа на стороне Rust создало новое рукопожатие и восстановило передачу с совпадающими SHA-256. PID обоих демонов сохранились. |
| WireSock с фиксированной QUIC-имитацией ↔ штатный Go | Полная двусторонняя передача прошла во всех четырёх комбинациях. В свежих парах независимо первым отправлял Rust или Go, с защитой заголовков и без неё. Первая проба прошла в каждой комбинации. |
| Фактический EasyTier ↔ штатный Go | С обычным профилем и фиксированной имитацией Go записал завершённое AWG-рукопожатие. В обоих сценариях CLI EasyTier показал 0 overlay-соединений, выполнено 0 из 2 проб доставки. При настройке 1280 фактический MTU TUN EasyTier составил 1252. |

При старте EasyTier с имитацией обе внешние точки захвата увидели QUICv1 Initial на 1200 байт и ноль ответных длинных заголовков с совпадающим CID. Согласованные H/S позволяют Go обработать AWG-обмен после первой датаграммы, а внутренний формат кадров EasyTier требует другой узел EasyTier. PCAP содержит до 64 начальных кадров на сторону. Пробы у границы MTU проверяют доставку на уровне внутреннего IP. [Формат кадров EasyTier](../../../../../easytier/src/tunnel/amneziawg/framing.rs)

[Архив результатов, манифеста и PCAP](../../../../../.planning/spikes/007-awg-linux-interop/evidence/linux-arm64.tar.gz) · [Независимая проверка](../../../../../.planning/spikes/007-awg-linux-interop/evidence/linux-arm64-verification.json). SHA-256 архива `51683b59e2f822c066fc23ddd7cd5f83fafe13dcb847ab659260fa5b30e8ffac`.
