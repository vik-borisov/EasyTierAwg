---
last_mapped_commit: 1ffb8909053bfd9a7369bd4cafbd75e173f5a3fd
last_mapped_at: 2026-12-03
---
# Технологический стек EasyTier

Дата анализа — 2026-12-03. Пути отсчитаны от корня Git-репозитория EasyTier. Версии библиотек ниже взяты из манифестов. Разрешённые версии для конкретной сборки фиксируют lock-файлы.

## Языки и компоненты

| Компонент | Язык и технологии | Где смотреть |
|---|---|---|
| Переносимое ядро и протокол | Rust 2024. Крейт `easytier-core` содержит независимую от ОС логику. `easytier-proto` собирает типы сообщений и RPC из Protobuf. Оба крейта имеют версию 2.7.1. | `easytier-core/Cargo.toml`, `easytier-proto/Cargo.toml`, `easytier-proto/build/main.rs` |
| Нативный узел и CLI | Крейт `easytier` 2.7.1 собирает исполняемые файлы `easytier-core` и `easytier-cli`, связывает ядро с сокетами и сетевыми интерфейсами ОС. Минимальный нативный узел собирается отдельным пакетом. | `easytier/Cargo.toml`, `easytier/src/easytier-core.rs`, `easytier/src/easytier-cli.rs`, `easytier-contrib/easytier-mini/Cargo.toml` |
| Сервер управления | `easytier-web` 2.7.1, Rust, Tokio, Axum и SQLite. Фронтенд можно встроить Cargo-фичей `embed` или развернуть отдельно. | `easytier-web/Cargo.toml`, `easytier-web/src/main.rs`, `easytier-web/frontend/package.json` |
| GUI, веб-интерфейс и генератор конфигураций | Vue 3.5, TypeScript 5.6, Vite 5.4 и PrimeVue 4. Общие компоненты собраны в `easytier-frontend-lib`. GUI использует Tauri 2 и Pinia, генератор вызывает сборку Rust-ядра через wasm-pack. | `easytier-gui/package.json`, `easytier-gui/src-tauri/Cargo.toml`, `easytier-web/frontend-lib/package.json`, `easytier-web/config-generator/package.json` |
| SDK для Go и JavaScript | Go загружает встроенный модуль WASI через форк wazero. TypeScript-пакеты 0.1.0 предоставляют общий рантайм, клиент для браузера и ретранслятор для Cloudflare. Пакеты SDK указывают TypeScript 5.9.3. | `easytier-go/go.mod`, `easytier-go/README.md`, `easytier-js/runtime/package.json`, `easytier-js/browser/package.json`, `easytier-js/cloudflare/package.json` |
| Мобильные и внешние приложения | C ABI для других языков, Rust/JNI и Kotlin для Android, статическая библиотека с C-заголовком для iOS, библиотека Rust и ArkTS-интерфейс для HarmonyOS. | `easytier-contrib/easytier-ffi/src/lib.rs`, `easytier-contrib/easytier-android-jni/kotlin/com/easytier/jni/EasyTierJNI.kt`, `easytier-contrib/easytier-ios/easytier-ios.h`, `easytier-contrib/easytier-ohrs/package/index.ets` |
| Монитор доступности | Отдельный сервер на Rust/Axum с SQLite. У его интерфейса собственный набор зависимостей — Vue 3, Element Plus 2 и Vite 7. | `easytier-contrib/easytier-uptime/Cargo.toml`, `easytier-contrib/easytier-uptime/frontend/package.json` |

## Среда выполнения и управление пакетами

- **Cargo.** Корневой workspace задаёт resolver 2, 11 пакетов и два пакета по умолчанию — `easytier` и `easytier-web`. Минимальная версия Rust и канал toolchain — 1.95. Профиль `release` использует LTO и `panic = "abort"`, профиль `mini` оптимизирует размер. См. `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`.
- **Node.js и pnpm.** Общая подготовка GUI и веб-приложений в CI устанавливает Node.js 22 и pnpm 10. У самого GUI в поле `packageManager` указан pnpm 9.12.1. Корневой workspace включает пять каталогов. SDK JavaScript имеет отдельные `easytier-js/pnpm-workspace.yaml` и `easytier-js/pnpm-lock.yaml`. Для интерфейса монитора доступности есть `easytier-contrib/easytier-uptime/frontend/package-lock.json`. См. `.github/actions/prepare-pnpm/action.yml`, `easytier-gui/package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`.
- **Go.** Модуль SDK декларирует Go 1.20. CI тестирует его и отдельный модуль примера TUN с Go 1.25.x. У каждого есть собственный `go.sum`. См. `easytier-go/go.mod`, `easytier-go/examples/tun/go.mod`, `.github/workflows/go.yml`.
- **WebAssembly.** SDK для Go и JavaScript используют ядро WASI с целью `wasm32-wasip1`. Для генератора конфигурации фронтенда CI отдельно устанавливает `wasm32-unknown-unknown` и wasm-pack. См. `easytier-go/README.md`, `.github/workflows/js.yml`, `.github/actions/prepare-pnpm/action.yml`, `easytier-web/config-generator/package.json`.

## Ключевые библиотеки и сборочные фичи

- **Асинхронный ввод-вывод и сеть.** Tokio 1.53 и семейство `bytes` обслуживают сетевой ввод-вывод. smoltcp 0.14 реализует пользовательский сетевой стек, `tun-easytier` подключает виртуальный интерфейс ОС. Quinn 0.11 нужен для QUIC, форк `tokio-websockets` — для WS/WSS, rustls 0.23 — для TLS. Состав конкретного бинарного файла задают фичи. См. `Cargo.toml`, `easytier/Cargo.toml`, `easytier-core/Cargo.toml`.
- **WireGuard и AmneziaWG.** Фича `wireguard` использует `boringtun-easytier` 0.6.1 и включает VPN-портал. Отдельная фича `amneziawg` подтягивает Git-ревизию `wiresock-boringtun`. Её добавляют явно к сборкам core, GUI и Android в CI. У крейта iOS она входит в собственный набор фич по умолчанию. См. `easytier/Cargo.toml`, `easytier-contrib/easytier-ios/Cargo.toml`, `.github/workflows/core.yml`, `.github/workflows/gui.yml`, `.github/workflows/mobile.yml`.
- **RPC и конфигурация.** Rust использует Prost и prost-build 0.14, JSON-представления — pbjson 0.9. Общая фронтенд-библиотека генерирует TypeScript-типы с `@protobuf-ts` 2.11.1. TOML-схема и её представление для работающего экземпляра находятся в ядре. См. `easytier-proto/Cargo.toml`, `easytier-web/frontend-lib/package.json`, `easytier-core/src/config/mod.rs`.
- **Веб-сервер и данные.** Axum 0.8 маршрутизирует HTTP-запросы, SeaORM 1.1 работает с моделями и миграциями, SQLx 0.8 с SQLite обслуживает в том числе хранилище сессий. См. `Cargo.toml`, `easytier-web/Cargo.toml`, `easytier-web/src/db/mod.rs`, `easytier-web/src/restful/mod.rs`.

## Настройка, инструменты и целевые платформы

- Параметры экземпляра задают CLI и TOML. Переменные окружения и CLI сервера управления определены в `easytier-web/src/main.rs`. Настройки упаковки GUI лежат в `easytier-gui/src-tauri/tauri.conf.json`. Точка входа узла — `easytier/src/easytier-core.rs`.
- Для сборок Rust CI проверяет protoc 35.1. Linux-сборка GUI дополнительно требует GTK 3 и WebKitGTK 4.1. Для Android задействованы Gradle и нативный toolchain, для HarmonyOS — SDK и ohrs. В репозитории есть отдельное Nix-окружение. См. `.github/actions/prepare-build/action.yml`, `easytier-gui/src-tauri/gen/android/app/build.gradle.kts`, `.github/workflows/mobile.yml`, `.github/workflows/ohos.yml`, `flake.nix`.
- Проверки используют Cargo и Tokio для Rust, Criterion для бенчмарка пакетов и `go test` для SDK. Общий интерфейс и GUI используют Vitest 2, JS SDK — Vitest 3.2.7. Браузерные проверки панели используют Node Test Runner и Playwright 1.61.0. См. `easytier/Cargo.toml`, `easytier-web/frontend/package.json`, `easytier-web/frontend-lib/package.json`, `easytier-js/browser/package.json`, `.github/workflows/go.yml`.
- Матрицы сборки для Linux, Windows и macOS, Android APK и HarmonyOS HAR описаны в `.github/workflows/core.yml`, `.github/workflows/gui.yml`, `.github/workflows/mobile.yml` и `.github/workflows/ohos.yml`. Для встраивания в iOS используется библиотечная цель из `easytier-contrib/easytier-ios/Cargo.toml`.
