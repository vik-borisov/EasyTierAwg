---
last_mapped_commit: 1ffb8909053bfd9a7369bd4cafbd75e173f5a3fd
last_mapped_at: 2026-12-03
---
<!-- refreshed: 2026-12-03 -->
# Архитектура EasyTier

Дата анализа — 2026-12-03. Пути указаны от корня репозитория EasyTier.

## Устройство системы

EasyTier связывает узлы в одноранговую виртуальную сеть. Один процесс может обслуживать несколько сетевых экземпляров. Каждый экземпляр управляет своими соседями, маршрутами и пакетами. Пользователь управляет экземплярами через CLI, GUI, веб-сервер или API встраивания.

```text
easytier-cli ────── RPC ──────┐
GUI Vue ── Tauri ── RPC ─────┼─► управление экземплярами ──► CoreInstance
Web Vue ── REST ── easytier-web ── сеанс узла ──► управление экземплярами

Нативные CLI, GUI, FFI ──► easytier ──► easytier-core ──► easytier-proto
Go / JS ──► хост WebAssembly ──► сборка переносимого ядра

TUN ◄──► адаптер хоста ◄──► пакетная обработка / маршруты ◄──► туннель к соседу
```

Стрелки в строке с крейтами показывают направление зависимостей. В строке с TUN они показывают движение пакетов. Границы переносимого ядра описаны в `docs/core-architecture.md`, термины проекта — в `CONTEXT.md`.

## Компоненты и зависимости

| Компонент | Ответственность | Исходный код |
|---|---|---|
| Контракты | Protobuf определяет сообщения сети и управления. Во время сборки создаются типы RPC и дескрипторы для рефлексии. | `easytier-proto/proto/`, `easytier-proto/build/main.rs`, `easytier-proto/src/lib.rs` |
| Переносимое ядро | Хранит конфигурацию и состояние экземпляра, запускает соединения, вычисляет маршруты, обрабатывает пакеты и RPC. | `easytier-core/src/instance/`, `easytier-core/src/connectivity/`, `easytier-core/src/peers/`, `easytier-core/src/rpc/` |
| Возможности хоста | Traits задают операции DNS, сокетов, туннелей и вывода пакетов. Сборка ядра получает конкретные адаптеры при создании экземпляра. | `easytier-core/src/host/mod.rs`, `easytier-core/src/instance/mod.rs` |
| Нативная среда | Создаёт адаптеры, связывает ядро с Tokio, системными интерфейсами и TUN. Здесь же находятся нативные движки AmneziaWG, WireGuard и QUIC. | `easytier/src/instance/composition.rs`, `easytier/src/instance/virtual_nic.rs`, `easytier/src/tunnel/` |
| Управление | Один менеджер ведёт экземпляры процесса по UUID. Сервер управления публикует операции по RPC. Нативная обвязка предоставляет хранилище конфигураций и управление журналом. | `easytier-core/src/instance/manager.rs`, `easytier-core/src/management/`, `easytier/src/rpc_service/api.rs` |
| Графический клиент | Общие Vue-компоненты отображают конфигурацию и статус. В GUI адаптер вызывает команды Tauri, в веб-консоли запросы обслуживает сервер HTTP. | `easytier-web/frontend-lib/src/easytier-frontend-lib.ts`, `easytier-gui/src/modules/api.ts`, `easytier-web/src/restful/mod.rs` |
| Центральное управление | Отдельный процесс принимает сеансы управляемых узлов, хранит пользователей, устройства и конфигурации в SQLite и публикует REST API. | `easytier-web/src/main.rs`, `easytier-web/src/client_manager/`, `easytier-web/src/db/` |

## Запуск экземпляра из CLI

1. Двоичный файл `easytier-core` объявлен в `easytier/Cargo.toml`. Его точка входа `easytier/src/easytier-core.rs:35` передаёт управление в `core::main`. Отдельный библиотечный крейт с такой же строкой имени расположен в `easytier-core/`.
2. Функция `run_main` создаёт нативный менеджер. В `run_with_manager` CLI загружает настройки из файла или аргументов и передаёт конфигурацию и права доступа к файлу в `run_network_instance`. См. `easytier/src/core.rs:1342`, `easytier/src/core.rs:1484`.
3. Менеджер вызывает фабрику. Она связывает конфигурацию с возможностями хоста, создаёт нативный контекст и передаёт адаптеры в `CoreInstance::from_toml`. См. `easytier/src/instance/factory.rs`, `easytier/src/instance/composition.rs:51`.
4. Менеджер регистрирует UUID и запускает `instance.start()` как задачу Tokio. UUID доступен вызывающему коду до завершения старта. Экземпляр запускает слушатели, вывод пакетов, менеджер соседей, соединители и включённые конфигурацией службы. См. `easytier-core/src/instance/manager.rs:373`, `easytier-core/src/instance/lifecycle.rs:106`.

## Путь IP-пакета

1. В нативном режиме задача читает TUN, оборачивает пакет как `HostPacket` и передаёт его в `CorePacketPlane::send_ip_packet`. См. `easytier/src/instance/virtual_nic.rs:1254`.
2. Ядро разбирает заголовок IPv4/IPv6, извлекает адрес назначения и передаёт пакет в `PeerManagerCore::send_msg_by_ip`. За проверку заголовка отвечает `easytier-core/src/instance/packet_io.rs:16`, за передачу — `easytier-core/src/instance/packet_plane.rs:45`.
3. Выбор пути к адресу и отправку соседу выполняет `easytier-core/src/peers/peer_manager.rs`. Реализация OSPF и вычисление маршрутов расположены в `easytier-core/src/peers/route/`. Выбор и поддержание соединений относятся к `easytier-core/src/connectivity/`.
4. На принимающей стороне обработчики разделяют локальные пакеты для виртуального интерфейса и пакеты peer RPC. IP-пакеты передаются в канал хоста, который потребляет `PacketEgressHost`. См. `easytier-core/src/peers/peer_manager.rs:698`, `easytier-core/src/instance/packet_io.rs:67`.

## Пути управления и встраивания

- **CLI управления.** Команды выбора экземпляра, чтения маршрутов и изменения конфигурации начинаются в `easytier/src/easytier-cli.rs`. На стороне процесса `ApiRpcServer` соединяет слушатель RPC с нативным менеджером. См. `easytier/src/rpc_service/api.rs`.
- **GUI.** Например, запуск сети проходит через `GUIRemoteClient`, `invoke('run_network_instance')` и команду Rust, которая передаёт запрос клиентскому менеджеру GUI. Режим работы определяет, будет ли соединение с менеджером локальным или удалённым. См. `easytier-gui/src/modules/api.ts`, `easytier-gui/src/composables/backend.ts:64`, `easytier-gui/src-tauri/src/lib.rs:139`, `easytier-gui/src-tauri/src/lib.rs:575`.
- **Веб-консоль.** Веб-клиент узла подключается к серверу конфигураций. Сервер связывает сеанс с устройством и сверяет требуемую конфигурацию с работающим экземпляром. Браузер взаимодействует с REST API этого сервера. См. `easytier/src/web_client/mod.rs`, `easytier-web/src/client_manager/mod.rs`, `easytier-web/src/client_manager/runtime_reconcile.rs`, `easytier-web/src/restful/network.rs`.
- **Нативное встраивание.** C API держит нативный менеджер и runtime в общем для процесса `FfiContext`. JNI и iOS используют крейт FFI. Мобильный GUI также использует платформенный плагин для системного VPN. См. `easytier-contrib/easytier-ffi/src/state.rs`, `easytier-contrib/easytier-android-jni/Cargo.toml`, `easytier-contrib/easytier-ios/Cargo.toml`, `tauri-plugin-vpnservice/src/lib.rs`.
- **Встраивание WebAssembly.** Go SDK компилирует встроенный модуль через wazero. JS runtime принимает модуль и адаптер хоста, а браузер и Cloudflare предоставляют свои точки входа. См. `easytier-core/src/wasi/`, `easytier-go/internal/engine/compile.go`, `easytier-js/runtime/src/adapter.ts`, `easytier-js/browser/src/create.ts`, `easytier-js/cloudflare/src/index.ts`.

## Состояние, ошибки и ограничения

- **Состояние и сохранение.** Менеджер хранит реестр живых экземпляров процесса, а экземпляр читает согласованный снимок настроек из `CoreRuntimeConfigStore`. Для сохранения локального TOML нативный хост реализует `ConfigFileStorage`. На веб-сервере желаемая конфигурация и её ревизия хранятся в SQLite. См. `easytier-core/src/config/runtime.rs`, `easytier/src/instance/config_storage.rs`, `easytier-web/src/db/mod.rs`.
- **Параллельность и ошибки старта.** CLI поддерживает общий runtime и выбор runtime для экземпляров. Операции жизненного цикла защищены асинхронной блокировкой. Ошибка старта сохраняется в экземпляре, запускает отмену, остановку компонентов и переход в состояние `Stopped`. См. `easytier/src/instance/factory.rs`, `easytier-core/src/instance/lifecycle.rs:254`.
- **Возможности сборки.** Переносимая логика обращается к внешней среде через интерфейсы хоста. Выбор адаптеров зависит от Cargo features и возможностей runtime. Например, нативная сборка экземпляра проверяет совместимость AmneziaWG с выбранным runtime. См. `easytier-core/src/host/mod.rs`, `easytier-core/src/instance/build_capabilities.rs`, `easytier/src/instance/composition.rs:58`.
- **Контроль доступа и диагностика.** Правила для пакетов находятся в `easytier-core/src/peers/acl/`. Веб-консоль применяет проверку сессии в HTTP-маршрутизаторе. При выводе конфигурации CLI использует представление с сокрытием чувствительных полей. См. `easytier-web/src/restful/mod.rs`, `easytier/src/core.rs:1482`.
