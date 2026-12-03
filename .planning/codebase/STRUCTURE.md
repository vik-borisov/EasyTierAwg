---
last_mapped_commit: 1ffb8909053bfd9a7369bd4cafbd75e173f5a3fd
last_mapped_at: 2026-12-03
---
<!-- refreshed: 2026-12-03 -->
# Структура репозитория EasyTier

Дата анализа — 2026-12-03. Все пути отсчитываются от каталога с корневым `Cargo.toml`.

## Каталоги верхнего уровня

```text
EasyTier/
├── easytier-core/           Переносимое ядро и интерфейсы хоста
├── easytier/                Нативные адаптеры, демон и CLI управления
├── easytier-proto/          Protobuf-схемы и сборка типов Rust/RPC
├── easytier-gui/            Vue-приложение и оболочка Tauri
├── tauri-plugin-vpnservice/ Плагин мобильного системного VPN
├── easytier-web/            Сервер управления, веб-консоль, общая Vue-библиотека
├── easytier-go/             Go SDK, хост WASI и встроенный модуль ядра
├── easytier-js/             JS runtime и адаптеры для браузера и Cloudflare
├── easytier-contrib/        Нативные привязки и дополнительные приложения
├── docs/                    Архитектурные описания и протоколы проверок
├── script/                  Установка, сборка WASI, сценарии проверок
├── .github/                 CI и публикация артефактов
└── .planning/               Материалы планирования проекта
```

Членство в Rust workspace определяет `Cargo.toml`. По умолчанию Cargo выбирает `easytier` и `easytier-web`. Общий pnpm workspace охватывает GUI, мобильный плагин и три веб-пакета. У JS SDK собственный pnpm workspace, у Go SDK собственный Go-модуль. См. `pnpm-workspace.yaml`, `easytier-js/pnpm-workspace.yaml`, `easytier-go/go.mod`.

## Точки входа

| Если работа касается… | Начать здесь |
|---|---|
| Запуска узла, флага CLI, загрузки TOML | `easytier/src/easytier-core.rs` → `easytier/src/core.rs`. Имена и пути бинарников задаёт `easytier/Cargo.toml`. |
| Клиента управления узлом | `easytier/src/easytier-cli.rs` определяет команды, выбор экземпляра и представление вывода. |
| Жизненного цикла сети | `easytier-core/src/instance/manager.rs` ведёт реестр, `easytier-core/src/instance/lifecycle.rs` запускает и останавливает компоненты экземпляра. |
| Запуска GUI | `easytier-gui/src/main.ts` и `easytier-gui/src/App.vue` для интерфейса. `easytier-gui/src-tauri/src/main.rs` выбирает режим, `easytier-gui/src-tauri/src/lib.rs` регистрирует нативные команды. |
| Централизованного управления | `easytier-web/src/main.rs` собирает сервер, `easytier-web/frontend/src/main.ts` задаёт маршруты веб-консоли. У автономного генератора конфигурации свой вход `easytier-web/config-generator/src/main.ts`. |
| Встраивания | `easytier-contrib/easytier-ffi/src/lib.rs` для C ABI, `easytier-go/host.go` для Go, `easytier-js/browser/src/index.ts` и `easytier-js/cloudflare/src/index.ts` для JS. |

## Где размещать изменения

| Изменение | Владелец реализации | Связанные места |
|---|---|---|
| Правила маршрутизации, выбор соседей, ACL | `easytier-core/src/peers/`. Расчёт путей — в `easytier-core/src/peers/route/`, применение ACL — в `easytier-core/src/peers/acl/`. | `easytier-core/src/instance/packet_plane.rs` — вход IP-пакета. Сценарий с несколькими нативными узлами есть в `easytier/src/tests/three_node.rs`. |
| Поиск соседа и автоматический выбор соединения | `easytier-core/src/connectivity/`. Группы ручных соединителей, история и обнаружение соседей лежат в `easytier-core/src/connectivity/manual/`. | `easytier-core/src/listener/` для входящих соединений, `easytier-core/src/tunnel/` для общих типов туннелей. |
| Нативный движок транспорта или системная настройка интерфейса | `easytier/src/tunnel/`, `easytier/src/socket/` или `easytier/src/instance/virtual_nic.rs` в зависимости от ресурса. | Подключение адаптера — в `easytier/src/instance/composition.rs`. Интерфейсы, общие для разных хостов, — в `easytier-core/src/host/`. |
| Параметр конфигурации | TOML, нормализованные настройки и снимки запущенной сети — в `easytier-core/src/config/`. Входные модели API определены в `easytier-proto/proto/api_config.proto`. | Флаг CLI — в `easytier/src/core.rs`, форма общей конфигурации — в `easytier-web/frontend-lib/src/components/Config.vue`. |
| RPC управления или новый тип сообщения | Определение в `easytier-proto/proto/`. Для операций уровня экземпляра см. `easytier-proto/proto/api_instance.proto`, для управления процессом — `easytier-proto/proto/api_manage.proto`. | Реализация на сервере — в `easytier-core/src/management/` и `easytier-core/src/instance/`. Нативная сборка сервера — в `easytier/src/rpc_service/api.rs`. |
| REST API, сохранение конфигурации устройств | `easytier-web/src/restful/` содержит обработчики, `easytier-web/src/db/` — хранение, `easytier-web/src/migrator/` — зарегистрированные миграции. | `easytier-web/src/client_manager/` для сеансов узлов и применения ревизий, `easytier-web/src/central_network/` для модели и компиляции централизованной сети. |
| Общая форма, представление статуса, клиентский тип | `easytier-web/frontend-lib/src/components/` и `easytier-web/frontend-lib/src/modules/`. Публичные экспорты — в `easytier-web/frontend-lib/src/easytier-frontend-lib.ts`. | Страницы веб-консоли — в `easytier-web/frontend/src/`. Элементы, специфичные для GUI, — в `easytier-gui/src/components/` и `easytier-gui/src/composables/`. |
| Мобильный VPN | Мост Tauri — в `tauri-plugin-vpnservice/src/`, реализация Android — в `tauri-plugin-vpnservice/android/src/main/java/`. | Передача TUN из GUI — в `easytier-gui/src-tauri/src/android_tun.rs`. Системная служба и правила по приложениям — в `tauri-plugin-vpnservice/android/src/main/java/TauriVpnService.kt` и `tauri-plugin-vpnservice/android/src/main/java/VpnAppPolicy.kt`. |
| Новая операция SDK | Общая реализация встраиваемого ядра — в `easytier-core/src/wasi/`. Для Go экспорт находится в корне `easytier-go/`, внутренние вызовы — в `easytier-go/internal/coreabi/` и `easytier-go/internal/engine/`. | Общий адаптер JS лежит в `easytier-js/runtime/src/`. Платформенное поведение — в `easytier-js/browser/src/` и `easytier-js/cloudflare/src/`. |
| Платформенный нативный API | `easytier-contrib/easytier-ffi/`, `easytier-contrib/easytier-android-jni/`, `easytier-contrib/easytier-ios/`, `easytier-contrib/easytier-ohrs/`. | Общие операции нативного встраивания — в `easytier-contrib/easytier-ffi/src/instance_api.rs`, `easytier-contrib/easytier-ffi/src/json_rpc.rs` и `easytier-contrib/easytier-ffi/src/data_plane/`. |

## Тесты, исходники и генерируемые файлы

- **Rust.** Модульные тесты соседствуют с реализацией, например `easytier-core/src/instance/tests.rs`. Интеграционные точки входа лежат в `easytier-core/tests/` и `easytier/tests/`. Пример проверки взаимодействия с независимой реализацией — `easytier/tests/amneziawg_interop.rs` и `easytier/tests/fixtures/amneziawg_interop/main.go`.
- **Клиенты.** У Go файлы с суффиксом `_test.go` лежат рядом с кодом и в `easytier-go/tests/`. Для GUI пример парных файлов — `easytier-gui/src/composables/mobile_vpn.ts` и `easytier-gui/src/composables/mobile_vpn.test.ts`. Веб-консоль и общая библиотека ведут каталоги `easytier-web/frontend/tests/` и `easytier-web/frontend-lib/tests/`.
- **Имена модулей.** Rust использует имена файлов в snake_case и `mod.rs` для группировки, например `easytier-core/src/peers/route/graph_algo.rs` и `easytier-core/src/peers/route/mod.rs`. У Vue компоненты обычно в PascalCase, например `easytier-web/frontend-lib/src/components/RemoteManagement.vue`.
- **Protobuf.** Исходные схемы отслеживаются в `easytier-proto/proto/`. Сборщик `easytier-proto/build/main.rs` записывает сгенерированные файлы Rust и дескрипторы в Cargo `OUT_DIR`. У Go своя отслеживаемая копия сгенерированных типов в `easytier-go/proto/` и сценарий `easytier-go/script/generate-proto.sh`.
- **WebAssembly для Go.** Артефакт `easytier-go/internal/artifact/easytier_core.wasm` включён в Git. Сценарий сборки — `script/build-wasi-core.sh`, утилита обновления — `easytier-go/cmd/update-wasm/main.go`.
- **Ориентиры.** Авторское описание зависимостей между слоями — `docs/core-architecture.md`. Словарь проекта — `CONTEXT.md`. Рабочие процессы CI находятся в `.github/workflows/`.
