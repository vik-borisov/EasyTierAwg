---
last_mapped_commit: 1ffb8909053bfd9a7369bd4cafbd75e173f5a3fd
last_mapped_at: 2026-12-03
---
# Соглашения разработки

**Дата анализа** — 2026-12-03. Пути указаны от корня репозитория.

## Имена и границы модулей

| Область | Как оформлять изменение | Пример в коде |
| --- | --- | --- |
| Rust | Имена модулей, функций и переменных пишите в `snake_case`, типов и вариантов перечислений — в `UpperCamelCase`, констант — в `SCREAMING_SNAKE_CASE`. | `easytier/src/lib.rs` содержит `ShellType`, `to_shell` и `VERSION`. |
| TypeScript в GUI | Для интерфейсов используйте `PascalCase`, для функций и локального состояния — `camelCase`. Сохраняйте имена полей и команд на границе Tauri. | В `easytier-gui/src/composables/android_management.ts` функция `bootstrapAndroidManagement` вызывает команду `bootstrap_android_management`. |
| Vue | Давайте компоненту имя в `PascalCase`. Общие компоненты экспортируйте через точку входа библиотеки. | `easytier-web/frontend-lib/src/components/ConfigEditDialog.vue`, `easytier-web/frontend-lib/src/components/index.ts`, `easytier-web/frontend-lib/src/easytier-frontend-lib.ts`. |
| Go | У приватных типов и функций используйте строчную начальную букву. Имена полей Go и ключей формата обмена задавайте раздельно. | В `easytier-go/internal/engine/config.go` поле `MachineID` структуры `webClientEnvelope` имеет JSON-имя `machine_id`. |

В Rust доступ к реализации задаёт родительский модуль. В `easytier-core/src/gateway/mod.rs` модуль `dataplane` приватный, `DataPlaneRuntime` доступен внутри крейта, а типы сессий и ошибок экспортируются через `pub use`. При расширении этого интерфейса учитывайте условие `proxy-smoltcp-stack` у объявления и реэкспорта.

Ограничения платформы и Cargo features выражаются через `#[cfg(...)]`. Примеры — подключение `management` и `wasi` в `easytier-core/src/lib.rs`, Linux- и TUN-тесты в `easytier/src/tests/mod.rs`. В Go для платформенных частей SDK используются суффиксы файлов и `//go:build`, как в `easytier-go/platform/netstd/socket_options_unix.go` и `easytier-go/platform/netstd/socket_options_windows.go`.

## Форматирование и статические проверки

Версию Rust задаёт `rust-toolchain.toml` (1.95), редакцию workspace — `Cargo.toml` (2024). Общие версии зависимостей лежат в `[workspace.dependencies]`, а набор их возможностей выбирается в манифесте крейта. Корневой манифест устанавливает `easytier` и `easytier-web` как `default-members`. Для проверки одной библиотеки указывайте её через `-p`, для воспроизведения CI используйте область проверки самого workflow.

Команды Rust из `.github/workflows/test.yml` выполняются из корня.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --features full --all -- -D warnings
cargo metadata --format-version 1 --locked > /dev/null
```

Для Clippy по всему workspace Linux CI подготавливает также зависимости GUI через `.github/actions/prepare-build/action.yml`. В `easytier/.clippy.toml` перечислены запрещённые методы `itertools` и замены, например `.map(Into::into)` для `map_into` и `.collect::<Vec<_>>()` для `collect_vec`. Учитывайте эту конфигурацию при изменениях в крейте `easytier`.

GUI использует ESLint с конфигурацией `@antfu/eslint-config`, форматтерами и правилом завершающего перевода строки. Каталог `src-tauri` исключён из этой проверки. Локальная команда — `pnpm --dir easytier-gui lint`. Скрипт `build` GUI предварительно собирает общую библиотеку, затем запускает `vue-tsc --noEmit` и Vite. Настройки находятся в `easytier-gui/eslint.config.js`, `easytier-gui/package.json` и `easytier-gui/tsconfig.json`.

## Импорты и генерируемый код

- В `easytier-core/src/gateway/dataplane/mod.rs` импорты образуют три группы — стандартная библиотека, внешние крейты, затем `crate::`. В тестах этого модуля для его внутренних типов используется `super::*`. Сохраняйте группировку соседнего файла.
- В GUI псевдоним `~/` соответствует `src/`. Он настроен и для Vite, и для TypeScript. Vue, Pinia, i18n и функции из `src/composables` и `src/stores` доступны через автоимпорты. Источники — `easytier-gui/vite.config.ts` и `easytier-gui/tsconfig.json`.
- Локальные типы GUI можно подключать через `import type`. В `easytier-gui/src/composables/android_management.ts` так импортируется `Mode`, рядом явно импортируются исполняемые функции Tauri и библиотеки интерфейса.
- Определения для общей веб-библиотеки берутся из `easytier-proto/proto/`. Изменяйте соответствующую схему, затем используйте `pnpm --dir easytier-web/frontend-lib codegen:proto`. Входные схемы и каталог вывода определены в `easytier-web/frontend-lib/scripts/codegen-proto.mjs`, а скрипты сборки и проверок — в `easytier-web/frontend-lib/package.json`.

## Функции, ошибки и журналирование

- На публичной границе Rust используйте типизированную ошибку, если вызывающая сторона различает причины. В `easytier-core/src/gateway/dataplane/error.rs` вызывающий код получает `DataPlaneErrorKind` через `kind()`, а текст доступен через `message()`. Перечисление помечено `#[non_exhaustive]` и имеет явные числовые значения.
- Операциям ввода-вывода добавляйте контекст в месте, где известны операция и объект. Например, `register_udp_socket` в `easytier/src/instance/dns_server/server.rs` возвращает ошибку через `.with_context(...)?` отдельно для разбора адреса и привязки сокета.
- Для сообщений о работе служб применяйте `tracing`. В `easytier/src/instance/dns_server/runner.rs` запуск отмечается через `info!`, а сбой удаления маршрута — через `warn!` со структурированными полями ошибки и адреса.
- В Go передавайте составные параметры типами SDK. В `easytier-go/internal/engine/config.go` функция `encodeCreateEnvelope` принимает `platform.EnvironmentSnapshot` и возвращает `([]byte, error)`. Проверка входа и преобразование структуры предшествуют сериализации.

## Комментарии и изменения в репозитории

Модульная документация Rust использует `//!` для назначения интерфейса и примеров вызова, как в `easytier-core/src/gateway/dataplane/mod.rs`. Комментарии к управлению ресурсами описывают срок владения и причину ограничения. В `easytier/src/tests/network.rs` документировано, сколько живёт `TestNetwork` и почему длина имени интерфейса ограничена. В TypeScript библиотека описывает смысл выборки полей через JSDoc в `easytier-web/frontend-lib/tests/config-ui.spec.ts`.

`CONTRIBUTING.md` рекомендует отдельную ветку изменения, атомарные PR, ссылки на связанные задачи, обновление документации и Conventional Commits (`feat`, `fix`, `docs`, `test`, `chore`). В этом руководстве целевой веткой указана `develop`. Для конкретного PR учитывайте его фактическую базу. Основной workflow проверок обслуживает PR как в `develop`, так и в `main`, согласно `.github/workflows/test.yml`.

*Анализ соглашений — 2026-12-03.*
