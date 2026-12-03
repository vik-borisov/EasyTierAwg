---
last_mapped_commit: 1ffb8909053bfd9a7369bd4cafbd75e173f5a3fd
last_mapped_at: 2026-12-03
---
# Тестирование

**Дата анализа** — 2026-12-03. Команды рассчитаны на запуск из корня репозитория, если рядом не указан рабочий каталог. Карта составлена по исходникам тестов и настройкам CI. Результаты запусков в неё не входят.

## Как выбрать проверку

| Что изменили | Команда или сценарий | Где описан |
| --- | --- | --- |
| TCP в переносимом ядре | `cargo test --locked -p easytier-core --features proxy-smoltcp-stack --lib data_plane_tcp_pingpong` | `easytier-core/src/gateway/mod.rs`, `easytier-core/src/gateway/dataplane/tests.rs` |
| Обработку конфигурации нативного CLI | `cargo test --locked -p easytier --features management --test config_logging` исполняет собранный бинарник с временными входными данными | `easytier/tests/config_logging.rs` |
| Скрипты GitHub Actions | `node --test .github/scripts/*.test.js` на Node.js 22 | `.github/workflows/test.yml`, `.github/scripts/nightly-release.test.js` |
| Go SDK | `go test ./...` из `easytier-go/`. Для вложенного модуля повторите команду из `easytier-go/examples/tun/`. CI использует Go 1.25.x. | `.github/workflows/go.yml`, `easytier-go/go.mod`, `easytier-go/examples/tun/go.mod` |
| JS runtime, браузерный хост или Cloudflare | `pnpm --dir easytier-js install --frozen-lockfile`, затем `pnpm --dir easytier-js check`. CI устанавливает Rust 1.95, цель `wasm32-wasip1`, protoc 35.1, Node.js 22 и pnpm 10. | `.github/workflows/js.yml`, `easytier-js/package.json` |
| Общую форму или формат данных в веб-библиотеке | `pnpm --dir easytier-web/frontend-lib test` выполняет генерацию типов и Vitest, затем сборку и проверку преобразования сетевой конфигурации | `easytier-web/frontend-lib/package.json`, `easytier-web/frontend-lib/vitest.config.ts` |
| Оркестрацию VPN в GUI | `pnpm --dir easytier-gui test:mobile-vpn` выбирает файлы по маске `mobile_vpn*.test.ts`. Android CI запускает весь каталог через `pnpm --dir easytier-gui exec vitest run --config vitest.config.ts src/composables`. | `easytier-gui/package.json`, `.github/workflows/mobile.yml` |

Для Rust-сборок CI устанавливает protoc и системные зависимости в `.github/actions/prepare-build/action.yml`. На Linux GNU x86_64 и aarch64 конфигурация `.cargo/config.toml` выбирает линкер mold. Для корневого pnpm workspace подготовка в CI включает `pnpm -r install` и сборку зависимых пакетов через `.github/actions/prepare-pnpm/action.yml`. У `easytier-js/` свой workspace и lock-файл.

## Где размещать тест

- **Rust, локальная логика.** Тесты, которым нужны приватные типы, подключаются в модуле через `#[cfg(test)] mod tests;`. Пример с отдельным файлом — `easytier-core/src/gateway/dataplane/mod.rs` и `easytier-core/src/gateway/dataplane/tests.rs`. Здесь используются `#[tokio::test]`, стандартные `assert!` и `assert_eq!`. Для проверок без асинхронных операций используется `#[test]`, например в `easytier/src/tests/network.rs`.
- **Rust, внешняя граница.** Тест запуска CLI живёт в `easytier/tests/config_logging.rs`. Он очищает окружение дочернего процесса, пишет конфигурацию в `NamedTempFile`, проверяет код завершения и содержимое stderr. Путь к исполняемому файлу учитывает и Cargo, и перемещение тестов при распаковке архива Nextest.
- **Go.** Тесты внутренних структур лежат рядом с кодом в `*_test.go`. Пример — `easytier-go/internal/engine/config_test.go`, где стандартный `testing.T` проверяет сериализацию и ошибку при неверном семействе адреса. Сценарии для потребителя SDK находятся в `easytier-go/tests/` и используют внешний пакет `host_test`.
- **Vue и TypeScript.** В GUI тесты соседствуют с composables, например `easytier-gui/src/composables/mobile_vpn.test.ts`. В общей библиотеке Vitest выбирает `tests/**/*.spec.ts` и использует happy-dom. JS SDK содержит отдельные каталоги `test/` у runtime, browser и cloudflare, например `easytier-js/runtime/test/config.test.ts`. SDK указывает Vitest 3.2.7 в `easytier-js/runtime/package.json`, GUI и общая библиотека декларируют ветку 2.1 в собственных манифестах.

## Фикстуры, асинхронные операции и подмены

**Переносимое ядро.** В `easytier-core/src/gateway/dataplane/tests.rs` фабрика `test_gateway()` создаёт `DataPlaneRuntime<TestHost>` с отдельными каналами. Тест `data_plane_tcp_pingpong` получает пару узлов через `setup_data_plane_pair().await`, выделяет порт при привязке, задаёт таймаут для операций и проверяет обмен байтами в обоих направлениях. После завершения задачи приёма он вызывает `stop_data_plane_pair`. Такой сценарий проверяет передачу данных через ядро без настройки TUN хоста.

**Linux-сеть.** В `easytier/src/tests/three_node.rs` сценарии создают топологию через `TestNetwork` и ждут нужного состояния через `wait_for_condition`. Владелец сети из `easytier/src/tests/network.rs` выдаёт уникальные имена из временного каталога и в `Drop` удаляет пространства имён и интерфейсы. Держите его живым до завершения экземпляров и фоновых задач.

**GUI.** В `easytier-gui/src/composables/mobile_vpn.test.ts` таблица подмен поднимается через `vi.hoisted`, а `vi.mock` подменяет команды и события Tauri. В `beforeEach` тест очищает состояние, сбрасывает модули и устанавливает виртуальные таймеры, а в `afterEach` возвращает реальные. Тест ждёт асинхронных эффектов через `vi.waitFor` и проверяет параметры вызова через `expect(...).toHaveBeenCalledWith(...)`.

**Общая библиотека интерфейса.** В `easytier-web/frontend-lib/tests/config-ui.spec.ts` тест монтирует настоящий `Config.vue` через Vue Test Utils, подставляет дочерние компоненты и сверяет поля формы с метаданными protobuf. Общая подмена браузерного `ResizeObserver` находится в `easytier-web/frontend-lib/tests/setup.ts`.

## Основной Linux-прогон в CI

Workflow `.github/workflows/test.yml` разделяет сборку и исполнение. На Ubuntu 24.04 он собирает архив Nextest для пакетов `easytier` и `easytier-core` от имени пользователя runner. Затем на той же машине запускает его с сетевыми привилегиями. В CI обычная проверка выбирает `full`, а ручной запуск или push в `releases/**` — `full,amneziawg`. Для PR выбор заданий также зависит от изменившихся путей и готовности PR.

Следующие команды собирают архив для обычного прогона и исполняют его на подготовленном Linux runner. Переменная `RUNNER_TEMP` указывает на его временный каталог.

```sh
cargo nextest archive --locked --archive-file "$RUNNER_TEMP/tests.tar.zst" \
  --package easytier --package easytier-core --features full
sudo -E env "PATH=$PATH" EASYTIER_LINUX_BPF_INTEGRATION=required \
  cargo nextest run --archive-file "$RUNNER_TEMP/tests.tar.zst" --profile ci --no-fail-fast
```

Для воспроизведения всего набора нужны этапы подготовки из `.github/workflows/test.yml`. Они устанавливают bridge-utils, miniupnpd и iptables, загружают модули br_netfilter и tun, предоставляют `/dev/net/tun`, настраивают bridge sysctl, IPv6 на loopback и лимит открытых файлов. Для полного прогона workflow дополнительно проверяет создание сетевого пространства имён и загружает модуль WireGuard.

`.config/nextest.toml` задаёт 32 тестовых потока в профиле `ci` и базовый таймаут 60 секунд. Подгруппа тестов проксирования подсети использует до восьми потоков. Проверки глобальных интерфейсов, BPF и сценарии с жёсткими временными ограничениями запрашивают все потоки и получают повышенный приоритет. Учитывайте эти правила, когда добавляете сценарий, меняющий состояние Linux-хоста.

## Совместимость и сквозные сценарии

- **AWG.** Полный режим `.github/workflows/test.yml` собирает `easytier-core` и `easytier-cli`, затем вызывает `.github/scripts/test-awg-linux-netns.sh`, `.github/scripts/test-wg-awg-linux-parity.sh` и `.github/scripts/test-wg-awg-linux-failover.sh`. Тест `easytier/tests/amneziawg_interop.rs` запускается с `--ignored` для двух закреплённых ревизий amneziawg-go, с Go-фикстурой из `easytier/tests/fixtures/amneziawg_interop/main.go`. Замер производительности и размера бинарника включается отдельным входом `awg_benchmark`.
- **Go и веб-сервер.** `easytier-go/tests/web_client_e2e_test.go` вызывает `t.Skip`, если отсутствуют адрес подключения, URL API или данные авторизации для тестового сервера. При анализе обычного `go test ./...` учитывайте статус конкретного `TestWebClientEndToEnd`.
- **Android.** В ветви матрицы aarch64 `.github/workflows/mobile.yml` после Tauri-сборки выполняет `./gradlew :tauri-plugin-vpnservice:testDebugUnitTest` из `easytier-gui/src-tauri/gen/android/`, где уже сгенерировано подключение Gradle-плагина. Пример JUnit с проверкой политики приложений — `tauri-plugin-vpnservice/android/src/test/java/VpnAppPolicyTest.kt`. Для сквозного теста маршрутизации ручной запуск с `routing_test` поднимает эмулятор Android 14 и использует x86_64 APK, Linux-пир и `.github/android-vpn-test/test_routing.py`.

## Покрытие

`CONTRIBUTING.md` просит сохранять покрытие, добавлять модульные и интеграционные проверки для новых возможностей и обеспечивать изоляцию сценариев. В проверенных workflow `.github/workflows/test.yml`, `.github/workflows/go.yml`, `.github/workflows/js.yml` и `.github/workflows/mobile.yml` процентный порог покрытия не обнаружен. Полный сетевой прогон, внешняя веб-интеграция и эмулятор Android имеют собственные условия запуска.

*Анализ тестирования — 2026-12-03.*
