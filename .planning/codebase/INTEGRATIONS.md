---
last_mapped_commit: 1ffb8909053bfd9a7369bd4cafbd75e173f5a3fd
last_mapped_at: 2026-12-03
---
# Внешние интеграции EasyTier

Дата анализа — 2026-12-03. Карта описывает интерфейсы, реализованные в репозитории. Набор работающих интеграций зависит от собранных Cargo-фич, платформы и конфигурации экземпляра.

## Узел, соседние узлы и локальная сеть

| Стороны | Для чего соединяются | Источник |
|---|---|---|
| Узел ↔ соседи EasyTier | Обмен пакетами и управляющими RPC внутри mesh-сети. Нативная сборка поддерживает несколько транспортов, включая TCP, UDP, QUIC и WebSocket. Для каждого соединения протокол описывает транспорт, идентификаторы соседей, объём трафика, задержку и потери. | `easytier/Cargo.toml`, `easytier-proto/proto/peer_rpc.proto`, `easytier-proto/proto/core_peer.proto` |
| Узел → DNS и HTTP(S) | Для заданного адреса обнаружения ядро может запросить DNS TXT/SRV или извлечь адрес соседнего узла из HTTP-ответа либо перенаправления. Magic DNS внутри оверлея имеет собственную серверную реализацию. | `easytier-core/src/connectivity/manual/discovery/implementation.rs`, `easytier/src/instance/dns_server/server.rs`, `docs/magic-dns-records.md` |
| Узел → STUN-серверы | Клиент выявляет внешний адрес и свойства NAT. Начальные списки UDP/TCP и IPv4/IPv6, в том числе источники DNS TXT, заданы в схеме конфигурации ядра. | `easytier-core/src/config/mod.rs`, `easytier-core/src/connectivity/stun/collector.rs`, `easytier/src/common/stun.rs` |
| Узел ↔ домашний маршрутизатор | При соответствующей настройке NAT-PMP или UPnP IGD создаёт UDP-сопоставление на шлюзе, продлевает аренду и удаляет её при завершении. | `easytier/src/common/upnp.rs`, `easytier/Cargo.toml` |
| WireGuard-клиент ↔ VPN-портал | Портал принимает WireGuard-клиентов. Транспорт AmneziaWG имеет собственный движок и конфигурацию. Оба варианта зависят от включённых фич. | `easytier/src/vpn_portal/wireguard.rs`, `easytier/src/tunnel/amneziawg.rs`, `easytier/Cargo.toml` |

## API управления и клиентские платформы

- **Сервер конфигураций.** Нативный узел может подключаться к самостоятельно развёрнутому `easytier-web`. Сервер принимает соединения управления по UDP, TCP или WS. Протокол и порт задают `ET_CONFIG_SERVER_PROTOCOL` и `ET_CONFIG_SERVER_PORT`. Браузерный интерфейс обращается к отдельному REST API. Связанные контракты находятся в `easytier-proto/proto/web.proto`, `easytier-web/src/main.rs`, `easytier-web/src/client_manager/mod.rs` и `easytier-web/src/restful/mod.rs`.
- **Управление локальным GUI.** Настольное приложение Tauri может открыть MCP через Streamable HTTP на loopback. Клиент предъявляет bearer-токен. Сервер работает в процессе GUI и обращается к тому же менеджеру экземпляров и хранилищу профилей. См. `easytier-gui/src-tauri/src/mcp.rs`, `docs/desktop-mcp.md`.
- **Сетевые функции ОС.** Нативный узел настраивает интерфейсы и маршруты через платформенные адаптеры. В Android служба VPN предоставляет виртуальный интерфейс и механизм исключения сокета из туннеля. Для интеграции с внешними приложениями доступны C ABI, JNI, библиотека iOS и мост HarmonyOS. См. `easytier/src/common/ifcfg/mod.rs`, `tauri-plugin-vpnservice/android/src/main/java/TauriVpnService.kt`, `easytier/src/socket_protector.rs`, `easytier-contrib/easytier-ffi/DATA_PLANE_ABI.md`, `easytier-contrib/easytier-ios/easytier-ios.h`, `easytier-contrib/easytier-ohrs/package/index.ets`.
- **Cloudflare Workers.** JS SDK поставляет адаптер для размещения ретранслятора в Durable Object. В конфигурации примера Wrangler описаны привязка `EASYTIER_CORE`, исполняемый WASM и SQLite-хранилище Durable Object. Пакеты Go и браузера предоставляют другие среды для ядра. См. `easytier-js/cloudflare/src/app.ts`, `easytier-js/cloudflare/wrangler.jsonc`, `easytier-js/browser/package.json`, `easytier-go/README.md`.

## Идентификация, вебхуки и обратные вызовы

| Взаимодействие | Направление и условия | Источник |
|---|---|---|
| Вход в веб-интерфейс | Локальные учётные записи используют `axum-login` и хеширование паролей через `password-auth`. Подписанная cookie идентифицирует сессию, сохранённую в SQLite. Политику регистрации задаёт `ET_DISABLE_REGISTRATION`. | `easytier-web/src/restful/auth.rs`, `easytier-web/src/restful/users.rs`, `easytier-web/src/restful/mod.rs`, `easytier-web/src/main.rs` |
| OpenID Connect | При настройке issuer и клиента сервер загружает метаданные провайдера и выполняет вход по коду авторизации. Браузер возвращается на `GET /api/v1/auth/oidc/callback`. Идентификатор клиента, адрес возврата и scopes задаются параметрами CLI, для секрета предусмотрена переменная `OIDC_CLIENT_SECRET`. При раздельном размещении API и фронтенда задаётся базовый URL фронтенда. | `easytier-web/src/restful/oidc.rs`, `easytier-web/src/main.rs`, `easytier-web/Cargo.toml` |
| Проверка токена и события узлов | При наличии `ET_WEBHOOK_URL` сервер посылает JSON через POST на `validate-token`, `webhook/node-connected` и `webhook/node-disconnected` относительно базового URL. Для исходящего заголовка `X-Internal-Auth` сервер берёт `ET_WEBHOOK_SECRET`, а при его отсутствии — значение `ET_INTERNAL_AUTH_TOKEN`, если оно задано. В центральном режиме обработчик `DeviceAuth` работает внутри сервера. | `easytier-web/src/webhook.rs`, `easytier-web/src/client_manager/session/webhook_validation.rs`, `easytier-web/src/central_network/device_auth.rs`, `easytier-web/src/main.rs` |
| Входящий внутренний API | При настройке `ET_INTERNAL_AUTH_TOKEN` сервер монтирует маршруты под `/api/internal/` для сессий, конфигураций сетей и вызовов RPC. Внутренний клиент передаёт этот токен в `X-Internal-Auth`. Для адресации конкретного сервера доступны `ET_WEB_INSTANCE_ID` и `ET_WEB_INSTANCE_API_BASE_URL`. | `easytier-web/src/restful/mod.rs`, `easytier-web/src/restful/network.rs`, `easytier-web/src/restful/rpc.rs`, `easytier-web/src/main.rs` |

## Хранение данных и состояние в памяти

- **Сервер управления.** SQLite-файл указывает `ET_WEB_DB`, по умолчанию используется `et.db`. SeaORM хранит пользователей, устройства, сети и версии управляемых конфигураций. SQLx-хранилище Tower Sessions использует ту же базу. Порядок миграций зафиксирован в `easytier-web/src/migrator/mod.rs`, модели — в `easytier-web/src/db/entity/mod.rs`, подключение — в `easytier-web/src/db/mod.rs` и `easytier-web/src/restful/mod.rs`.
- **Геолокация.** Сервер определяет расположение клиента по локальному файлу формата MaxMind DB. Можно задать собственный путь через `ET_GEOIP_DB`. При отсутствии параметра код читает упакованную базу `geoip2-cn.mmdb`. См. `easytier-web/src/client_manager/mod.rs`, `easytier-web/src/main.rs`.
- **Конфигурации узла.** Ядро описывает TOML-профили и их представление в памяти. GUI и Android имеют собственный жизненный цикл сохранения конфигураций. См. `easytier-core/src/config/mod.rs`, `easytier/src/common/config.rs`, `docs/android-management-storage.md`.
- **Локальный кэш.** QUIC-прокси использует асинхронный кэш Moka в процессе узла. Монитор доступности держит недавние результаты в памяти и загружает историю из своей БД. См. `easytier/src/gateway/quic_proxy.rs`, `easytier-contrib/easytier-uptime/src/health_checker.rs`.

## Журналы и мониторинг

- Нативные компоненты объединяют события `tracing` и `log` в консольном и файловом выводе. Фильтры задаёт `RUST_LOG`, у веб-сервера также есть `ET_WEB_CONSOLE_LOG_LEVEL`, `ET_WEB_FILE_LOG_LEVEL` и `ET_WEB_FILE_LOG_DIR`. См. `easytier/src/common/log/mod.rs`, `easytier-web/src/main.rs`.
- Отдельный `easytier-uptime` проверяет доступность указанных узлов, хранит историю в локальной SQLite и предоставляет собственный API с веб-интерфейсом. Путь задаёт `DATABASE_PATH`, по умолчанию используется `uptime.db`. См. `easytier-contrib/easytier-uptime/src/health_checker.rs`, `easytier-contrib/easytier-uptime/src/config.rs`, `easytier-contrib/easytier-uptime/src/main.rs`.

## CI/CD и публикация

- GitHub Actions собирает бинарные файлы и клиенты, запускает проверки и передаёт артефакты в выпуск. Отдельные процессы определяют обычные и ночные релизы. См. `.github/workflows/test.yml`, `.github/workflows/release.yml`, `.github/workflows/nightly-release.yml`.
- Ручной Docker workflow получает артефакты из указанного запуска upstream EasyTier и публикует мультиплатформенный образ в Docker Hub и GHCR. Он ограничивает круг запускающих пользователей и читает учётные данные из GitHub Actions secrets. См. `.github/workflows/docker.yml`, `.github/workflows/Dockerfile`.
- Для HarmonyOS workflow собирает HAR. Шаг публикации может обращаться к частному реестру OHPM и отправлять событие `core-har-published` в downstream-репозитории через GitHub. Доступы передаются из GitHub Actions secrets. Условия публикации и состав потребителей описаны в `.github/workflows/ohos.yml` и `docs/ohos-downstream-builds.md`.
