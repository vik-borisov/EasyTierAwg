# Транспорт AmneziaWG 3.1

Сборка с `amneziawg` добавляет транспорт `awg://`. WireSock BoringTun 0.8.0 используется в библиотечном режиме на ревизии `ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d`. Штатные `wg://` и VPN-портал используют `boringtun-easytier` 0.6.1.

## Запуск пары узлов

```sh
cargo build --locked -p easytier --features amneziawg --bin easytier-core
target/debug/easytier-core --config-file /absolute/path/node.toml
```

На обеих машинах задайте одинаковую идентичность сети EasyTier. Для первого подключения укажите доступный AWG-слушатель в списке пиров. Стандартный порт `awg://` — `11011/UDP`. Для отдельных WG и AWG слушателей на одном адресе укажите разные UDP-порты.

Основной TOML для **B** выглядит так.

```toml
instance_name = "awg-b"
ipv4 = "10.144.144.2"
listeners = ["awg://10.0.0.2:11011"]

[network_identity]
network_name = "awg-lab"
network_secret = "<общий секрет overlay>"
```

На **A** используйте другой `instance_name`, адрес `10.144.144.1`, собственный адрес слушателя и адрес **B** в записи `peer` в конце файла. Узлы с доступными AWG-слушателями могут подключаться через штатное обнаружение прямых маршрутов EasyTier при наличии связи в overlay.

```toml
[[peer]]
uri = "awg://10.0.0.2:11011"
```

По умолчанию EasyTier выводит отдельные ключи инициатора и слушателя AWG из идентичности сети. В сети без общего секрета ключи запуска транспорта можно вывести из публичной идентичности сети. Личность пира и право входа в сеть проверяет штатное overlay-рукопожатие EasyTier. Слушатель обслуживает несколько одновременных сессий. Для контроля ресурсов на одном сокете допускается до 4096 сессий, из них до 128 незавершённых рукопожатий.

## Необязательный локальный профиль

Чтобы задать собственный профиль, укажите `amneziawg_profile` в основном TOML. Согласуйте параметры с соседом и положите в свой профиль локальный закрытый ключ и ожидаемый открытый ключ соседа в base64. Ограничьте доступ к файлу, например `chmod 600`. Храните его отдельно от каталога `--config-dir`, где каждый TOML запускается как экземпляр EasyTier.

```toml
private_key = "<закрытый ключ этого узла>"
peer_public_key = "<открытый ключ соседа>"
h1 = [100, 101]
h2 = [200, 201]
h3 = [300, 301]
h4 = [400, 401]
s1 = 20
s2 = 24
s3 = 16
s4 = 32
jc = 2
jmin = 73
jmax = 90
random_trailers = true
```

Профиль поддерживает заголовки `h1`–`h4` включительными диапазонами, префиксы `s1`–`s4` до 64 байт, до 8 предварительных дейтаграмм длиной до 1200 байт, `random_trailers`, опциональный `header_protection_key` и `content_padding_addition = [min, max]` до 32 байт. Cookie-защита активна при значении `disable_cookies = false`, это значение по умолчанию. `disable_cookies` применяется локально на каждом узле. Заголовки, префиксы, защита заголовков и `random_trailers` должны быть совместимы на обоих концах.

IPv4 и IPv6 можно использовать для внешнего UDP-соединения и внутри TUN. Внешний лимит одной дейтаграммы составляет 1232 байта. Кадры EasyTier, которые превышают допустимый размер одной дейтаграммы, AWG передаёт частями внутри зашифрованной сессии и собирает на принимающей стороне. Если ОС отклоняет отправку по размеру, AWG уменьшает бюджет для этой сессии и повторно разбивает кадр. Настраивайте TUN MTU обычным способом EasyTier.

## Переход с `wg://` на `awg://`

Сначала разверните сборку с `amneziawg` на концах одного ребра. Добавьте `awg://` на свободном UDP-порту принимающего узла и укажите этот адрес в списке `peer` второго узла. Сохраните идентичность сети и адреса TUN. WG-связи остальных узлов могут продолжать обслуживать тот же overlay.

В `easytier-cli peer list` проверьте активное AWG-соединение с нужным соседом. В `easytier-cli route list` проверьте следующий узел для удалённых overlay-адресов и подтвердите доставку через TUN. После проверки можно убрать старую запись `wg://` на этом ребре. Для отката верните прежний WG-слушатель и запись соседа, затем повторите проверку маршрута и доставки.

## Локальные проверки

```sh
cargo check --locked -p easytier --no-default-features --features amneziawg --lib
cargo check --locked -p easytier --all-targets
cargo build --locked -p easytier --bin easytier-core
cargo test --locked -p easytier --features amneziawg --lib amneziawg
cargo test --locked -p easytier --features amneziawg --lib wireguard
GOPROXY=https://proxy.golang.org cargo test --locked -p easytier \
  --features amneziawg --test amneziawg_interop -- --ignored --nocapture
```

Для последней команды нужен Go 1.25 и соседний клон `amneziawg-go` на `08fe3d33bbb116be09a6183d02609311b8b0c9e8`. `AWG_GO_DIR` и `AWG_GO_REV` позволяют выбрать другой локальный клон и его ревизию. Для исторического `b5928efb6ca19f0153958460c3d141f04abc5c2e` стенд прогревает ChannelTUN пустым кадром после загрузки профиля. Без этого начальное чтение Go может использовать старое значение `S4`. Исправление `7a9b2d2` есть в новой ревизии.

Стенд сравнивает переданные IPv4/IPv6-пакеты в обе стороны. Проверки выполнены на обеих ревизиях Go на macOS arm64.

| Профиль или условие | Результат |
| --- | --- |
| Vanilla WG, AWG H/S/J, оба флага AWG 3.1 по отдельности и вместе | Доставка с инициатором Rust или Go |
| `DisableCookies` только в Rust или только в Go | Доставка с инициатором Rust или Go |
| Защита заголовков, CPA, совместный профиль со сменой сессионных ключей | Доставка, смена ключей подтверждена в совместном профиле |
| Несовпадающий `H1` или неверный открытый ключ | Отказ доставки с обоими инициаторами |
| Инициатор Go, принудительная нагрузка Rust через IPv6 UDP | С включённой защитой получен cookie challenge, с `DisableCookies` обмен идёт без него |

## Проверки Linux-стенда

Для всего набора нужны `iproute2`, `bridge-utils`, `iputils-ping`, `jq`, `iperf3`, `/dev/net/tun`, WireGuard в ядре и права на сетевые пространства имён.

Workflow `EasyTier AWG Linux` запускается на `ubuntu-24.04` при push ветки `ci/awg-linux` или `ci/awg-linux/**`. Ручной запуск в Actions доступен при наличии workflow в ветке по умолчанию. Workflow проверяет `full,amneziawg`, стандартную сборку без AWG, сборку библиотеки с AWG без WG, штатные WG mesh и VPN-портал, обе закреплённые ревизии `amneziawg-go` и TUN в Linux. [Правила запуска GitHub Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)

Проверку TUN можно запустить отдельно на Linux. Сценарий создаёт два временных сетевых пространства, соединяет их veth с MTU 1280, генерирует ключи и проверяет маршруты и IPv4 ICMP в обе стороны через системный TUN EasyTier.

```sh
cargo build --locked -p easytier --features full,amneziawg --bin easytier-core
sudo bash .github/scripts/test-awg-linux-netns.sh "$PWD/target/debug/easytier-core"
```

Парный тест дополнительно проверяет многопировый слушатель, обнаружение прямого маршрута, смену адреса соседа, восстановление после разрыва, внешние IPv4 и IPv6, доставку IPv4 и IPv6 через TUN и уменьшение внешнего MTU.

```sh
cargo build --locked -p easytier --features full,amneziawg --bin easytier-core --bin easytier-cli
sudo bash .github/scripts/test-wg-awg-linux-parity.sh \
  "$PWD/target/debug/easytier-core" "$PWD/target/debug/easytier-cli"
```

Четырёхузловой тест проверяет переключение между двумя маршрутами через разных ретрансляторов. Он запускает контрольный сценарий на WG, затем ту же топологию с одним AWG- и одним WG-ребром на каждом маршруте. В обоих случаях настроено шифрование overlay AES-GCM. Стенд проверяет два перехода по таблице маршрутов, изолирует выбранный ретранслятор и фиксирует время до первого успешного ответа через резервный путь отдельно для IPv4 и IPv6 в двух направлениях. В журнале указано, где шёл обратный маршрут до отказа.

```sh
sudo bash .github/scripts/test-wg-awg-linux-failover.sh \
  "$PWD/target/debug/easytier-core" "$PWD/target/debug/easytier-cli"
```

Парный замер запускает WG и AWG на одинаковом двухузловом стенде с IPv4 и заданным MTU 1380. Для каждого транспорта он отправляет 100 ICMP-запросов и запускает один пятисекундный поток TCP через `iperf3`. В сводку `BASELINE` попадают пропускная способность на приёме, p50/p95/p99 RTT, время запуска с подготовкой TUN и маршрута, суммарный CPU и RSS двух процессов EasyTier и размер общей debug-сборки. CI также сравнивает размер `easytier-core` с `full,amneziawg` и с `full`.

```sh
sudo bash .github/scripts/test-wg-awg-linux-baseline.sh \
  "$PWD/target/debug/easytier-core" "$PWD/target/debug/easytier-cli"
```

Перечисленные сценарии подтверждают Linux на veth и TUN. Отдельной проверки требуют прямой AWG-путь через NAT, поведение в сетях с потерями и фильтрацией, время каждого рукопожатия по отдельности, длительные нагрузки и остальные платформы.
