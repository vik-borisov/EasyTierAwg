# Диагностика доставки, WSS-вход и контроль ECH

## Requirements

- Закрепить ревизию и параметры сборки EasyTierAwg.
- Запускать эксперимент в изолированных Linux namespaces с синтетической нагрузкой.
- Проверять фактически выбранный транспорт и целостность доставки в обе стороны через TUN.
- Сравнивать чистый путь и полный запрет UDP с контрольными HTTPS и HTTP/3.

Формулировки взяты из манифеста идеи. Опыты 001, 002 и 004 дают исходные проверки доставки, входа и ECH. [Манифест](../../../../.planning/spikes/MANIFEST.md)

## How to Build It

### Базовая проверка доставки

Закрепите пару `easytier-core` и `easytier-cli`, параметры сборки и SHA-256 исходного архива и бинарников. В 001 и 002 использовался Linux ARM64 MUSL артефакт ревизии `dd29164cd92f31c0fdf62c3040a2c27459397327`, собранный с `--locked --release` и AWG поверх стандартных возможностей. QEMU на macOS запускает Ubuntu ARM64 из снимка QCOW2 без внешней сетевой карты и передаёт входы через ISO. В госте каждому опыту выделяются два пространства имён с veth MTU 1280 и без маршрута по умолчанию. [Артефакт и SHA-256](../../../../.planning/spikes/001-dpi-baseline/README.md#how-to-run) · [Лаунчер](../../../../.planning/spikes/001-dpi-baseline/run_vm.py) · [Стенд](../../../../.planning/spikes/001-dpi-baseline/run_lab.py)

С Git-корня соберите независимый HTTP/3-контроль на Linux ARM64. Затем на хосте лаунчера укажите пути к образу и трём готовым бинарникам.

```sh
cargo build --locked --manifest-path .planning/spikes/001-dpi-baseline/h3-control/Cargo.toml
python3 .planning/spikes/001-dpi-baseline/run_vm.py \
  --base /path/to/noble-server-cloudimg-arm64.img \
  --core /path/to/easytier-core --cli /path/to/easytier-cli \
  --h3-bin /path/to/h3-control --output /path/to/new-dpi-run \
  --trials 100 --seed 20261202 --workers 8 --blocked-seconds 3
python3 .planning/spikes/001-dpi-baseline/verify_evidence.py /path/to/new-dpi-run/evidence
```

Для каждой попытки запишите фактический тип туннеля из CLI, маршрут через TUN, объём и SHA-256 полученных 256 КиБ в каждом направлении. При запрете IPv4 UDP проверьте прирост счётчиков DROP на тестовых интерфейсах. Для положительных веб-контролей проверяйте HTTP 200, ALPN `http/1.1` или `h3` соответственно и SHA-256 ответа. Храните результаты попыток в JSONL и захваты с обеих сторон. Верификатор независимо пересчитывает ожидаемый SHA-256 синтетической нагрузки. [Стенд](../../../../.planning/spikes/001-dpi-baseline/run_lab.py) · [Верификатор](../../../../.planning/spikes/001-dpi-baseline/verify_evidence.py) · [HTTP/3-контроль](../../../../.planning/spikes/001-dpi-baseline/h3-control/src/main.rs)

Основная серия дала 600/600 ожидаемых исходов, повторная 36/36. В основной серии WSS доставил данные в 100/100 попыток на открытом пути и в 100/100 при запрете UDP. AWG и QUIC дали по 100/100 на открытом пути и 0/100 при запрете, со срабатыванием DROP в каждой заблокированной попытке. HTTPS прошёл 3/3 в каждом режиме. HTTP/3 прошёл 3/3 на открытом пути и 0/3 при запрете. [Результаты](../../../../.planning/spikes/001-dpi-baseline/README.md#results) · [Основная проверка](../../../../.planning/spikes/001-dpi-baseline/evidence/main-verification.json) · [Проверка повтора](../../../../.planning/spikes/001-dpi-baseline/evidence/replay-verification.json)

### Сравнение двух WSS-входов

Сравните завершение TLS в EasyTier и завершение TLS на контролируемом HTTPS-входе с передачей WebSocket до EasyTier через loopback. Оба варианта используют один стендовый CA, SAN `dpi-edge.test` и Secure Mode с закреплённым ключом ответчика. Прогоните открытый путь, запрет исходящего IPv4 UDP и тот же запрет с моделью задержки 20 мс и случайной потери 1% на исходящем veth каждого узла. [Стенд](../../../../.planning/spikes/002-wss-https-edge/run_lab.py) · [Исходники HTTPS-входа](../../../../.planning/spikes/002-wss-https-edge/https-edge/main.go)

```sh
(cd .planning/spikes/002-wss-https-edge/https-edge && \
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/dpi1-https-edge .)
python3 .planning/spikes/001-dpi-baseline/run_vm.py \
  --lab-dir .planning/spikes/002-wss-https-edge \
  --base-lab .planning/spikes/001-dpi-baseline/run_lab.py \
  --edge-bin /tmp/dpi1-https-edge --base /path/to/noble-server-cloudimg-arm64.img \
  --core /path/to/easytier-core --cli /path/to/easytier-cli \
  --output /path/to/new-dpi1-run --trials 20 --seed 20261202 --workers 4
python3 -B .planning/spikes/002-wss-https-edge/verify_evidence.py \
  /path/to/new-dpi1-run/evidence \
  --edge-sha256 "$(shasum -a 256 /tmp/dpi1-https-edge | cut -d ' ' -f 1)"
```

Проверяйте отдельно сертификат и имя сервера, ответ HTTP 101 и `Sec-WebSocket-Accept`, допуск peer в overlay и передачу через TUN в обе стороны. HTTPS-контроль дал HTTP 200 с ожидаемым SHA-256. Запрос к WebSocket-маршруту без Upgrade и Upgrade неизвестного маршрута дали 404. Ошибки имени или доверия к CA остановились на TLS. С корректным TLS и неверным секретом overlay вернул `invalid network secret proof`, списки peer остались пустыми с обеих сторон. [Проверки и результаты](../../../../.planning/spikes/002-wss-https-edge/README.md#results) · [Верификатор](../../../../.planning/spikes/002-wss-https-edge/verify_evidence.py)

Основная серия дала 120/120 успешных передач, повторная 36/36. В захватах обоих вариантов EasyTier предложил TLS 1.3 и 1.2, отправил SNI `dpi-edge.test` без предложения ALPN и согласовал TLS 1.3. Синтетический Python-контроль предложил `http/1.1`. В захваченных первых TCP-сегментах было по 240 байт у EasyTier и 517 байт у Python-контроля. [Результаты](../../../../.planning/spikes/002-wss-https-edge/README.md#results) · [Разбор TLS](../../../../.planning/spikes/002-wss-https-edge/tls_capture.py) · [Проверка основной серии](../../../../.planning/spikes/002-wss-https-edge/evidence/main-verification.json)

### Отдельная проверка DNS HTTPS и ECH

Используйте автономную фикстуру Go со стендовым DNS по UDP и двумя локальными адресами. При отключении второго адреса проверьте отказ TCP до TLS и контрольную доставку через первый. Для ECH сопоставьте ответ DNS HTTPS, внешний SNI из ClientHello, внутреннее имя по состоянию сервера, валидность сертификата, признак `ECHAccepted` у клиента и сервера, объём и SHA-256 данных в обоих направлениях. [Фикстура](../../../../.planning/spikes/004-endpoint-ech/main.go) · [DNS HTTPS](../../../../.planning/spikes/004-endpoint-ech/dns.go)

```sh
(cd .planning/spikes/004-endpoint-ech && \
  GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 go run .)
```

Go 1.24.13 дал по 21/21 ожидаемому исходу на Linux ARM64 и macOS ARM64. Валидный `ECHConfigList` из DNS HTTPS дал внешний SNI `public.lab.test`, внутреннее имя `inner.lab.test`, подтверждение ECH на обеих сторонах и корректную доставку. Повреждённая конфигурация остановилась до ClientHello. Устаревший ключ дал отказ ECH и аутентифицированный retry config длиной 68 байт. [Команда Linux-повтора](../../../../.planning/spikes/004-endpoint-ech/README.md#how-to-run) · [Результаты Linux](../../../../.planning/spikes/004-endpoint-ech/evidence/dpi4-loopback-go12413-linux-arm64.json) · [Результаты macOS](../../../../.planning/spikes/004-endpoint-ech/evidence/dpi4-loopback-go12413-darwin-arm64.json)

## What to Avoid

- Считать тайм-аут признаком запрета UDP. Подтверждайте действие правила счётчиком DROP и параллельными HTTPS и HTTP/3 контролями. [Верификатор DPI-0](../../../../.planning/spikes/001-dpi-baseline/verify_evidence.py)
- Считать HTTP 101 признаком допуска или доставки. Проверяйте сверку `Sec-WebSocket-Accept`, состояние peer и полезную нагрузку после Upgrade. [Верификатор WSS](../../../../.planning/spikes/002-wss-https-edge/verify_evidence.py)
- Выводить размер TLS-записи из размера TCP-сегмента или переносить результат Python-контроля на браузер. Сверяйте поля ClientHello по собранному потоку и указывайте клиент, точки и объём захвата. [Наблюдения WSS](../../../../.planning/spikes/002-wss-https-edge/README.md#results)
- Считать наличие `ech` в DNS или получение retry config признаком принятия ECH. Проверяйте состояние ECH обеих сторон и отдельно успешную доставку. [Проверки ECH](../../../../.planning/spikes/004-endpoint-ech/README.md#results)

## Constraints

- 001 и 002 проверяли локальный IPv4 и заданные правила отказа. Строгий запрет исходящего UDP и параметры `netem` известны, pcap охватывает представительные попытки, а полная серия отражена в доказательствах доставки. Время до первых полезных байтов включает запуск процессов, контроль peer и начало отправки. [Наблюдаемость DPI-0](../../../../.planning/spikes/001-dpi-baseline/README.md#observability) · [Результаты WSS](../../../../.planning/spikes/002-wss-https-edge/README.md#results)
- Результаты 002 характеризуют две лабораторные топологии и синтетический контроль. Для Chromium, отложенных сессий и влияния изменений padding и заголовка допуска манифест задаёт отдельные проверки. [Результаты WSS](../../../../.planning/spikes/002-wss-https-edge/README.md#results) · [Манифест](../../../../.planning/spikes/MANIFEST.md)
- ECH проверялся в отдельном Go-процессе на loopback. Результат описывает локальный TLS и DNS HTTPS, IP назначения остаётся видимым. Интеграция ECH в EasyTier, измерения на реальном операторском тракте и распределение по разным AS остаются за пределами этих опытов. [Границы DPI-4](../../../../.planning/spikes/004-endpoint-ech/README.md#results)

## Origin

- 001 · Базовый транспортный стенд, независимые HTTPS и HTTP/3 контроли, правила запрета UDP, SHA-256 и повтор. [Материалы в пакете](../sources/001-dpi-baseline/README.md) · [Исходный опыт](../../../../.planning/spikes/001-dpi-baseline/README.md)
- 002 · Сравнение WSS-входов, контроль TLS, HTTP Upgrade, допуска overlay и двусторонней передачи. [Материалы в пакете](../sources/002-wss-https-edge/README.md) · [Исходный опыт](../../../../.planning/spikes/002-wss-https-edge/README.md)
- 004 · Локальные проверки отказа адреса, DNS HTTPS и ECH. [Материалы в пакете](../sources/004-endpoint-ech/README.md) · [Исходный опыт](../../../../.planning/spikes/004-endpoint-ech/README.md)
