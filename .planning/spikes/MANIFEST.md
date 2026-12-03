# Spike Manifest

## Ideas

### dpi-transport-resilience

Выяснить, какие современные методы повышения устойчивости к DPI применимы к EasyTierAwg. Проверить через GSD Core, какой метод повышает долю успешных двусторонних передач через TUN по сравнению с `main`. Выбирать гипотезу по наблюдаемой причине сбоя и результатам GSD 001–012. [Исследование и гипотезы](../../docs/dpi-resilience-research-2026-12-02.md)

Кандидат проходит проверку для `main`, когда выполнены оба условия.

1. На стенде с воспроизводимым сетевым сбоем доля успешных двусторонних передач через TUN выше базовой минимум на 20 процентных пунктов в каждой из двух серий — основной и независимой повторной.
2. На чистом стендовом пути при одинаковой нагрузке полезная скорость составляет не менее 85% от `main`, p95 времени до первого полезного байта — не более 125%, объём внешнего трафика — не более 120%.

**Requirements**

- Закрепить ревизию и параметры сборки EasyTierAwg.
- Запускать эксперимент в изолированных Linux namespaces с синтетической нагрузкой.
- Проверять фактически выбранный транспорт и целостность доставки в обе стороны через TUN.
- Сравнивать чистый путь и полный запрет UDP с контрольными HTTPS и HTTP/3.
- Для DPI-3 проверить Chromium и EasyTier на общем WSS-входе, сопоставить TLS и обмен после Upgrade на отложенных сессиях.
- Измерить вклад padding и изменения заголовка допуска по отдельности. Для TCP и WSS проверить бюджеты по p95 старта, полезной скорости и внешним байтам на коротких и объёмных передачах.

## Spikes

| # | Idea | Name | Type | Validates | Verdict | Tags |
|---|---|---|---|---|---|---|
| 001 | dpi-transport-resilience | [dpi-baseline](001-dpi-baseline/README.md) | standard | Чистый путь и запрет UDP дают измеримые исходы транспорта, контролей и двусторонней передачи через TUN. | VALIDATED | dpi, network, transport |
| 002 | dpi-transport-resilience | [wss-https-edge](002-wss-https-edge/README.md) | standard | Прямой WSS и строгий WSS за HTTPS-входом можно сравнить по доставке, ответам входа и видимому обмену при сетевых ограничениях. | VALIDATED | dpi, network, transport, wss |
| 003 | dpi-transport-resilience | [metadata-shaping](003-metadata-shaping/README.md) | standard | Сравнение сборок показывает изменение видимых метаданных, размеров и стоимости доставки на одном лабораторном пути. | PARTIAL | dpi, metadata, traffic-shape |
| 004 | dpi-transport-resilience | [endpoint-ech](004-endpoint-ech/README.md) | standard | Контролируемые проверки показывают, как адрес назначения и видимое имя влияют на отдельные этапы подключения, а поддерживаемый ECH-стек даёт проверить принятие ECH. | PARTIAL | dpi, endpoint, ech |
| 005 | dpi-transport-resilience | [udp-http3-controls](005-udp-http3-controls/README.md) | standard | Четыре UDP-транспорта прошли стендовые проверки доставки. Ответный QUIC Initial или Handshake отличает имитацию AWG от настоящего HTTP/3. | PARTIAL | dpi, awg, quic, h3 |
| 006 | dpi-transport-resilience | [field-http3-controls](006-field-http3-controls/README.md) | comparison | Подготовлена проверка полевых пар. Доступная точка с воспроизводимым сбоем отсутствует, собрано 0 пар. | PARTIAL | dpi, field, h3 |
| 007 | dpi-transport-resilience | [awg-linux-interop](007-awg-linux-interop/README.md) | standard | Движок WireSock и upstream Go передали данные после rekey. С бинарником EasyTier Go завершил AWG-рукопожатие, число overlay-соединений равно нулю. | VALIDATED | awg, linux, interop |
| 008 | dpi-transport-resilience | [http3-quic-versions](008-http3-quic-versions/README.md) | comparison | Независимый HTTP/3-контроль подтвердил QUICv1 и QUICv2 по UDP-заголовкам, HTTP 200 и хешу тела. | VALIDATED | quic, h3 |
| 009 | dpi-transport-resilience | [browser-wss](009-browser-wss/README.md) | comparison | В 80 WSS-соединениях EasyTier и 500 браузерных сессиях результат зависел от ревизии и размеров сообщений приложения. Перенос на сети операторов открыт. | PARTIAL | dpi, wss, chromium, metadata |
| 010 | dpi-transport-resilience | [padding-admission](010-padding-admission/README.md) | standard | Padding добавил по медиане 3,6% байтов TCP и 5,4% WSS. На 90 кадрах допуска число ненулевых полей peer ID снизилось со 159 до 0. | VALIDATED | dpi, padding, transport, metadata |
| 011 | dpi-transport-resilience | [transport-cost](011-transport-cost/README.md) | comparison | Все 508 измерений TCP и WSS завершились успешно, обе серии уложились в бюджет. Дополнительно прошли 4 передачи по 4 ГиБ в каждую сторону. | VALIDATED | dpi, cost, tcp, wss |
| 012 | dpi-transport-resilience | [wss-version-compat](012-wss-version-compat/README.md) | comparison | Поочерёдное обновление WSS с `33aa1cec` на `97754601` прерывает связь. Обе смешанные пары прошли HTTP 101 в 5/5 попыток и образовали туннель в 0/5. Обе однородные пары доставили данные в 5/5. | INVALIDATED | wss, admission, interop, upgrade |
| 013 | dpi-transport-resilience | [wss-address-recovery](013-wss-address-recovery/README.md) | comparison | При частичном отказе двухадресного WSS-входа кандидат доставил данные в 60/60 против 31/60 на `main`. Все 254 передачи чистого профиля прошли, три бюджета выполнены. Полевых пар 0. | VALIDATED (лаборатория) | wss, dns, reachability, cost |
| 014 | dpi-transport-resilience | [merged-wss](014-merged-wss/README.md) | comparison | На `f3aae41a` получены 40/40 и 20/20 доставок за 4 с против 17/40 и 9/20 до PR #3. На чистом пути прошли 254/254 передачи и три бюджета. Три отрицательных контроля остановились до прикладной доставки. | VALIDATED (лаборатория) | wss, dns, reachability, cost |
| 016 | dpi-transport-resilience | [awg-interop-boundaries](016-awg-interop-boundaries/README.md) | comparison | 52/52 сценария Linux VM дали ожидаемые результаты. На `f3aae41a` EasyTier ↔ EasyTier доставил данные во всех четырёх сочетаниях профиля и семейства IP. Со штатным Go прошло AWG-рукопожатие, overlay-соединений 0. | VALIDATED (лаборатория) | awg, interop, ipv6, mtu, rekey |
| 018 | dpi-transport-resilience | [h3-capability](018-h3-capability/README.md) | comparison | Штатный QUIC-стек передал данные по QUICv1 и вернул `UnsupportedVersion` для v2. Отдельный HTTP/3-стенд проверил обе версии и обмен H3 DATAGRAM. Обработчик CONNECT-UDP вернул HTTP 501. | PARTIAL | quic, h3, masque |
| 019 | dpi-transport-resilience | [admission-compat](019-admission-compat/README.md) | comparison | При холодном подключении на каждом из TCP и WSS обе однородные пары доставили данные в 5/5, обе смешанные — в 0/5. Формат допуска кандидата несовместим со штатным. | INVALIDATED | admission, privacy, compatibility, upgrade |
| 020 | dpi-transport-resilience | [metadata-controls](020-metadata-controls/README.md) | comparison | В 96 новых Chromium WSS-сессиях проверены признаки из GSD 009. При первом 64-байтовом сообщении правило «87 байт» дало 24/24 ложных срабатывания. Серия охватывает один хост и две браузерные сборки. | VALIDATED (контрольная выборка) | dpi, metadata, chromium, wss |
| 022 | dpi-transport-resilience | [ech-tls-capability](022-ech-tls-capability/README.md) | comparison | В трёх штатных конфигурациях WSS зафиксированы открытое внутреннее имя и `NotOffered`. Rustls-контроль предложил ECH, отдельный Go-стенд прошёл 21/21 проверку. | PARTIAL | dpi, tls, ech |
