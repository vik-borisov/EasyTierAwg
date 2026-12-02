# Spike Manifest

## Ideas

### dpi-transport-resilience

Измерить, какие ограничения сети нарушают доставку через EasyTierAwg и какие изменения транспорта влияют на наблюдаемый результат. Начать с воспроизводимого стенда и независимых веб-контролей. [Исследование и гипотезы](../../docs/dpi-resilience-research-2026-12-02.md)

**Requirements**

- Закрепить ревизию и параметры сборки EasyTierAwg.
- Запускать эксперимент в изолированных Linux namespaces с синтетической нагрузкой.
- Проверять фактически выбранный транспорт и целостность доставки в обе стороны через TUN.
- Сравнивать чистый путь и полный запрет UDP с контрольными HTTPS и HTTP/3.

## Spikes

| # | Idea | Name | Type | Validates | Verdict | Tags |
|---|---|---|---|---|---|---|
| 001 | dpi-transport-resilience | [dpi-baseline](001-dpi-baseline/README.md) | standard | Чистый путь и запрет UDP дают измеримые исходы транспорта, контролей и двусторонней передачи через TUN. | VALIDATED | dpi, network, transport |
| 002 | dpi-transport-resilience | [wss-https-edge](002-wss-https-edge/README.md) | standard | Прямой WSS и строгий WSS за HTTPS-входом можно сравнить по доставке, ответам входа и видимому обмену при сетевых ограничениях. | VALIDATED | dpi, network, transport, wss |
| 003 | dpi-transport-resilience | [metadata-shaping](003-metadata-shaping/README.md) | standard | Сравнение сборок показывает изменение видимых метаданных, размеров и стоимости доставки на одном лабораторном пути. | PARTIAL | dpi, metadata, traffic-shape |
| 004 | dpi-transport-resilience | [endpoint-ech](004-endpoint-ech/README.md) | standard | Контролируемые проверки показывают, как адрес назначения и видимое имя влияют на отдельные этапы подключения, а поддерживаемый ECH-стек даёт проверить принятие ECH. | PARTIAL | dpi, endpoint, ech |
| 005 | dpi-transport-resilience | [udp-http3-controls](005-udp-http3-controls/README.md) | standard | Четыре UDP-транспорта прошли стендовые проверки доставки. Ответный QUIC Initial или Handshake отличает имитацию AWG от настоящего HTTP/3. | PARTIAL | dpi, awg, quic, h3 |
