---
phase: 01-ishodnaya-dostavka-i-metodika-izmereniy
type: phase-patterns
date: 2026-12-04
---

# Проверенные компоненты для фазы 1

| Участок | Откуда взять | Что потребуется в фазе 1 |
|---|---|---|
| VM, доставка входов, извлечение данных | Лаунчер 001 использует снимок диска, ISO, сериализацию результатов через serial и извлечение архива. [run_vm.py](../../spikes/001-dpi-baseline/run_vm.py) | Добавить в входной манифест автономный комплект Suricata, конфигурацию и правила. Перед серией подтвердить `-nic none`, отсутствие внешнего маршрута, наличие TUN и NFQUEUE в госте. |
| Пара EasyTier, TUN и внешнее соединение | `node_config`, `active_tunnels` и `probe_transport` в 001 и независимый проверяющий скрипт. [run_lab.py](../../spikes/001-dpi-baseline/run_lab.py) · [verify_evidence.py](../../spikes/001-dpi-baseline/verify_evidence.py) | Включить между узлами третий namespace. Привязать внешнюю пятёрку к CLI, pcap и EVE, сохранить обе суммы TUN и стадию при отказе. В 001 запрет UDP применялся ко всему трафику UDP. |
| Идентификация исходной сборки | `record_build.py` записывает происхождение бинарников. `merged-build.json` содержит точную ревизию, features, Cargo.lock и хеши ELF. [record_build.py](../../spikes/014-merged-wss/record_build.py) · [merged-build.json](../../spikes/014-merged-wss/evidence/merged-build.json) | Перед запуском сверить оба ELF по `executables` выбранного манифеста. При новой сборке из той же ревизии использовать процедуру 01-01. Передать хеши в гостевой и итоговый манифесты. |
| Тесты WSS | Стенд 014 сравнивал `33aa1cec` и `f3aae41a`, учитывал доставку при потере SYN на одном адресе и отдельно оценивал цену на чистом пути. [bench.py](../../spikes/014-merged-wss/bench.py) · [итоги 014](../../spikes/014-merged-wss/README.md) | Для измерения DPI закрепить маршрут, исходный WSS и имя `wss.dpi.test`. Событие SID по имени интерпретировать вместе с HTTPS-контролем, обеими суммами TUN и фактическим транспортом. |
| AWG, реальные узлы | 016 запускал пары EasyTier ↔ EasyTier, фиксировал конфигурацию и сверял SHA-256 в обе стороны. [run_current.py](../../spikes/016-awg-interop-boundaries/run_current.py) · [verify_current.py](../../spikes/016-awg-interop-boundaries/verify_current.py) | Сохранять предъявленные профили обоих EasyTier. Независимый штатный WireGuard подтверждает работу SID. Попытка с установленным AWG-handshake, но без допуска overlay завершается на стадии допуска. |
| HTTP/3 рядом с EasyTier QUIC | В 001 есть HTTP/3-клиент для автономного гостя, 018 проверил версии, ALPN и обмен по потоку. [Контроль 001](../../spikes/001-dpi-baseline/h3-control/src/main.rs) · [результаты 018](../../spikes/018-h3-capability/README.md) | Запускать настоящий HTTP/3-контроль отдельно от `quic://` EasyTier. По EasyTier сохранять версию из внешнего обмена, состояние peer, маршрут и TUN. Для отказа до согласования записать стадию и видимую предложенную версию. |
| Время и стоимость | 014 запускает вычисления по сохранённым `matrix.tar.gz`, `cost.tar.gz`, `controls.tar.gz`; 013 проверяет пары на чистом пути. [evaluate.py](../../spikes/014-merged-wss/evaluate.py) · [clean_verify.py](../../spikes/013-wss-address-recovery/clean_verify.py) · [контрольные суммы](../../spikes/014-merged-wss/evidence/SHA256SUMS) | Проверить входные архивы, пересчитать в отдельных временных каталогах, сверить абсолютные числа, знаменатели и отношения с `verification.json`. Отличать четыре исторические группы по 100/5 и 20/2 пар от новой матрицы LAB-01. |

Новые данные должны содержать идентификатор попытки и блока, выбранный транспорт и наблюдаемый внешний поток, ссылку на EVE/pcap, обе квитанции доставки и монотонные времена. Контрольные HTTP, HTTP/3, UDP и WireGuard передачи имеют свои идентификаторы и не увеличивают знаменатель попыток EasyTier.
