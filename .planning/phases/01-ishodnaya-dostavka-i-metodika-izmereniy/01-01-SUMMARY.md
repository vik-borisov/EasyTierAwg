---
phase: 01-ishodnaya-dostavka-i-metodika-izmereniy
plan: "01"
subsystem: testing
tags: [dpi, suricata, ndpi, pilot]
coverage:
  - id: D1
    description: "Два откалиброванных лабораторных профиля с проверяемыми вердиктами и двусторонними захватами"
    requirement: LAB-01
    verification:
      - kind: integration
        ref: python3 -B .planning/labs/01-dpi/check.py --controls .planning/labs/01-dpi/evidence/pilot --profiles wss awg
        status: pass
      - kind: integration
        ref: python3 -B .planning/labs/01-dpi/check.py --controls .planning/labs/01-dpi/evidence/pilot-quic --profiles quic
        status: pass
    human_judgment: false
completed: 2026-12-04
---

# Фаза 1, план 01. Проверка стенда и правил

В двух изолированных профилях допущены к основной серии WSS, обычный AWG и QUIC исходной Linux ARM64-сборки `f3aae41a`. Маршрут идёт через отдельный Linux namespace с inline-фильтром. Для каждого режима сохранены результаты приложений, захваты с двух сторон фильтра и решение по пакету. Успех EasyTier требует 256 КиБ в обе стороны за 4 с с двумя SHA-256, ожидаемого транспорта и маршрута через TUN. [Манифест сборки](../../spikes/014-merged-wss/evidence/merged-build.json)

| Профиль | Прикладные контроли | Проверка EasyTier |
| --- | --- | --- |
| Suricata 8.0.8, WSS и AWG | Прошли 18/18. Проверены HTTP, HTTPS с целевым, другим и похожим именем, штатный WireGuard и нейтральный UDP. | WSS доставил данные в OFF. В ON зарегистрирован drop TLS по заданному имени. |
| nDPI 4.2.0, QUIC | Прошли 8/8. Обычный HTTP/3 доставлен в OFF и остановлен в ON. Полный DNS-запрос и ответ прошли через UDP/443 в обеих ветках. | Штатный QUIC доставил данные в OFF. В ON зарегистрированы drop до установления peer-соединения. |

Первый профиль Suricata для QUIC дал ложное срабатывание на DNS. Поэтому по решению D-03 отдельно проверен открытый классификатор с теми же контрольными приложениями. Сохранены первоначальные результаты и все попытки принятого пилота. [Первый диагностический пилот](../../labs/01-dpi/evidence/pilot01-diagnostic/README.md) · [Повтор на Suricata](../../labs/01-dpi/evidence/pilot02-diagnostic/README.md) · [Допуск WSS/AWG](../../labs/01-dpi/evidence/pilot/README.md) · [Допуск QUIC](../../labs/01-dpi/evidence/pilot-quic/README.md)

Условие воспроизводимости для каждого исходного транспорта проверяется в плане 01-03 по двум заранее зарегистрированным блокам. [Решения фазы](01-CONTEXT.md) · [План основной серии](01-03-PLAN.md)
