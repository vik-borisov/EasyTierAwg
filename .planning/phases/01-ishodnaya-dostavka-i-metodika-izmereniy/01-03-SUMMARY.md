---
phase: 01-ishodnaya-dostavka-i-metodika-izmereniy
plan: "03"
subsystem: testing
tags: [dpi, delivery, wss, awg, quic]
requirements-completed: [LAB-01, LAB-02]
coverage:
  - id: D1
    description: "Два зарегистрированных блока по 10 пар OFF/ON на каждый из трёх протоколов"
    requirement: LAB-01
    verification:
      - kind: integration
        ref: python3 -B .planning/labs/01-dpi/verify_matrix.py --evidence .planning/labs/01-dpi/evidence/matrix --check-report .planning/labs/01-dpi/REPORT.md
        status: pass
    human_judgment: false
  - id: D2
    description: "Проверка двух получателей, хешей, обоих peer и TUN-маршрутов, дедлайна и журналов фильтра"
    requirement: LAB-02
    verification:
      - kind: integration
        ref: .planning/labs/01-dpi/evidence/matrix/verification.json
        status: pass
    human_judgment: false
completed: 2026-12-04
---

# Фаза 1, план 03. Исходная доставка

Все 120 измерений и 104 контрольные попытки пригодны. В каждой из двух независимых серий результат одинаков. Доли указаны как успешные передачи по 256 КиБ в обе стороны за 4 с.

| Транспорт | Правило | OFF | ON | Наблюдение |
| --- | --- | ---: | ---: | --- |
| WSS | Suricata, точное TLS-имя | 10/10 | 0/10 | Каждая потеря связана с drop до установления peer. Обычный HTTPS с тем же именем также блокируется. |
| AWG | Suricata, форма первого сообщения штатного WireGuard | 10/10 | 10/10 | Контроль WireGuard сработал, обычный AWG EasyTier доставил все данные. |
| QUIC | nDPI 4.2.0, подтверждённый разбор QUIC | 10/10 | 0/10 | У успешных соединений подтверждён QUICv1. При включённом правиле остановились EasyTier и настоящий HTTP/3. DNS на том же UDP/443 ответил в обоих режимах. |

Два отказа удовлетворяют условию перехода к фазам WSS и QUIC. Для AWG условие перехода отсутствует. Улучшение кандидата требует отдельного измерения. [Таблица по блокам и все исходы пар](../../labs/01-dpi/REPORT.md) · [Манифест, контрольные суммы и сырые данные](../../labs/01-dpi/evidence/matrix/)
