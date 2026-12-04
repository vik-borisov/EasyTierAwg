---
phase: 01-ishodnaya-dostavka-i-metodika-izmereniy
plan: "02"
subsystem: testing
tags: [measurement, wss, cost]
requirements-completed: [COST-01]
key-files:
  created:
    - .planning/labs/01-dpi/replay_cost.py
    - .planning/labs/01-dpi/cost-reference.json
coverage:
  - id: D1
    description: "Пересчёт стоимости из архивных наблюдений GSD 014 и независимая сверка с сохранённым результатом"
    requirement: COST-01
    verification:
      - kind: integration
        ref: python3 -B .planning/labs/01-dpi/replay_cost.py --check .planning/labs/01-dpi/cost-reference.json
        status: pass
      - kind: unit
        ref: python3 -B .planning/labs/01-dpi/replay_cost.py --self-test
        status: pass
    human_judgment: false
completed: 2026-12-04
---

# Фаза 1, план 02. Проверка методики COST-01

Из трёх архивов GSD 014 повторно вычислен результат для двух сборок WSS на чистом пути. Проверены контрольные суммы шести исходных файлов. Запуск существующего `evaluate.py` по извлечённым записям воспроизвёл весь исторический `verification.json`. Из него выделены четыре группы измерений. [Архивы и исходный отчёт](../../spikes/014-merged-wss/evidence/) · [Пересчитанный результат](../../labs/01-dpi/cost-reference.json)

| Серия и объём на направление | Пар | База, доставок | Сборка, доставок | p95 первого байта | Медиана полезной скорости | Медиана внешних байтов |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Основная, 256 КиБ | 100 | 100/100 | 100/100 | 100,44% | 100,25% | 99,74% |
| Основная, 256 МиБ | 5 | 5/5 | 5/5 | 101,08% | 99,99% | 99,94% |
| Повтор, 256 КиБ | 20 | 20/20 | 20/20 | 98,56% | 104,99% | 99,93% |
| Повтор, 256 МиБ | 2 | 2/2 | 2/2 | 100,94% | 100,93% | 99,98% |

База — `33aa1cec`, сравниваемая сборка — `f3aae41a`. В каждом столбце метрик указано отношение сборки к базе. Проверку прошли 12 из 12 бюджетов до округления значений. Границы для времени, скорости и внешних байтов составляют ≤125%, ≥85% и ≤120%. В двух объёмных выборках p95 равен максимальному наблюдению при пяти и двух парах. Результат подтверждает методику фазы 1. Для оценки будущих изменений транспорта нужны их собственные измерения.

## Повторная проверка

Команды выполняются из Git-корня без запуска VM. Все три завершились успешно. Самопроверка выявила изменение архива, пропущенную пару и подмену эталона.

```sh
python3 -B .planning/labs/01-dpi/replay_cost.py --self-test
python3 -B .planning/labs/01-dpi/replay_cost.py --output .planning/labs/01-dpi/cost-reference.json
python3 -B .planning/labs/01-dpi/replay_cost.py --check .planning/labs/01-dpi/cost-reference.json
```

SHA-256 сохранённого эталона — `0d43c9038238b5b9f6148dcc0fcc94cd97f4373bd677bc6696622a8187257faa`.
