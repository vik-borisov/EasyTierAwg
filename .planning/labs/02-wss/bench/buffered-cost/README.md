# Бюджеты WSS с ECH и серверным буфером 16 КиБ

База — штатный строгий WSS из `f3aae41a`. Оба конца опытного плеча запускают ELF причинного контроля из 02-05. Опытный клиент требует принятого ECH и проверяет внутреннее DNS-имя по сертификату. Серверный буфер включается только в опытном плече. Перед замерами отдельная изолированная VM проверяет позитивные запуски и отказы с чужим CA, устаревшим ECHConfigList и неверным ключом peer. [Манифест сборки](../socket-profile/control/build.json) · [Квитанция допуска](../../evidence/buffered-cost/admission/result.json)

Две свежие VM выполняют зарегистрированные серии GSD 014. В основной серии 100 коротких и 5 больших пар, в повторе 20 коротких и 2 больших. Размеры 256 КиБ и 256 МиБ на каждое направление. У обоих плеч пары общие имя и сертификат, ключ peer и тестовый сетевой секрет. В каждом опыте сверяются два SHA-256, TUN и действующий WSS-сокет. У кандидата проверяются оба события принятия ECH и подтверждение буфера 16 КиБ для того же сокета. [Регистрация](../../evidence/buffered-cost/registration.json)

Используются прежние бюджеты. p95 задержки первого полезного байта должен составлять не более 125% базы, медианная полезная скорость — не менее 85%, медиана суммы внешних переданных байтов — не более 120%. Порог применяется без округления к каждой из четырёх комбинаций размера и серии. Для 5 и 2 объёмных пар p95 совпадает с максимумом.

## Пересчёт и повтор

Из корня EasyTier пересчитать опубликованные данные можно без запуска VM.

```bash
driver=.planning/labs/02-wss/bench/buffered-cost
evidence=.planning/labs/02-wss/evidence/buffered-cost
python3 -B "$driver/verify.py" --admission-only "$evidence"
python3 -B "$driver/verify.py" "$evidence"
```

Для нового опыта используйте копию проекта с пустым каталогом `.planning/labs/02-wss/evidence/buffered-cost`. Используются исходный ARM64 QCOW2, базовый и опытный release ELF, исторический CLI и средства запуска QEMU из исходной методики. Пути `BASELINE_BIN` и `BUFFERED_BIN` содержат `easytier-core` и `easytier-cli`.

```bash
python3 -B "$driver/admission/host.py" --base "$QCOW2" \
  --core "$BASELINE_BIN/easytier-core" --cli "$BASELINE_BIN/easytier-cli" \
  --candidate-core "$BUFFERED_BIN/easytier-core" --output "$ADMISSION_RUN"
args=(--base "$QCOW2" --main "$BASELINE_BIN" --candidate "$BUFFERED_BIN" --output "$RUN")
python3 -B "$driver/host.py" --register "${args[@]}"
python3 -B "$driver/host.py" --run "${args[@]}"
python3 -B "$driver/host.py" --pack --output "$RUN"
python3 -B "$driver/verify.py" --write-result "$evidence"
```
