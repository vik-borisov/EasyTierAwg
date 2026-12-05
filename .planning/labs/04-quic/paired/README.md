# Парное сравнение QUICv1 и QUICv2

Стенд запускает два экземпляра EasyTier в свежей ARM64 VM без сетевого адаптера. Он повторно использует закреплённые топологию, образ и профиль nDPI фазы 1. Вариант v1 запускается на историческом ELF, вариант v2 на ELF из [манифеста нативной сборки](../native/build.json). Значение версии в кандидате задано при сборке. Сравнение включает различия реализаций Quinn и входного обработчика EasyTier.

В пилоте есть одна пара в OFF и ON, а также восемь проверок допуска в OFF. Перед каждым режимом и после него проверяются HTTP, HTTP/3 и DNS. Два основных блока выполняют по десять пар на режим. В основном сравнении действует общий секрет сети, как в фазе 1. Результат строится по обеим квитанциям 256 КиБ, SHA-256, сокету QUIC, маршрутам TUN и дедлайну 4 с.

## Пересчёт

Команды выполняются из корня репозитория.

```bash
pair=.planning/labs/04-quic/paired
python3 -B "$pair/verify.py" --self-test
python3 -B "$pair/verify.py" --pilot "$pair/evidence"
python3 -B "$pair/verify.py" "$pair/evidence"
```

Для нового опыта задайте пути к закреплённым входам и отдельным каталогам вывода. Набор входов, расписание и их SHA-256 записываются при регистрации. Основные серии запускаются после независимого допуска пилота.

```bash
args=(--base "$QCOW2" --core "$BASECORE" --cli "$BASECLI" --candidate-core "$V2CORE"
      --h3-bin "$H3_BIN" --evidence "$EVIDENCE" --logs "$LOGS")
python3 -B "$pair/host.py" --register "${args[@]}"
python3 -B "$pair/host.py" --run pilot "${args[@]}"
python3 -B "$pair/host.py" --run block-1 "${args[@]}"
python3 -B "$pair/host.py" --run block-2 "${args[@]}"
python3 -B "$pair/verify.py" --write-result "$EVIDENCE"
```
