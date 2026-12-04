# nDPI в стенде QUIC

Изолированный образ содержит Ubuntu Noble ARM64, пакет `libndpi4.2t64` версии `4.2-2.1build1` и небольшой потребитель NFQUEUE. Он передаёт каждый IPv4 UDP-пакет штатной функции `ndpi_detection_process_packet` в контексте двустороннего потока. Подробности бинарной сборки фиксируются по фактически загруженной библиотеке. [Реализация классификатора QUIC в nDPI 4.2](https://github.com/ntop/nDPI/blob/4.2/src/lib/protocols/quic.c) · [API версии 4.2](https://github.com/ntop/nDPI/blob/4.2/src/include/ndpi_api.h.in) · [Пакет Ubuntu](https://launchpad.net/ubuntu/+source/ndpi/4.2-2.1build1)

**Правило.** Срабатывание требует одновременно класса `QUIC` в основном или прикладном протоколе и уровня `NDPI_CONFIDENCE_DPI` (4). Модуль nDPI создаётся заново для каждой попытки с полным набором штатных распознавателей. Сравнение OFF/ON использует одинаковый набор. OFF пропускает пакеты, ON отбрасывает пакеты с совпадением. После успешной отправки вердикта в ядро сохраняются точный пакет, его SHA-256, пятёрка потока, класс и уверенность движка, монотонная метка отправки вердикта. На одну попытку зарезервировано до 256 двусторонних потоков. Ошибка разбора, превышение лимита либо потеря сообщений ядра завершает процесс с ошибкой.

## Подготовка

Из Git-корня клонировать первоначальный стенд через `stage.py`. Пакетная стадия обращается к подписанным репозиториям Ubuntu. Для стадии сборки нужны сохранённые `Release`, `Release.gpg`, `universe/source/Sources.xz` и `ndpi_4.2-2.1build1.dsc`; имена в каталоге входов — `Release`, `Release.gpg`, `Sources.xz`, `ndpi.dsc`. [Релиз Noble](https://ports.ubuntu.com/ubuntu-ports/dists/noble/) · [Описание исходного пакета](https://ports.ubuntu.com/ubuntu-ports/pool/universe/n/ndpi/ndpi_4.2-2.1build1.dsc)

```sh
tool=.planning/labs/01-dpi/quic-dpi/stage.py
python3 -B "$tool" --stage packages --base "$SURICATA_BASE" --output "$NEW_PACKAGES_DIR"
python3 -B "$tool" --stage build --base "$NEW_PACKAGES_DIR/guest.qcow2" --source-index "$SOURCE_INDEX" --output "$NEW_BUILD_DIR"
```

Сборка выполняется внутри гостя с отключённым NIC; `gpgv` проверяет подпись Ubuntu, затем проверяющий связывает хеш индекса исходников и контрольные суммы комплекта nDPI с подписанным списком. Внутри отдельного network namespace проверяются известный HTTP/3 Initial из архива GSD 005 и обычный DNS-запрос на одном порту. Сопоставляются вердикты, реальные исходы UDP-приёмника и хеши записей. Это проверка подключения классификатора к очереди. Живой HTTP/3-сеанс, DNS-контроль и EasyTier QUIC требуют отдельного прогона стенда.

Переносимые `provision.json` и `classifier-lock.json` берутся из успешно завершившегося каталога сборки. Образ, пакеты и временные артефакты подготовки размещаются вне Git.

В [манифесте](provision.json) поле `source` содержит версию и SHA-256 исходных архивов nDPI из подписанного индекса Ubuntu. Поле `source_sha256` идентифицирует скомпилированный `adapter.c`, а унаследованное поле `source_commit` относится к Suricata в [исходном образе](../provision/provision.json). [Версия классификатора и бинарные хеши](classifier-lock.json)
