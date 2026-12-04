# Образ Ubuntu для стенда DPI

`prepare.py` создаёт отдельную ARM64 VM в новом выходном каталоге. Гостю нужна сеть на время установки пакетов из Ubuntu Ports и OISF PPA. Для сравнительных запусков используется снимок полученного образа без сетевого адаптера.

## Подготовка входов

Для серии 4 декабря 2026 года сохранён [проверенный манифест образа](provision.json). SHA-256 в поле `image_sha256` позволяет идентифицировать подготовленный диск перед каждым запуском.

Загрузите в один каталог следующие файлы. Сохраните путь к нему в `INPUTS`. На macOS для воспроизведения нужны Python 3, QEMU, hdiutil и GnuPG.

| Файл | Источник |
| --- | --- |
| `noble.img`, `SHA256SUMS`, `SHA256SUMS.gpg` | [Ubuntu Noble ARM64](https://cloud-images.ubuntu.com/noble/current/). Образ называется `noble-server-cloudimg-arm64.img`. |
| `suricata-8.0.8.tar.gz`, `suricata-8.0.8.tar.gz.sig` | [Дистрибутив OISF](https://www.openinfosecfoundation.org/download/). Тот же архив исходников доступен как [orig.tar.gz из OISF PPA](https://ppa.launchpadcontent.net/oisf/suricata-stable/ubuntu/pool/main/s/suricata/suricata_8.0.8.orig.tar.gz). |
| `ubuntu.asc`, `oisf.asc`, `ppa.asc` | Открытые ключи из [Ubuntu keyserver](https://keyserver.ubuntu.com/). Отпечатки закреплены в программе и в гостевом сценарии. [Ключ Ubuntu Cloud](https://ubuntu.com/docs/public-images/public-images-how-to/verify-image-checksum/) · [Ключ релизов OISF](https://docs.suricata.io/en/suricata-8.0.8/verifying-source-files.html) · [Ключ PPA](https://api.launchpad.net/1.0/~oisf/+archive/ubuntu/suricata-stable) |

```sh
python3 -B .planning/labs/01-dpi/provision/prepare.py --inputs "$INPUTS" --output "$NEW_OUTPUT"
```

Программа проверяет подпись списка контрольных сумм, SHA-256 исходного образа и подпись релиза Suricata до запуска гостя. Внутри гостя APT проверяет подписанный индекс OISF для пакета `suricata=1:8.0.8-0ubuntu0`. Установка проверяет поддержку NFQ в исполняемом файле, доступность TUN и создание WireGuard-интерфейса и очереди в отдельном namespace. Итоговый файл `provision.json` содержит версию ядра, хеш бинарника, хеш пакета и хеш готового образа. Содержимое исходного каталога `current` и наборы пакетов Ubuntu со временем меняются. Точное повторение использует сохранённый готовый образ и его хеш.
