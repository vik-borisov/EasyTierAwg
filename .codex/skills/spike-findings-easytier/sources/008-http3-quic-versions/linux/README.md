# HTTP/3 по QUICv1 и QUICv2 в Ubuntu ARM64

Лаунчер выполняет тот же [матрицный тест](../compare.py) внутри одноразовой Ubuntu Noble ARM64 VM. QEMU запускает базовый QCOW2 в режиме snapshot и отключает виртуальный сетевой адаптер. Перед тестом гость проверяет, что доступен только loopback и нет маршрутов по умолчанию. Все Python-зависимости поступают с хоста через read-only ISO.

## Повторение

Из Git-корня на macOS с QEMU AArch64, Python 3 и `jq` выполните команды ниже. Передайте локальный Ubuntu Noble ARM64 cloud image в формате QCOW2.

```sh
spike=".planning/spikes/008-http3-quic-versions/linux"
wheels="$(mktemp -d)"
python3 -m pip --isolated --disable-pip-version-check download \
  --index-url https://pypi.org/simple --only-binary=:all: --no-deps \
  --implementation cp --python-version 312 --abi cp312 --abi abi3 \
  --platform manylinux_2_34_aarch64 --platform manylinux_2_28_aarch64 \
  --platform manylinux_2_17_aarch64 --platform manylinux2014_aarch64 \
  --require-hashes -r "$spike/requirements-linux-arm64-cp312.txt" --dest "$wheels"
python3 -B "$spike/run_linux_vm.py" \
  --base /path/to/noble-server-cloudimg-arm64.img \
  --wheels "$wheels" \
  --output /path/to/new-dpi008-vm-run
```

Лаунчер сверяет SHA-256 всех ISO-зависимостей с lock-файлом. В госте последовательно запускаются основная серия из 12 попыток на совпадающую версию с seed `20261202` и повторная из шести с seed `20261203`. Каждая серия независимо запускает сервер и создаёт свой сертификат. Обе включают два отрицательных контроля несовместимых версий.

Захваченные на loopback признаки выводятся в `evidence/main.json` и `evidence/replay.json`. После извлечения архив проверяется по SHA-256. На хосте [независимые правила jq](../verify.jq) сверяют согласованную версию, ответный CID, ALPN `h3`, HTTP 200 и SHA-256 тела. Для несовместимых версий они проверяют ответ Version Negotiation и отсутствие HTTP-ответа.

## Результаты

Linux `6.8.0-147-generic` ARM64, glibc 2.39, Python 3.12.3, `aioquic 1.3.0`. У гостя был только интерфейс `lo`. Образ Ubuntu Noble QCOW2 имел SHA-256 `50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e`. [Окружение гостя](../../../../../../.planning/spikes/008-http3-quic-versions/linux/evidence/guest-environment.txt)

| Серия | HTTP/3 по QUICv1 | HTTP/3 по QUICv2 | Ожидаемые отказы несовместимых пар |
|---|---:|---:|---:|
| Основная | 12/12 | 12/12 | 2/2 |
| Повторная | 6/6 | 6/6 | 2/2 |

Все 36 HTTP/3-ответов содержали 262 144 байта с SHA-256 `5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c`. Обе серии прошли независимую проверку. Результат относится к автономному `aioquic`-контролю на IPv4 loopback. [Основная серия](../../../../../../.planning/spikes/008-http3-quic-versions/linux/evidence/main.json) · [Повторная](../../../../../../.planning/spikes/008-http3-quic-versions/linux/evidence/replay.json) · [Проверка](../../../../../../.planning/spikes/008-http3-quic-versions/linux/evidence/verification.json) · [Контрольные суммы](../../../../../../.planning/spikes/008-http3-quic-versions/linux/evidence/SHA256SUMS)
