# BoringSSL HPKE для лабораторного WSS с ECH

Патч применяется поверх исходников принятой буферизованной сборки `5bdc9a33…` на базе `f3aae41a`. Он добавляет выбор реализации HPKE в лабораторном режиме и измерительные метки. Обе ветки используют Rustls/Ring для TLS, ту же проверку CA и имени сервера и обязательное подтверждение ECH. BoringSSL выполняет X25519/HKDF-SHA256/AES-128-GCM с новым нативным контекстом для каждого рукопожатия. Для проверки пира действует прежний допуск EasyTier. [Исходная буферизованная сборка](../socket-profile/control/README.md) · [Патч](boringssl-hpke.patch)

Из корня EasyTier задайте `EASYTIER_BUFFERED_SOURCE` как каталог подготовленных исходников буферизованной сборки и проверьте применимость.

```bash
patch_path="$PWD/.planning/labs/02-wss/bench/boringssl-hpke/boringssl-hpke.patch"
git -C "$EASYTIER_BUFFERED_SOURCE" apply --check -p1 "$patch_path"
git -C "$EASYTIER_BUFFERED_SOURCE" apply -p1 "$patch_path"
```

Измеренный release ELF `aaa719539518b212ec36f106c148480cdeafc5b019847c0b3eaa8f05212a2c68` собран для `x86_64-unknown-linux-musl` на Rust 1.95.0 и Zig 0.14.1 с возможностями `default`, `mimalloc`, `amneziawg`, `wss-ech-lab`, `wss-ech-server-lab`. SHA-256 патча `4ea035f3d44784cb4373c8bc39492a1239023bca07314f9b27e51dd35a1fe534`. Для BoringSSL закреплены архивы `libssl.a` `8415e618…623ba` и `libcrypto.a` `1d96f1dd…88c1`.

В штатном лабораторном профиле при отсутствии `EASYTIER_LAB_WSS_HPKE` выбирается AWS-LC. Для нового варианта клиенту задают `EASYTIER_LAB_WSS_HPKE=boringssl` и штатный для стенда `EASYTIER_LAB_WSS_ECH_CONFIG` с совместимым списком ECH. Во время сравнения `EASYTIER_LAB_WSS_RNG_PREWARM=off`, сервер использует исходный буфер 16 КиБ и своё прежнее конфигурирование ECH. [Применение настроек ECH](../../client/README.md) · [Приёмка на VDSina](../../../../phases/02-ustoychivost-wss/02-VERIFICATION.md)
