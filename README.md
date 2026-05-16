# Volchara Desktop

Volchara - мульти ядерный прокси десктоп клиент на базе Xray-core, AmneziaWG (wireproxy-awg) и Sing-box.

## Установка из исходников

Проверьте последнюю версию на странице [репозитория](https://github.com/rsg245/volchara)/[Codeberg](https://codeberg.org/rsg245/volchara)

Все доступные бинарные файлы доступны на [странице релизов](https://github.com/rsg245/volchara/releases)/[Codeberg](https://codeberg.org/rsg245/volchara/releases)

## Dev build

```
cargo run
```


## Release Build

```
cargo build
```

```
cargo vendor
```

```
meson setup build -Dportable=true -Dvendoring=true -Dgpg-sign=true -Dsha256=true
```


```
meson compile -C build
```

### Флаги
- `-Dportable=true` - Portable версия (default=false)
- `-Dvendoring=true` - Использование pre-builded зависимостей Rust (default=false)
- `-Dgpg-sign=true` - OpenPGP (GPG v2) подпись выходного `.tar.gz` архива (default=false)
- `-Dsha256=true`-  Расчет контрольной суммы по sha256sums и вывод в файл `SHA256SUMS` (default=false)
