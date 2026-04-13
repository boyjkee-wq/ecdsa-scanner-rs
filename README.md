# ecdsa-scanner-rs

`ecdsa-scanner-rs` is a Rust Bitcoin ECDSA vulnerability scanner. It can analyze prepared signature datasets or fetch address activity from public explorers, reconstruct `r/s/z`, and run native attacks through the same Rust core.

---

## English

### What It Does

- Detects `nonce-reuse`
- Detects `polynonce`
- Detects `biased-nonce`
- Parses Bitcoin signatures from `P2PKH`, `P2WPKH`, and `P2SH-P2WPKH`
- Scans Bitcoin addresses through public explorer APIs
- Writes recovered keys to `found.txt` and `found.jsonl`

### Current Limits

- No Bitcoin Core RPC provider yet
- No legacy Python-only experimental attacks such as synthetic, half-half, or exact small-nonce

### Requirements

- Rust toolchain with `cargo`
- `curl` available in `PATH` for `scan-explorer`
- On Windows, the release build is `target\\release\\ecdsa-scan.exe`

### Build

```bash
cargo test
cargo build --release
```

### Core Commands

Analyze prepared signatures:

```bash
ecdsa-scan analyze signatures.json
```

Analyze canonical signature records:

```bash
ecdsa-scan scan --signatures-json records.json
```

Parse offline raw transactions and analyze them:

```bash
ecdsa-scan scan-rawtx --rawtx-json rawtx_requests.json
```

Scan a Bitcoin address through explorer APIs:

```bash
ecdsa-scan scan-explorer --address 1YourAddressHere
```

Emit JSON instead of human-readable output:

```bash
ecdsa-scan --json scan-explorer --address 1YourAddressHere
```

### Batch Scan On Windows

If `wallet.txt` is in the same directory as `ecdsa-scan.exe` and `run_wallet.bat`:

```powershell
.\run_wallet.bat
```

Or directly:

```powershell
Get-Content .\wallet.txt | ForEach-Object { .\ecdsa-scan.exe scan-explorer --address $_ }
```

### CLI Behavior

- Human-readable results go to `stdout`
- Runtime progress goes to `stderr`
- Short `PRIVATE KEY FOUND` alerts appear during live processing
- `--json` stays safe for piping because progress is not mixed into `stdout`

### Output Files

When a private key is recovered, `ecdsa-scan` writes:

- `found.txt` with the legacy compact text layout
- `found.jsonl` with one structured JSON object per recovered key

`found.txt` includes:

- target address
- recovered private key in hex
- compressed `P2PKH`
- uncompressed `P2PKH`
- nested `P2SH-P2WPKH`
- native `P2WPKH`

### Scanner Flow

`address -> explorer -> rawtx + prevouts -> parser -> canonical records -> attack core`

### Input Example

```json
[
  {
    "r": "6819641642398093696120236467967538361543858578256722584730163952555838220871",
    "s": "5111069398017465712735164463809304352000044522184731945150717785434666956473",
    "z": "4834837306435966184874350434501389872155834069808640791394730023708942795899",
    "pubkey": null
  }
]
```

### Exit Codes

- `0`: no vulnerabilities found
- `1`: vulnerabilities found
- `2`: input or runtime error

---

## Русский

### Что Делает Этот Инструмент

- Находит `nonce-reuse`
- Находит `polynonce`
- Находит `biased-nonce`
- Разбирает Bitcoin-подписи из `P2PKH`, `P2WPKH`, `P2SH-P2WPKH`
- Сканирует Bitcoin-адреса через публичные explorer API
- Пишет найденные ключи в `found.txt` и `found.jsonl`

### Текущие Ограничения

- Пока нет провайдера Bitcoin Core RPC
- Пока нет старых экспериментальных Python-атак вроде synthetic, half-half и exact small-nonce

### Что Нужно Для Запуска

- Установленный Rust toolchain с `cargo`
- `curl` в `PATH` для режима `scan-explorer`
- На Windows релизный бинарник лежит в `target\\release\\ecdsa-scan.exe`

### Сборка

```bash
cargo test
cargo build --release
```

### Основные Команды

Анализ готового файла с подписями:

```bash
ecdsa-scan analyze signatures.json
```

Анализ канонических signature records:

```bash
ecdsa-scan scan --signatures-json records.json
```

Оффлайн-разбор raw transaction и последующий анализ:

```bash
ecdsa-scan scan-rawtx --rawtx-json rawtx_requests.json
```

Сканирование Bitcoin-адреса через explorer API:

```bash
ecdsa-scan scan-explorer --address 1YourAddressHere
```

JSON-вывод вместо обычного текста:

```bash
ecdsa-scan --json scan-explorer --address 1YourAddressHere
```

### Пакетный Запуск На Windows

Если `wallet.txt` лежит рядом с `ecdsa-scan.exe` и `run_wallet.bat`:

```powershell
.\run_wallet.bat
```

Или напрямую:

```powershell
Get-Content .\wallet.txt | ForEach-Object { .\ecdsa-scan.exe scan-explorer --address $_ }
```

### Поведение CLI

- Основной результат идёт в `stdout`
- Прогресс работы идёт в `stderr`
- Во время обработки выводится короткое уведомление `PRIVATE KEY FOUND`
- `--json` можно безопасно отправлять дальше по пайпу, потому что прогресс не смешивается с `stdout`

### Файлы Результатов

Если приватный ключ реально восстановлен, `ecdsa-scan` создаёт:

- `found.txt` в привычном компактном legacy-виде
- `found.jsonl` в структурированном формате для автоматизации

В `found.txt` попадают:

- целевой адрес
- приватный ключ в hex
- compressed `P2PKH`
- uncompressed `P2PKH`
- nested `P2SH-P2WPKH`
- native `P2WPKH`

### Поток Сканера

`address -> explorer -> rawtx + prevouts -> parser -> canonical records -> attack core`

### Пример Входного JSON

```json
[
  {
    "r": "6819641642398093696120236467967538361543858578256722584730163952555838220871",
    "s": "5111069398017465712735164463809304352000044522184731945150717785434666956473",
    "z": "4834837306435966184874350434501389872155834069808640791394730023708942795899",
    "pubkey": null
  }
]
```

### Коды Выхода

- `0`: уязвимости не найдены
- `1`: уязвимости найдены
- `2`: ошибка входных данных или рантайма

---

## License

MIT
