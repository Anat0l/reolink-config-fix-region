# reolink-config-fix-region

Утилиты для **расшифровки**, **шифрования** и **правки** зашифрованного electron-store клиента Reolink (Windows), в том числе удаления региональных полей вроде `ufl` / фрагмента `RU` в `blcc` внутри `storedRemoteConfigJson`.

Криптография совместима с **CryptoJS** в приложении Reolink (~8.20.x): AES-256-CFB (`segment_size=128`), IV `bcswebapp1234567`, ключ = UTF-8 строка `MD5(key_material).hexdigest().upper()` (32 байта).

> **Важно.** Только для **своих** резервных копий и законных целей. Авторы не связаны с Reolink; использование на свой риск. Не публикуйте в репозиторий реальные `*.json` из `%APPDATA%`, пароли и расшифрованные дампы.

## Требования

- **Python 3.10+** (используется синтаксис `str | None` и т.п.)
- Пакет: `pycryptodome` (см. `requirements.txt`)
- Для JS-скриптов: **Node.js** и локальный `crypto-js.min.js` (отдельный `npm install` не обязателен)

## Установка

```bash
cd reolink-config-fix-region
pip install -r requirements.txt
```

## Основной CLI (`reolink-config-fix-region.py`)

Общий вид:

```bash
python reolink-config-fix-region.py --help
python reolink-config-fix-region.py <подкоманда> ...
```

### `decrypt` — расшифровать store в stdout

```bash
python reolink-config-fix-region.py decrypt "C:\path\to\store.json" "KEY_MATERIAL"
```

- Для файла **keyStore** клиента: путь к `com.reolink.app.client`, ключ `com.reolink.app`.
- Для файла в `%APPDATA%\reolink\<uuid>.json`: ключ обычно UUID (как в поле `key` внутри расшифрованного keyStore); имя файла часто совпадает с UUID, но не всегда.

### `encrypt` — собрать зашифрованный store из плоского JSON

```bash
python reolink-config-fix-region.py encrypt plain.json "KEY_MATERIAL" out.json --template existing_store.json
```

`--template` желателен, чтобы сохранить `__internal__` и прочие поля обёртки.

### `fix-remote-config` — правка региона на месте

Явный путь и ключ:

```bash
python reolink-config-fix-region.py fix-remote-config "%APPDATA%\reolink\<uuid>.json" "<uuid>"
```

Проверка без записи:

```bash
python reolink-config-fix-region.py fix-remote-config --dry-run "%APPDATA%\reolink\<uuid>.json" "<uuid>"
```

**Интерактивно (Windows):** без `file` и `key` выводится справка подкоманды, затем вопрос про поиск в `%APPDATA%\reolink\` среди `*.json` с именем в формате UUID; при нескольких файлах — выбор номером. Если расшифровка по имени файла не удаётся, скрипт пробует поле `key` из `%APPDATA%\com.reolink.app.client`.

Оригинал перед записью переименовывается в `имя.json.old_YYYYMMDD_HHMMSS`.

После успешной записи можно **запустить клиент Reolink в фоне** (скрипт не ждёт его завершения):

```bash
python reolink-config-fix-region.py fix-remote-config "%APPDATA%\reolink\<uuid>.json" "<uuid>" --launch-reolink
```

Путь к `Reolink.exe` по умолчанию: `C:\Program Files\Reolink\Reolink.exe`. Свой путь:

```bash
python reolink-config-fix-region.py fix-remote-config "..." "<uuid>" --launch-reolink "D:\Programs\Reolink\Reolink.exe"
```

С `--dry-run` запуск клиента **не** выполняется.

## Node.js (`decrypt_once.js`, `try_iv.js`)

Один и тот же сценарий: расшифровка поля `data` с IV по умолчанию `bcswebapp1234567`.

```bash
node decrypt_once.js
node decrypt_once.js bcswebapp1234567 path/to/file.json com.reolink.app
node try_iv.js
```

По умолчанию читается `./data/com.reolink.app.client` (положите файл локально для тестов; **не коммитьте** реальные данные).

## Структура репозитория

| Файл | Назначение |
|------|------------|
| `reolink-config-fix-region.py` | CLI: `decrypt`, `encrypt`, `fix-remote-config`; функции для импорта через `importlib` (имя файла с дефисом) |
| `requirements.txt` | Зависимость Python |
| `decrypt_once.js` / `try_iv.js` | Проверка расшифровки в Node + CryptoJS |
| `crypto-js.min.js` | Библиотека CryptoJS для скриптов |

## Лицензия и CryptoJS

Укажите в репозитории свою лицензию проекта. Файл `crypto-js.min.js` относится к проекту [CryptoJS](https://github.com/brix/crypto-js) (лицензия проекта CryptoJS, обычно MIT) — сохраните совместимое уведомление при распространении.

## Публикация на GitHub

Кратко: создайте пустой репозиторий на GitHub, в каталоге проекта выполните `git init`, добавьте в первый коммит только отслеживаемые файлы (секреты и папку `data/` не коммитьте), `git remote add origin …`, `git push -u origin main`. Подробный чеклист держите у себя локально — файл `GITHUB.md` в `.gitignore` и **не должен** попадать в удалённый репозиторий.
