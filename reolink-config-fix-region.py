"""
reolink-config-fix-region — расшифровка и правка electron-store Reolink (совместимо с CryptoJS ~8.20.x).

Зависимость:
    pip install pycryptodome

Алгоритм: AES-256-CFB, segment_size=128 (CFB-128), IV UTF-8 из getAesIv(),
ключ = UTF-8(MD5(key_material).hexdigest().upper()) — 32 байта.
После расшифровки снимается ZeroPadding (хвостовые нулевые байты).

Импорт из другого кода (имя файла с дефисом — не обычный ``import``)::

    import importlib.util
    from pathlib import Path
    p = Path("reolink-config-fix-region.py")
    spec = importlib.util.spec_from_file_location("reolink_cfg", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    inner = mod.decrypt_store_file(Path("store.json"), "com.reolink.app")

CLI (cmd), правка storedRemoteConfigJson на месте, бэкап ``*.old_<дата>_<время>``::

    python reolink-config-fix-region.py fix-remote-config "%APPDATA%\\reolink\\<uuid>.json" <uuid> --launch-reolink
    python reolink-config-fix-region.py fix-remote-config --dry-run "C:\\path\\store.json" <uuid>

Без аргументов (только ``fix-remote-config``): справка подкоманды и режим по умолчанию —
поиск в ``%APPDATA%\\reolink\\`` всех ``*.json``, чьё имя (без расширения) похоже на UUID;
сначала ключ AES = это имя; если расшифровка не даёт UTF-8 JSON — пробуется поле ``key``
из ``%APPDATA%\\com.reolink.app.client`` (расшифровка материалом ``com.reolink.app``).
Если подходящих файлов несколько — выбор номером.

После успешной записи опция ``--launch-reolink`` запускает ``Reolink.exe`` (по умолчанию
``C:\\Program Files\\Reolink\\Reolink.exe``) в фоне; скрипт не ждёт завершения клиента.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from Crypto.Cipher import AES
except ImportError as e:  # pragma: no cover
    raise SystemExit(
        "Нужен пакет pycryptodome: pip install pycryptodome"
    ) from e

DEFAULT_IV = "bcswebapp1234567"
BLOCK = 16

# Клиент Reolink (Windows), запуск после успешного fix-remote-config с флагом --launch-reolink.
DEFAULT_REOLINK_EXE = Path(r"C:\Program Files\Reolink\Reolink.exe")

_UUID_STEM = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def default_reolink_store_dir() -> Path:
    ap = os.environ.get("APPDATA")
    if not ap:
        raise OSError("Переменная APPDATA не задана (типичный путь — только Windows).")
    return Path(ap) / "reolink"


def list_reolink_stores_uuid_named() -> list[Path]:
    """
    Все обычные файлы ``%APPDATA%\\reolink\\*.json``, у которых stem — строка в формате UUID
    (8-4-4-4-12 hex), без привязки к keyStore.
    """
    d = default_reolink_store_dir()
    if not d.is_dir():
        raise FileNotFoundError(f"Нет папки: {d}")
    hits = [p for p in d.glob("*.json") if p.is_file() and _UUID_STEM.match(p.stem)]
    if not hits:
        raise FileNotFoundError(
            f"В {d} нет файлов *.json с именем в формате UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."
        )
    return sorted(hits, key=lambda p: p.name.lower())


def _prompt_pick_reolink_store(paths: list[Path]) -> Path:
    print("Найдено несколько store-файлов с именем в формате UUID:")
    for i, p in enumerate(paths, 1):
        print(f"  {i}. {p.name}")
    nmax = len(paths)
    while True:
        raw = input(f"Какой файл исправить? Номер от 1 до {nmax}: ").strip()
        if not raw.isdigit():
            print("Введите целое число.")
            continue
        n = int(raw)
        if 1 <= n <= nmax:
            return paths[n - 1]
        print(f"Допустимо от 1 до {nmax}.")


def launch_reolink_detached(exe_path: Path) -> None:
    """
    Запустить Reolink и не ждать завершения (процесс отвязан от консоли на Windows).
    """
    exe_path = exe_path.expanduser()
    if not exe_path.is_file():
        print(f"Предупреждение: не найден исполняемый файл: {exe_path}", file=sys.stderr)
        return
    cwd = exe_path.parent
    try:
        kwargs: dict[str, Any] = {
            "args": [str(exe_path)],
            "cwd": str(cwd),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = (
                subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            )
        else:
            kwargs["start_new_session"] = True
            kwargs["close_fds"] = True
        subprocess.Popen(**kwargs)
        print(f"Запущен в фоне (без ожидания): {exe_path}")
    except OSError as e:
        print(f"Предупреждение: не удалось запустить Reolink: {e}", file=sys.stderr)


def pick_reolink_store_and_key_material() -> tuple[Path, str]:
    """
    Выбрать store в ``%APPDATA%\\reolink\\`` и первый кандидат материала ключа (= stem ``.json``).

    Фактический ключ AES для ``fix-remote-config`` может быть подставлен из keyStore,
    если расшифровка этим stem не удаётся.

    Один подходящий файл — сразу он; несколько — интерактивный выбор.
    """
    paths = list_reolink_stores_uuid_named()
    if len(paths) == 1:
        p = paths[0]
    else:
        p = _prompt_pick_reolink_store(paths)
    return p, p.stem


def derive_key_bytes(key_material: str) -> bytes:
    h = hashlib.md5(key_material.encode("utf-8")).hexdigest().upper()
    return h.encode("ascii")


def iv_bytes(iv_string: str = DEFAULT_IV) -> bytes:
    b = iv_string.encode("utf-8")
    if len(b) != BLOCK:
        raise ValueError(f"IV должен давать ровно {BLOCK} байт в UTF-8, сейчас {len(b)}")
    return b


def zero_pad(plain: bytes) -> bytes:
    n = (BLOCK - len(plain) % BLOCK) % BLOCK
    return plain + b"\x00" * n


def zero_unpad(data: bytes) -> bytes:
    return data.rstrip(b"\x00")


def encrypt_bytes(plain: bytes, key_material: str, iv_string: str = DEFAULT_IV) -> bytes:
    key = derive_key_bytes(key_material)
    iv = iv_bytes(iv_string)
    padded = zero_pad(plain)
    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
    return cipher.encrypt(padded)


def decrypt_bytes(cipher_bytes: bytes, key_material: str, iv_string: str = DEFAULT_IV) -> bytes:
    key = derive_key_bytes(key_material)
    iv = iv_bytes(iv_string)
    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
    return zero_unpad(cipher.decrypt(cipher_bytes))


def encrypt_b64(plain: bytes, key_material: str, iv_string: str = DEFAULT_IV) -> str:
    return base64.b64encode(encrypt_bytes(plain, key_material, iv_string)).decode("ascii")


def decrypt_b64(b64: str, key_material: str, iv_string: str = DEFAULT_IV) -> bytes:
    raw = base64.b64decode(b64)
    return decrypt_bytes(raw, key_material, iv_string)


def load_store(path: Path) -> dict[str, Any]:
    # utf-8-sig: допускает BOM (редирект в PowerShell часто пишет UTF-16/с BOM)
    return json.loads(path.read_text(encoding="utf-8-sig"))


def save_store(path: Path, obj: dict[str, Any]) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent="\t") + "\n", encoding="utf-8")


def decrypt_store_file(
    path: Path,
    key_material: str,
    iv_string: str = DEFAULT_IV,
    *,
    as_json: bool = True,
) -> Any:
    """Расшифровать поле data в JSON-файле electron-store."""
    outer = load_store(path)
    b64 = outer["data"]
    raw = decrypt_b64(b64, key_material, iv_string)
    text = raw.decode("utf-8")
    if as_json:
        return json.loads(text)
    return text


# keyStore клиента: имя файла store часто совпадает с UUID, но ключ AES может быть только в поле ``key``.
KEYSTORE_CLIENT_FILENAME = "com.reolink.app.client"
KEYSTORE_DECRYPT_MATERIAL = "com.reolink.app"


def _keystore_client_path() -> Path | None:
    ap = os.environ.get("APPDATA")
    if not ap:
        return None
    return Path(ap) / KEYSTORE_CLIENT_FILENAME


def try_read_keystore_store_key(iv_string: str = DEFAULT_IV) -> str | None:
    """Поле ``key`` из расшифрованного keyStore, или ``None`` если файла нет / ошибка."""
    p = _keystore_client_path()
    if p is None or not p.is_file():
        return None
    try:
        inner = decrypt_store_file(p, KEYSTORE_DECRYPT_MATERIAL, iv_string)
    except (OSError, KeyError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(inner, dict):
        return None
    k = inner.get("key")
    if isinstance(k, str):
        s = k.strip()
        return s or None
    return None


def decrypt_store_with_key_fallback(
    store_path: Path,
    primary_key: str,
    iv_string: str = DEFAULT_IV,
) -> tuple[Any, str]:
    """
    Расшифровать per-store JSON: сначала ``primary_key``, при ошибке UTF-8/JSON —
    поле ``key`` из ``%APPDATA%\\com.reolink.app.client`` (если отличается).

    Возвращает ``(inner, key_material)`` для последующего encrypt тем же ключом.
    """
    candidates: list[str] = [primary_key]
    alt = try_read_keystore_store_key(iv_string)
    if alt and alt not in candidates:
        candidates.append(alt)

    errors: list[str] = []
    for km in candidates:
        try:
            inner = decrypt_store_file(store_path, km, iv_string)
        except UnicodeDecodeError as e:
            errors.append(f"{km!r}: UTF-8 после расшифровки ({e})")
            continue
        except json.JSONDecodeError as e:
            errors.append(f"{km!r}: JSON ({e.msg})")
            continue
        except (KeyError, OSError, ValueError) as e:
            errors.append(f"{km!r}: {type(e).__name__}: {e}")
            continue
        if isinstance(inner, dict):
            return inner, km
        errors.append(f"{km!r}: внутри store не JSON-объект")

    raise ValueError(
        "Не удалось расшифровать store ни одним ключом:\n  "
        + "\n  ".join(errors)
        + "\nПередайте верный материал ключа вторым аргументом (часто совпадает с полем key в "
        "расшифрованном com.reolink.app.client)."
    )


def _normalize_blcc(value: str) -> str:
    """Убрать RU из списка стран в blcc (типично «IR,RU» → «IR»)."""
    return (
        value.replace(",RU", "")
        .replace(", RU", "")
        .replace("RU,", "")
        .replace("RU, ", "")
    )


def sanitize_stored_remote_config(inner: dict[str, Any]) -> bool:
    """
    Рекурсивно по всему внутреннему JSON store:
    в каждом dict удалить ключ ``ufl``;
    для строкового ``blcc`` убрать вхождения RU в списке через запятую.

    Отдельно: если ``storedRemoteConfigJson`` — строка с JSON, разобрать,
    поправить, записать обратно компактным dumps (клиент иногда хранит так).
    """
    return _sanitize_ufl_blcc_tree(inner)


def _sanitize_ufl_blcc_tree(obj: Any) -> bool:
    changed = False
    if isinstance(obj, dict):
        if "ufl" in obj:
            del obj["ufl"]
            changed = True
        blcc = obj.get("blcc")
        if isinstance(blcc, str):
            new_blcc = _normalize_blcc(blcc)
            if new_blcc != blcc:
                obj["blcc"] = new_blcc
                changed = True
        for k, v in list(obj.items()):
            if k == "storedRemoteConfigJson" and isinstance(v, str):
                try:
                    sub = json.loads(v)
                except json.JSONDecodeError:
                    pass
                else:
                    if _sanitize_ufl_blcc_tree(sub):
                        obj[k] = json.dumps(
                            sub, ensure_ascii=False, separators=(",", ":")
                        )
                        changed = True
            elif isinstance(v, (dict, list)) and _sanitize_ufl_blcc_tree(v):
                changed = True
    elif isinstance(obj, list):
        for it in obj:
            if _sanitize_ufl_blcc_tree(it):
                changed = True
    return changed


def fix_store_remote_config_inplace(
    store_path: Path,
    key_material: str,
    iv_string: str = DEFAULT_IV,
    *,
    dry_run: bool = False,
) -> tuple[Path | None, bool]:
    """
    Расшифровать store, применить sanitize_stored_remote_config,
    переименовать оригинал в ``<имя>.old_<YYYYMMDD_HHMMSS>``,
    записать зашифрованный JSON под исходным путём (шаблон внешних полей — из оригинала).

    Возвращает (путь_бэкапа_или_None_при_dry_run, было_ли_изменение_внутреннего_JSON).
    """
    store_path = store_path.resolve()
    if not store_path.is_file():
        raise FileNotFoundError(f"Нет файла: {store_path}")

    template = load_store(store_path)
    inner, key_used = decrypt_store_with_key_fallback(
        store_path, key_material, iv_string
    )
    if key_used != key_material:
        print(
            f"Примечание: ключ AES взят из keyStore ({KEYSTORE_CLIENT_FILENAME!r}, поле key), "
            f"расшифровка только по переданному ключу {key_material!r} не удалась.",
            file=sys.stderr,
        )

    changed = sanitize_stored_remote_config(inner)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup = store_path.with_name(f"{store_path.name}.old_{ts}")
    n = 0
    while backup.exists():
        n += 1
        backup = store_path.with_name(f"{store_path.name}.old_{ts}_{n}")

    if dry_run:
        print(f"[dry-run] бэкап был бы: {backup}")
        print(f"[dry-run] изменения в JSON: {'да' if changed else 'нет'}")
        return None, changed

    store_path.rename(backup)
    try:
        encrypt_store_file(store_path, inner, key_used, iv_string, template=template)
    except Exception:
        try:
            if store_path.exists():
                store_path.unlink()
        except OSError:
            pass
        backup.rename(store_path)
        raise
    return backup, changed


def encrypt_store_file(
    path_out: Path,
    inner_obj: Any,
    key_material: str,
    iv_string: str = DEFAULT_IV,
    template: dict[str, Any] | None = None,
) -> None:
    """
    Записать внешний JSON с зашифрованным полем data.
    Если передан template — сохраняются остальные ключи (__internal__ и т.д.).
    """
    plain = json.dumps(inner_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    b64 = encrypt_b64(plain, key_material, iv_string)
    if template is None:
        outer = {"data": b64, "__internal__": {"migrations": {"version": "8.20.6"}}}
    else:
        outer = dict(template)
        outer["data"] = b64
    save_store(path_out, outer)


def _cmd_decrypt(args: argparse.Namespace) -> None:
    inner = decrypt_store_file(Path(args.file), args.key, args.iv)
    if args.raw:
        if isinstance(inner, (dict, list)):
            print(json.dumps(inner, ensure_ascii=False, indent=2))
        else:
            print(inner)
    else:
        print(json.dumps(inner, ensure_ascii=False, indent=2))


def _cmd_encrypt(args: argparse.Namespace) -> None:
    inner = json.loads(Path(args.plain_json).read_text(encoding="utf-8-sig"))
    template = None
    if args.template:
        template = load_store(Path(args.template))
    encrypt_store_file(Path(args.out), inner, args.key, args.iv, template=template)
    print(f"Записано: {args.out}")


def _prompt_use_default_paths() -> bool:
    rdir = default_reolink_store_dir()
    line = input(
        "Искать store в стандартной папке Reolink?\n"
        f"  папка: {rdir}\n"
        "  условие: файлы *.json, имя без расширения — строка в формате UUID; "
        "ключ AES часто совпадает с этим именем, иначе будет попытка с полем key из "
        f"{KEYSTORE_CLIENT_FILENAME!r}\n"
        "  если таких файлов несколько — будет выбор номером.\n"
        "[Y/n]: "
    ).strip()
    return line == "" or line.lower() in ("y", "yes", "д", "да")


def _cmd_fix_remote_config(args: argparse.Namespace) -> None:
    file_s, key_s = args.file, args.key
    if file_s is None and key_s is None:
        fix_p = getattr(args, "_fix_subparser", None)
        if fix_p is not None:
            fix_p.print_help()
        else:
            print("fix-remote-config: нет справки подкоманды.", file=sys.stderr)
        print(file=sys.stderr)
        if not sys.stdin.isatty():
            raise SystemExit(
                "Укажите оба аргумента: файл store и UUID ключа, либо запустите в интерактивной консоли."
            )
        if not _prompt_use_default_paths():
            raise SystemExit("Отменено. Запустите снова с путём к store и UUID.")
        try:
            store_path, key_material = pick_reolink_store_and_key_material()
        except (OSError, FileNotFoundError, ValueError, KeyError, json.JSONDecodeError) as e:
            raise SystemExit(f"Не удалось выбрать store в папке reolink: {e}") from e
        print(f"Используются: store={store_path}\n           ключ AES (сначала пробуется): {key_material!r}")
    elif file_s is None or key_s is None:
        raise SystemExit(
            "Нужны оба аргумента: <файл store> <UUID ключа>, либо ни одного для запроса путей по умолчанию."
        )
    else:
        store_path, key_material = Path(file_s), key_s

    backup, changed = fix_store_remote_config_inplace(
        store_path,
        key_material,
        args.iv,
        dry_run=args.dry_run,
    )
    if args.dry_run:
        return
    print(f"Бэкап: {backup}")
    print(f"Изменения ufl/blcc: {'да' if changed else 'нет (перезапись тем же содержимым)'}")
    print(f"Записано: {store_path.resolve()}")
    if getattr(args, "launch_reolink", None):
        launch_reolink_detached(Path(args.launch_reolink))


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(
        description="reolink-config-fix-region: Reolink electron-store AES (совместимо с CryptoJS)"
    )
    p.add_argument("--iv", default=DEFAULT_IV, help=f"UTF-8 IV, по умолчанию {DEFAULT_IV!r}")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("decrypt", help="Файл store → JSON в stdout")
    d.add_argument("file", type=str, help="Путь к JSON с полем data (base64)")
    d.add_argument("key", type=str, help='Материал ключа: com.reolink.app или UUID из keyStore')
    d.add_argument("--raw", action="store_true", help="Не парсить внутренний JSON (редко нужно)")
    d.set_defaults(func=_cmd_decrypt)

    e = sub.add_parser("encrypt", help="Плоский JSON → зашифрованный store")
    e.add_argument("plain_json", type=str, help="Путь к расшифрованному JSON")
    e.add_argument("key", type=str, help="Тот же key_material, что для decrypt")
    e.add_argument("out", type=str, help="Куда записать внешний JSON")
    e.add_argument(
        "--template",
        type=str,
        default=None,
        help="Существующий store — взять __internal__ и прочее, заменить только data",
    )
    e.set_defaults(func=_cmd_encrypt)

    f = sub.add_parser(
        "fix-remote-config",
        help="Расшифровать store, убрать ufl и ,RU из blcc, бэкап .old_<дата>_<время>, записать под исходным именем",
    )
    f.add_argument(
        "file",
        nargs="?",
        default=None,
        help="Путь к зашифрованному store; если не указаны file и key — справка и запрос путей по умолчанию (Windows)",
    )
    f.add_argument(
        "key",
        nargs="?",
        default=None,
        help="Материал ключа (часто имя store без .json); вместе с file можно опустить для поиска в reolink",
    )
    f.add_argument(
        "--dry-run",
        action="store_true",
        help="Только показать имя бэкапа и факт изменений, не трогать файлы",
    )
    f.add_argument(
        "--launch-reolink",
        nargs="?",
        const=str(DEFAULT_REOLINK_EXE),
        default=None,
        metavar="EXE",
        help=(
            "После успешной записи store запустить клиент Reolink и сразу завершить скрипт "
            f"(без ожидания процесса). Флаг без пути: {DEFAULT_REOLINK_EXE}"
        ),
    )
    f.set_defaults(func=_cmd_fix_remote_config, _fix_subparser=f)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
