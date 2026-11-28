#!/bin/bash
set -e

PY="./.venv/bin/python"
if [ ! -x "$PY" ]; then PY="python3"; fi

if [ $# -eq 0 ]; then
    # Полный автопрогон: тесты + шифрование/расшифровка файла + проверка подмены
    "$PY" tests.py

    echo ""
    echo "--- Демо CLI на файле (режим Encrypt-then-MAC) ---"
    KEY="133457799BBCDFF1"
    "$PY" cli.py enc etm test.txt test.enc "$KEY"
    "$PY" cli.py dec etm test.enc test_dec.txt "$KEY"
    diff -q test.txt test_dec.txt && echo "[OK] Файлы test.txt и test_dec.txt совпадают"

    # Портим 1 байт в test.enc и проверяем, что дешифровка откажет
    "$PY" -c "d = bytearray(open('test.enc','rb').read()); d[10] ^= 1; open('test.enc','wb').write(d)"
    echo "Пробуем расшифровать битый файл (должна быть ошибка MAC):"
    "$PY" cli.py dec etm test.enc test_dec.txt "$KEY" || echo "[OK] Битый файл отклонен"

    rm -f test.enc test_dec.txt
else
    "$PY" cli.py "$@"
fi