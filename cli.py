import os
import secrets
import sys
import main


# Временная заглушка вывода, чтобы при множественных вызовах K() и des_block() не забивать консоль
def run_quiet(func, *args, **kwargs):
    old_out = sys.stdout
    devnull = open(os.devnull, "w")
    sys.stdout = devnull
    try:
        return func(*args, **kwargs)
    finally:
        sys.stdout = old_out
        devnull.close()


# Добиваем байты файла до кратности 8 по PKCS#7 (как в main.py, но для любых бинарных байт)
def pad_bytes(data):
    pad_len = 8 - (len(data) % 8)
    return data + bytes([pad_len] * pad_len)


def unpad_bytes(data):
    if len(data) == 0 or len(data) % 8 != 0:
        raise ValueError("Неверная длина данных")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8:
        raise ValueError("Битый паддинг")
    for i in range(1, pad_len + 1):
        if data[-i] != pad_len:
            raise ValueError("Битый паддинг")
    return data[:-pad_len]


# Переводим байты в массив 64-битных блоков и обратно
def bytes_to_blocks(data):
    blocks = []
    for i in range(0, len(data), 8):
        block = int.from_bytes(data[i:i + 8], "big")
        blocks.append(block)
    return blocks


def blocks_to_bytes(blocks):
    res = b""
    for b in blocks:
        res += b.to_bytes(8, "big")
    return res


# Получаем отдельный 64-битный ключ для MAC (шифруем константу нашим же DES, чтобы ключи шифра и MAC не совпадали)
def make_mac_key(key):
    keys = run_quiet(main.K, key)
    return main.DES(0x0F0F0F0F0F0F0F0F, keys)


# CBC-MAC: прогоняем блоки через CBC с IV=0 и берем только последний блок как тег целостности
# В начало дописываем количество блоков (защита от атаки удлинения сообщения)
def calc_cbc_mac(mac_key, blocks):
    mac_input = [len(blocks)] + blocks
    res = run_quiet(main.des_block, mac_key, mac_input, False, mode="CBC", IV=0)
    return res[1][-1]


def encrypt_data(data, key, mode, iv=None):
    blocks = bytes_to_blocks(pad_bytes(data))

    if mode == "ecb":
        enc = run_quiet(main.des_block, key, blocks, False, mode="ECB")
        return blocks_to_bytes(enc)

    if mode == "cbc":
        res = run_quiet(main.des_block, key, blocks, False, mode="CBC", IV=iv)
        used_iv, enc = res[0], res[1]
        return used_iv.to_bytes(8, "big") + blocks_to_bytes(enc)

    if mode == "etm":
        # Encrypt-then-MAC: сначала шифруем в CBC, потом считаем тег по (IV + шифртекст) и лепим в конец
        res = run_quiet(main.des_block, key, blocks, False, mode="CBC", IV=iv)
        used_iv, enc = res[0], res[1]
        tag = calc_cbc_mac(make_mac_key(key), [used_iv] + enc)
        return used_iv.to_bytes(8, "big") + blocks_to_bytes(enc) + tag.to_bytes(8, "big")

    raise ValueError("Неизвестный режим (нужен ecb, cbc или etm)")


def decrypt_data(data, key, mode):
    if mode == "ecb":
        enc_blocks = bytes_to_blocks(data)
        dec = run_quiet(main.des_block, key, enc_blocks, True, mode="ECB")
        return unpad_bytes(blocks_to_bytes(dec))

    if mode == "cbc":
        iv = int.from_bytes(data[:8], "big")
        enc_blocks = bytes_to_blocks(data[8:])
        dec = run_quiet(main.des_block, key, enc_blocks, True, mode="CBC", IV=iv)
        return unpad_bytes(blocks_to_bytes(dec))

    if mode == "etm":
        if len(data) < 24 or len(data) % 8 != 0:
            raise ValueError("Битый размер файла")
        iv = int.from_bytes(data[:8], "big")
        enc_blocks = bytes_to_blocks(data[8:-8])
        file_tag = data[-8:]

        # Проверяем MAC до расшифровки; compare_digest защищает от timing-атаки
        real_tag = calc_cbc_mac(make_mac_key(key), [iv] + enc_blocks).to_bytes(8, "big")
        if not secrets.compare_digest(file_tag, real_tag):
            raise ValueError("ОШИБКА ЦЕЛОСТНОСТИ: файл был изменен, MAC не совпал!")

        dec = run_quiet(main.des_block, key, enc_blocks, True, mode="CBC", IV=iv)
        return unpad_bytes(blocks_to_bytes(dec))

    raise ValueError("Неизвестный режим (нужен ecb, cbc или etm)")


if __name__ == "__main__":
    # Формат запуска: python cli.py <enc|dec> <ecb|cbc|etm> <входной_файл> <выходной_файл> <ключ_в_hex>
    if len(sys.argv) != 6:
        print("Использование: python cli.py <enc|dec> <ecb|cbc|etm> <in_file> <out_file> <hex_key>")
        sys.exit(1)

    action, mode, in_file, out_file, key_hex = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
    key = int(key_hex, 16)

    try:
        f = open(in_file, "rb")
        raw = f.read()
        f.close()

        if action == "enc":
            out = encrypt_data(raw, key, mode)
        elif action == "dec":
            out = decrypt_data(raw, key, mode)
        else:
            raise ValueError("Действие должно быть enc или dec")

        f = open(out_file, "wb")
        f.write(out)
        f.close()
        print(f"[OK] {action} ({mode}): {in_file} -> {out_file} ({len(out)} байт)")
    except Exception as e:
        print(f"[ERROR] {e}")
        sys.exit(1)