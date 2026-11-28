import main
import cli


def des_one_block(block, key, decrypt=False):
    keys = cli.run_quiet(main.K, key)
    if decrypt:
        keys = keys[::-1]
    return main.DES(block, keys)


# 1. Проверка на официальных тестовых векторах FIPS 46-3 (ECB) и FIPS 81 (CBC)
def test_vectors():
    print("--- 1. Эталонные векторы ---")
    c = des_one_block(0x0123456789ABCDEF, 0x133457799BBCDFF1)
    assert c == 0x85E813540F0AB405
    assert des_one_block(c, 0x133457799BBCDFF1, decrypt=True) == 0x0123456789ABCDEF
    print(f"[OK] FIPS 46-3 ECB: {c:016X}")

    k = 0x0123456789ABCDEF
    iv = 0x1234567890ABCDEF
    p_blocks = [0x4E6F772069732074, 0x68652074696D6520, 0x666F7220616C6C20]
    expected = [0xE5C7CDDE872BF27C, 0x43E934008C389C0F, 0x683788499A7C05F6]
    res = cli.run_quiet(main.des_block, k, p_blocks, False, mode="CBC", IV=iv)
    assert res[1] == expected
    print("[OK] FIPS 81 CBC сошелся полностью")


# 2. Проверка паддинга на разных длинах, сравнение ECB vs CBC и подмена байта в EtM
def test_modes_and_integrity():
    print("\n--- 2. Паддинг, ECB vs CBC и целостность (EtM) ---")
    key = 0x133457799BBCDFF1

    for size in [0, 1, 7, 8, 30, 32]:
        data = b"A" * size
        for mode in ["ecb", "cbc", "etm"]:
            enc = cli.encrypt_data(data, key, mode)
            dec = cli.decrypt_data(enc, key, mode)
            assert dec == data
    print("[OK] Все длины (0, 1, 7, 8, 30, 32) шифруются и расшифровываются обратно")

    # Два одинаковых блока: в ECB шифрблоки совпадут, в CBC будут разные
    ecb_enc = cli.encrypt_data(b"AAAAAAAAAAAAAAAA", key, "ecb")
    cbc_enc = cli.encrypt_data(b"AAAAAAAAAAAAAAAA", key, "cbc")
    assert ecb_enc[0:8] == ecb_enc[8:16]
    assert cbc_enc[8:16] != cbc_enc[16:24]
    print("[OK] ECB дает одинаковые блоки, CBC - разные")

    # Ломаем 1 бит в зашифрованном сообщении с EtM - должно выкинуть ошибку до расшифровки
    etm_enc = bytearray(cli.encrypt_data(b"Welcome to Ukraine", key, "etm"))
    etm_enc[10] ^= 1
    try:
        cli.decrypt_data(bytes(etm_enc), key, "etm")
        assert False, "Подмена не поймана!"
    except ValueError:
        print("[OK] Подмена 1 бита в Encrypt-then-MAC поймана по MAC-тегу")


# 3. Лавинный эффект: меняем по 1 биту в тексте и ключе, считаем сколько бит поменялось на выходе
def test_avalanche():
    print("\n--- 3. Лавинный эффект ---")
    key = 0x133457799BBCDFF1
    pt = 0x0123456789ABCDEF
    keys = cli.run_quiet(main.K, key)
    base_ct = main.DES(pt, keys)

    pt_sum = 0
    for bit in range(64):
        c2 = main.DES(pt ^ (1 << bit), keys)
        pt_sum += bin(base_ct ^ c2).count("1")
    print(f"Флип 1 бита текста: меняется в среднем {pt_sum / 64:.2f} из 64 бит (~{pt_sum / 64 / 64 * 100:.1f}%)")

    key_sum = 0
    parity_sum = 0
    for bit in range(64):
        c2 = des_one_block(pt, key ^ (1 << bit))
        changed = bin(base_ct ^ c2).count("1")
        if bit % 8 == 0:  # биты четности, которые PC1 выбрасывает
            parity_sum += changed
        else:
            key_sum += changed
    print(f"Флип 1 рабочего бита ключа: в среднем {key_sum / 56:.2f} из 64 бит (~{key_sum / 56 / 64 * 100:.1f}%)")
    assert parity_sum == 0
    print("Флип 1 бита четности ключа: 0 бит (PC1 их игнорирует)")


# 4. Распространение ошибки в CBC: портим 1 бит в шифрблоке C[1]
def test_cbc_error():
    print("\n--- 4. Распространение ошибки в CBC ---")
    key = 0x133457799BBCDFF1
    iv = 0x1234567890ABCDEF
    p_blocks = cli.bytes_to_blocks(b"BLOCK_00BLOCK_11BLOCK_22BLOCK_33")
    res = cli.run_quiet(main.des_block, key, p_blocks, False, mode="CBC", IV=iv)
    c_blocks = res[1]

    # Инвертируем 10-й бит во втором шифрблоке C[1]
    c_blocks[1] ^= (1 << 10)
    dec_blocks = cli.run_quiet(main.des_block, key, c_blocks, True, mode="CBC", IV=iv)

    for i in range(len(p_blocks)):
        diff = p_blocks[i] ^ dec_blocks[i]
        print(f"  Блок P[{i}]: сломано {bin(diff).count('1')} бит (XOR = {diff:016X})")
    assert dec_blocks[0] == p_blocks[0]
    assert (dec_blocks[2] ^ p_blocks[2]) == (1 << 10)
    assert dec_blocks[3] == p_blocks[3]
    print("[OK] P[0] цел, P[1] мусор, в P[2] сломан ровно 1 бит, P[3] восстановлен")


# 5. Слабые ключи, полуслабая пара и комплементарность
def test_weak_keys():
    print("\n--- 5. Свойства ключей DES ---")
    pt = 0x0123456789ABCDEF

    weak = [0x0101010101010101, 0xFEFEFEFEFEFEFEFE, 0x1F1F1F1F0E0E0E0E, 0xE0E0E0E0F1F1F1F1]
    for wk in weak:
        assert des_one_block(des_one_block(pt, wk), wk) == pt
    print("[OK] Все 4 слабых ключа проверены: E_K(E_K(P)) == P")

    sk1, sk2 = 0x01FE01FE01FE01FE, 0xFE01FE01FE01FE01
    assert des_one_block(des_one_block(pt, sk1), sk2) == pt
    print("[OK] Полуслабая пара проверена: E_K2(E_K1(P)) == P")

    mask = 0xFFFFFFFFFFFFFFFF
    k = 0x133457799BBCDFF1
    assert des_one_block(pt ^ mask, k ^ mask) == (des_one_block(pt, k) ^ mask)
    print("[OK] Комплементарность подтверждена: E(~K, ~P) == ~E(K, P)")


if __name__ == "__main__":
    test_vectors()
    test_modes_and_integrity()
    test_avalanche()
    test_cbc_error()
    test_weak_keys()
    print("\n=== ВСЕ ТЕСТЫ ПРОЙДЕНЫ ===")
