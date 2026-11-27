#Стандартные таблицы DES (FIPS 46-3)
#Нумерация битов: 1-based, слева направо (1 — старший бит числа)
import secrets
import numpy as np

IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9,  1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9,  49, 17, 57, 25,
]

E = [
    32, 1,  2,  3,  4,  5,
    4,  5,  6,  7,  8,  9,
    8,  9,  10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

P = [
    16, 7,  20, 21,
    29, 12, 28, 17,
    1,  15, 23, 26,
    5,  18, 31, 10,
    2,  8,  24, 14,
    32, 27, 3,  9,
    19, 13, 30, 6,
    22, 11, 4,  25,
]

PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1,  58, 50, 42, 34, 26, 18,
    10, 2,  59, 51, 43, 35, 27,
    19, 11, 3,  60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7,  62, 54, 46, 38, 30, 22,
    14, 6,  61, 53, 45, 37, 29,
    21, 13, 5,  28, 20, 12, 4,
]

PC2 = [
    14, 17, 11, 24, 1,  5,
    3,  28, 15, 6,  21, 10,
    23, 19, 12, 4,  26, 8,
    16, 7,  27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

S_BOXES = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]
def permutate(val, table, width):
    bits = [] #от старшего бита(0-я позиция, до младшего бита ключа)
    #Извлечем сначало все width бита поочередно слева направо(от старшего к младшему разряду и запишем их в масив для дальнейшего выбора с подстановкой PC1)
    for i in range(1, width+1):
        bit_i = (val >> (width - i))&1
        bits.append(bit_i)
    table_index = np.array(table) - 1
    permutated_bits_positions = [bits[i] for i in table_index]
    permutated_res = permutated_bits_positions[0]
    #Теперь поочередности вставляю извлеченные с таблицы биты в соответствующем порядке, вставляя каждый дизюнкцией и сдвигаясь в лево на 1 елемент шифтом
    for j in range(1, len(table)):
        permutated_res = (permutated_res << 1 | permutated_bits_positions[j])
    return permutated_res

#Реализую сначало генератор 16-ти ключей относительно стартового
def K(initial_key):
    key = initial_key
    print(f"Initial key: {key:064b}\n")
    width=64
    pc1_key_binary = permutate(key, PC1, width)
    print(f"Binary key representation: {pc1_key_binary:056b}")

    #Разделю на левую и правую часть по 28 бит мои 56 бит
    half_ones = 0
    for i in range(0, 28):
        if(i!=27):
            half_ones = (half_ones | 1) << 1
        else:
            half_ones = (half_ones | 1)
    print(f"Half ones: {half_ones:056b}")
    left_part = pc1_key_binary >> 28
    right_part = pc1_key_binary & half_ones
    print("\n")
    print(f"PC1 left part: {left_part:028b}")
    print(f"PC1 right part: {right_part:028b}")

    # Делаем цикличные сдвиги, и PC2, заполняя ключи под каждую итерацию 0-15
    keys = []
    for i in range(0, len(SHIFTS)):
        s = SHIFTS[i]
        left_part = ((left_part << s) | (left_part >> (28 - s))) & half_ones
        right_part = ((right_part << s) | (right_part >> (28 - s))) & half_ones
        total_shifted_key = (left_part << 28) | right_part
        total_shifted_permutated_key = permutate(total_shifted_key, PC2, 56)
        keys.append(total_shifted_permutated_key)
        print(f"Final key on iter {i}: {total_shifted_permutated_key:012X}")
    return keys



def F(Ri, current_key):
    E_right = permutate(Ri, E, 32)
    xor_res = E_right ^ current_key
    # сформирую 8 S блоков по маске
    s_blocks = []
    mask = 1
    for i in range(1, 6):
        mask = (mask << 1) | 1
    for i in range(8):
        s = xor_res & mask
        s_blocks.append(s)
        xor_res = xor_res >> 6
    s_blocks.reverse()
    # Извлеку масками столбцов и рядков позиции(для рядков 1-й и 6-й бит для столбцов 2-5 промежуточные), и буду ссылаться на коректные 4-х битные позиции для каждого S блока
    s_four_blocks = []
    mask_cols = 30 #011110
    for i in range(0, 8):
        s_bits = []
        for j in range(1, 7):
            res_j = (s_blocks[i] >> (6 - j)) & 1
            s_bits.append(res_j)
        si_row_idx = (s_bits[0] << 1) | s_bits[5]
        si_col_idx = (s_blocks[i] & mask_cols) >> 1
        si_four_bites = S_BOXES[i][si_row_idx][si_col_idx]
        s_four_blocks.append(si_four_bites)

    # Обьеденим все теперь уже 4-х битные блоки в один 32-х битный
    s_union = s_four_blocks[0]
    for i in range(1, 8):
        s_union = (s_union << 4) | s_four_blocks[i]
    f_res = permutate(s_union, P, 32)
    return f_res


#Само DES ядро
def DES(data,  keys):
    IP_data = permutate(data, IP, width=64) #starting permutated data
    half_ones = 0
    for i in range(0, 32):
        if(i!=31):
            half_ones = (half_ones | 1) << 1
        else:
            half_ones = (half_ones | 1)
    left_part = IP_data >> 32
    right_part = IP_data & half_ones
    left_parts = [left_part]
    right_parts = [right_part]

    for i in range(0, 17):
        if i == 16:
            total_encrypted_data = (right_part<<32) | left_part  # Сделаем финальную перестановку обратную(левую с правой части местами меняем, как я проверял в тетради это и даст ту самую ключевую способность обратного хода в том же самом алгоритме для дешифровки)
            return permutate(total_encrypted_data, FP, width=64) # И финальное перемешивание перестановленных данных возвращаю, как защифрованный результат
        else:
            current_key = keys[i]
            left_part_prev = left_part
            left_part = right_part
            left_parts.append(left_part)
            F_res = F(right_part, current_key)
            right_part = F_res ^ left_part_prev
            right_parts.append(right_part)

def des_block(initial_key, blocks, decrypt=False):
    keys = K(initial_key)
    enc_blocks = []
    dec_blocks = []
    if decrypt == False:
        for block in blocks:
            enc_blocks.append(DES(block, keys))
        return enc_blocks
    else:
        keys = keys[::-1]
        for block in blocks:
            dec_blocks.append(DES(block, keys))
        return dec_blocks


key = 0x133457799BBCDFF1
plaintext1 = 0x0123456789A
plaintext2 = 0x0123456789A
blocks = [plaintext1, plaintext2]
encrypted_blocks = des_block(key, blocks, False)
decrypted_blocks = des_block(key, encrypted_blocks, True)
print(f"Encrypted block1: {encrypted_blocks[0]:016X}, Encrypted block2: {encrypted_blocks[1]:016X}\n")
print(f"Decrypted block1: {decrypted_blocks[0]:016X}, Decrypted block2: {decrypted_blocks[1]:016X}\n")



