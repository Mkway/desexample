#!/usr/bin/env python3
"""
DES (Data Encryption Standard) Implementation in Python
Converted from C implementation
"""

# Permutation tables
IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

IPI = [40, 8, 48, 16, 56, 24, 64, 32,
       39, 7, 47, 15, 55, 23, 63, 31,
       38, 6, 46, 14, 54, 22, 62, 30,
       37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28,
       35, 3, 43, 11, 51, 19, 59, 27,
       34, 2, 42, 10, 50, 18, 58, 26,
       33, 1, 41, 9, 49, 17, 57, 25]

E = [32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21,
     20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29,
     28, 29, 30, 31, 32, 1]

P = [16, 7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9,
     19, 13, 30, 6, 22, 11, 4, 25]

SBOX = [
    # S1
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    # S2
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    # S3
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    # S4
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    # S5
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    # S6
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    # S7
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    # S8
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]]
]

PC_1 = [57, 49, 41, 33, 25, 17, 9,
        1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27,
        19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15,
        7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29,
        21, 13, 5, 28, 20, 12, 4]

PC_2 = [14, 17, 11, 24, 1, 5, 3, 28,
        15, 6, 21, 10, 23, 19, 12, 4,
        26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40,
        51, 45, 33, 48, 44, 49, 39, 56,
        34, 53, 46, 42, 50, 36, 29, 32]

# Global variable for subkeys
subkey = [[0] * 48 for _ in range(16)]


def mkey(key):
    """Generate 16 subkeys for DES rounds"""
    keysch = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

    for i in range(16):
        for j in range(keysch[i]):
            temp1 = key[0]
            temp2 = key[28]

            for k in range(1, 28):
                key[k-1] = key[k]
                key[k+27] = key[k+28]

            key[27] = temp1
            key[55] = temp2

        for j in range(48):
            subkey[i][j] = key[PC_2[j]-1]


def fun(num, L, R):
    """DES round function"""
    EP = [0] * 48
    XOR = [0] * 48
    SboxArr = [0] * 32
    EndF = [0] * 32
    Result = [0] * 32

    # Expansion permutation
    for i in range(48):
        EP[i] = R[E[i]-1]

    # XOR with subkey
    for j in range(48):
        XOR[j] = EP[j] ^ subkey[num][j]

    # S-box substitution
    for i in range(8):
        SboxRow = (XOR[i*6] * 2) + XOR[(i*6)+5]
        SboxCol = (XOR[(i*6)+1] * 8) + (XOR[(i*6)+2] * 4) + (XOR[(i*6)+3] * 2) + XOR[(i*6)+4]
        SboxR = SBOX[i][SboxRow][SboxCol]

        SboxArr[i*4] = 1 if (SboxR & 8) else 0
        SboxArr[(i*4)+1] = 1 if (SboxR & 4) else 0
        SboxArr[(i*4)+2] = 1 if (SboxR & 2) else 0
        SboxArr[(i*4)+3] = 1 if (SboxR & 1) else 0

    # P permutation
    for i in range(32):
        EndF[i] = SboxArr[P[i]-1]

    # XOR with left half
    for i in range(32):
        Result[i] = EndF[i] ^ L[i]

    # Swap
    for i in range(32):
        L[i] = R[i]
        R[i] = Result[i]


def des(des_type, plaintext, key):
    """Main DES encryption/decryption function"""
    ptemp = plaintext[:8].ljust(8, '\0')
    ktemp_str = key[:8].ljust(8, '\0')

    btemp = [0] * 64
    temp = [0] * 64
    ktemp = [0] * 64
    IP_A = [0] * 64
    L = [0] * 32
    R = [0] * 32
    End = [0] * 8
    De = [0] * 8

    print(f"input plaintext: {ptemp}")

    # Convert plaintext to binary
    for i in range(8):
        char_val = ord(ptemp[i])
        for j in range(8):
            btemp[(8*i)+j] = char_val & 0x01
            char_val = char_val >> 1

    print(f"input key: {ktemp_str}")

    # Convert key to binary
    for i in range(8):
        char_val = ord(ktemp_str[i])
        for j in range(8):
            ktemp[(8*i)+j] = char_val & 0x01
            char_val = char_val >> 1

    # Initial permutation
    for i in range(64):
        IP_A[i] = btemp[IP[i]-1]

    # Split into L and R
    for i in range(32):
        L[i] = IP_A[i]
        R[i] = IP_A[i+32]

    # PC-1 permutation for key
    PCkey = [0] * 56
    for i in range(56):
        PCkey[i] = ktemp[PC_1[i]-1]

    # Generate subkeys
    mkey(PCkey)

    # 16 rounds of encryption
    for i in range(16):
        fun(i, L, R)

    # Combine R and L (swapped)
    for i in range(64):
        if i < 32:
            btemp[i] = R[i]
        else:
            btemp[i] = L[i-32]

    # Final permutation (inverse IP)
    for i in range(64):
        temp[i] = btemp[IPI[i]-1]

    # Convert binary to character (encryption result)
    print("\n**************ENCRYPTION**************")
    for i in range(8):
        chtemp = 0
        intemp = 1
        for j in range(8):
            chtemp += temp[(i*8)+j] * intemp
            intemp *= 2
        End[i] = chtemp
        print(chr(chtemp), end='')
    print("\n**************ENCRYPTION**************")

    # DECRYPTION
    # Initial permutation on encrypted data
    for i in range(64):
        IP_A[i] = temp[IP[i]-1]

    # Split into L and R
    for i in range(32):
        L[i] = IP_A[i]
        R[i] = IP_A[i+32]

    # 16 rounds of decryption (reverse order)
    for i in range(16):
        fun(15-i, L, R)

    # Combine R and L (swapped)
    for i in range(64):
        if i < 32:
            btemp[i] = R[i]
        else:
            btemp[i] = L[i-32]

    # Final permutation
    for i in range(64):
        temp[i] = btemp[IPI[i]-1]

    # Convert binary to character (decryption result)
    print("\n**************DECRYPTION**************")
    for i in range(8):
        chtemp = 0
        intemp = 1
        for j in range(8):
            chtemp += temp[(i*8)+j] * intemp
            intemp *= 2
        De[i] = chtemp
        print(chr(chtemp), end='')
    print("\n**************DECRYPTION**************")


def main():
    """Main function"""
    plaintext = input("평문을 입력하세요: ")
    key = input("키를 입력하세요: ")

    des(1, plaintext, key)


if __name__ == "__main__":
    main()
