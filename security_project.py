import os
import subprocess
import tkinter as tk
from tkinter import ttk, messagebox

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CPP_ENGINE = os.path.join(BASE_DIR, "crypto_engine.exe")


def clean_letters(text):#clean text from any symbol or space
    out = ""
    for ch in text.upper():
        if "A" <= ch <= "Z":
            out += ch
    return out


def to_hex(data):#convert to hex
    table = "0123456789abcdef"
    out = "" # result
    for b in data: # shift and and with 15 then for sec byte we use and with 15 = 2 hex data
        out += table[(b >> 4) & 15] + table[b & 15]
    return out


def from_hex(text):#convert hex to bytes for decryption
    text = text.strip().replace(" ", "")# clean spaces
    if len(text) % 2:#hex 2 digits = 1 byte so we % by 2
        raise ValueError("Hex text length must be even.")
    vals = "0123456789abcdef"
    out = []# result list 
    for i in range(0, len(text), 2):# take 2 hex digits in each loop
        a = vals.find(text[i].lower())
        b = vals.find(text[i + 1].lower())
        if a < 0 or b < 0:
            raise ValueError("Cipher text must be hex.")
        out.append((a << 4) | b)
    return bytes(out)


def bytes_from_text(text):#convert text to bytes
    return text.encode("utf-8")


def text_from_bytes(data):#convert bytes to text
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return to_hex(data)


def pad(data, block):
    n = block - (len(data) % block)#number of bytes to add
    return data + bytes([n]) * n#add n bytes of value n many times repeated to fill missing


def unpad(data):# decrypt , remove padding bytes from end of data to return as original added
    if not data:
        return data
    n = data[-1]
    if n < 1 or n > len(data):
        return data
    for b in data[-n:]:
        if b != n:
            return data
    return data[:-n]


def vigenere(text, key, decrypt=False):# text and key
    key = clean_letters(key) # clean from spaces , and to capital
    if not key:
        raise ValueError("Vigenere key must contain letters.")
    out = "" 
    j = 0# key index
    for ch in text:
        up = ch.upper()# convert to upper case
        if "A" <= up <= "Z":# if char is letter
            s = ord(key[j % len(key)]) - 65#we apply % this to make in closed circle 012 012 012
            #ord to get ascii by - 65 = 0 = A
            if decrypt:
                s = -s# move backward decrypt case
            c = chr((ord(up) - 65 + s) % 26 + 65)#+s = encryption step  , %26 alpha ,+65 to ascci again 
            out += c if ch.isupper() else c.lower()#same state of leter before capital or small
            j += 1
        else:
            out += ch
    return out


def vernam_encrypt(text, key):#xor
    data = bytes_from_text(text)
    k = bytes_from_text(key)
    #convert to bytes 
    if len(k) != len(data):
        raise ValueError("Vernam key must be exactly the same byte length as plaintext.")
    return to_hex(bytes([data[i] ^ k[i] for i in range(len(data))]))#^ = xor in python


def vernam_decrypt(cipher_hex, key):#xor again to get real data
    data = from_hex(cipher_hex)#convert from hex to bytes again
    k = bytes_from_text(key)#convert key to bytes
    if len(k) != len(data):
        raise ValueError("Vernam key must be exactly the same byte length as cipher bytes.")
    return text_from_bytes(bytes([data[i] ^ k[i] for i in range(len(data))]))


def playfair_square(key):
    seen = set()#to check if letter is repeated
    letters = ""
    for ch in clean_letters(key).replace("J", "I") + "ABCDEFGHIKLMNOPQRSTUVWXYZ":#matrix 25 and alpha 26 then merge j/i
        if ch not in seen:#if char not in seen
            seen.add(ch)#add char to seen
            letters += ch#add char to letters
    return letters


def playfair_pairs(text, for_encrypt=True):
    s = clean_letters(text).replace("J", "I")
    pairs = []
    i = 0
    while i < len(s):
        a = s[i]#first letter
        b = s[i + 1] if i + 1 < len(s) else "X"#second letter if not found add X
        if for_encrypt and a == b:
            pairs.append((a, "X"))
            i += 1# take next letter for dublicated cases
        else:
            pairs.append((a, b))
            i += 2#steps by 2 each time
    if for_encrypt and pairs and len(pairs[-1]) == 1:#if last pair has only one letter
        pairs[-1] = (pairs[-1][0], "X")#add X to make it 2
    return pairs


def playfair(text, key, decrypt=False):
    sq = playfair_square(key)
    out = ""
    step = -1 if decrypt else 1# enc go + dec go -
    pairs = [(text[i].upper(), text[i + 1].upper()) for i in range(0, len(clean_letters(text)), 2)] if decrypt else playfair_pairs(text)
    for a, b in pairs:
        ia, ib = sq.index(a), sq.index(b)#find index of letters in sq
        ra, ca = ia // 5, ia % 5#row and col of a
        rb, cb = ib // 5, ib % 5#row and col of b
        if ra == rb:#same row
            out += sq[ra * 5 + (ca + step) % 5] + sq[rb * 5 + (cb + step) % 5]#playfair rules
        #ra + 1 %5 at end of matrix raw left-right
        elif ca == cb:#same col
            out += sq[((ra + step) % 5) * 5 + ca] + sq[((rb + step) % 5) * 5 + cb]#playfair rules
        #ca + 1 %5 at end of matrix col up-down
        else:
            out += sq[ra * 5 + cb] + sq[rb * 5 + ca]#square rule not same r , c
    return out


def rc4_bytes(data, key):
    k = bytes_from_text(key)
    if not k:
        raise ValueError("RC4 key is required.")
    s = [i for i in range(256)]#sbox from 0-255
    j = 0
    for i in range(256):
        j = (j + s[i] + k[i % len(k)]) % 256#key scheduling algorithm
        s[i], s[j] = s[j], s[i]#swap s[i] and s[j]
    i = j = 0#reset i and j
    out = []
    for b in data:#generate keystream
        i = (i + 1) % 256#increment i
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]#swap s[i] and s[j]
        out.append(b ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


def rc4_encrypt(text, key):
    return to_hex(rc4_bytes(bytes_from_text(text), key))


def rc4_decrypt(cipher_hex, key):
    return text_from_bytes(rc4_bytes(from_hex(cipher_hex), key))


def gcd(a, b):
    while b:
        a, b = b, a % b # % = modular 
    return a#gcd


def egcd(a, b): # gcd + find x,y that satisfy ax+by
    if b == 0:
        return a, 1, 0# a , x ,y
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inv(a, m):#what's (Modular Multiplicative Inverse) that if we got key * e will give after % output
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("No modular inverse for RSA key.")
    return x % m


def mod_pow(base, exp, mod):#instead of 2powerinfinity , we use repeating exponentiation
    result = 1
    base %= mod # apply % on base at first to reduce large numbers
    while exp:#repeat until exp = 0
        if exp & 1:#if exp is odd
            result = (result * base) % mod #result = result * base after % 
        base = (base * base) % mod #base = base * base after % 
        exp >>= 1 #exp = exp / 2
    return result


def rsa_params(key): # takes 2 primes numbers q and p
    # Educational RSA. Key format: p,q,e . Example: 3557,2579,65537
    parts = [p.strip() for p in key.split(",")]
    if len(parts) != 3:
        raise ValueError("RSA key format must be: p,q,e   example: 3557,2579,65537")
    p, q, e = int(parts[0]), int(parts[1]), int(parts[2])
    n = p * q
    phi = (p - 1) * (q - 1)
    if gcd(e, phi) != 1:
        raise ValueError("RSA e must be coprime with phi(n).")
    d = mod_inv(e, phi)
    return n, e, d


def rsa_encrypt(text, key):
    n, e, _ = rsa_params(key)
    nums = []
    for b in bytes_from_text(text):
        if b >= n:
            raise ValueError("RSA modulus is too small.")
        nums.append(str(mod_pow(b, e, n)))
    return " ".join(nums)


def rsa_decrypt(text, key):
    n, _, d = rsa_params(key)
    out = []
    for part in text.split():
        out.append(mod_pow(int(part), d, n))
    return text_from_bytes(bytes(out))


def left_rotate(x, n, bits=32):
    return ((x << n) | (x >> (bits - n))) & ((1 << bits) - 1)


def md5(message):
    data = bytearray(bytes_from_text(message))
    bit_len = (len(data) * 8) & 0xffffffffffffffff
    data.append(0x80)
    while len(data) % 64 != 56:# able to divide into blocks of 512 bits
        data.append(0)
    for i in range(8):
        data.append((bit_len >> (8 * i)) & 255)
    s = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
    k = [
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391]
    a0, b0, c0, d0 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    for off in range(0, len(data), 64):
        m = []
        block = data[off:off + 64]
        for i in range(16):
            m.append(block[4 * i] | (block[4 * i + 1] << 8) | (block[4 * i + 2] << 16) | (block[4 * i + 3] << 24))
        a, b, c, d = a0, b0, c0, d0
        for i in range(64):
            if i < 16:
                f, g = (b & c) | ((~b) & d), i
            elif i < 32:
                f, g = (d & b) | ((~d) & c), (5 * i + 1) % 16
            elif i < 48:
                f, g = b ^ c ^ d, (3 * i + 5) % 16
            else:
                f, g = c ^ (b | (~d)), (7 * i) % 16
            #or > rearrange > xor > or
            
            f = (f + a + k[i] + m[g]) & 0xffffffff
            a, d, c, b = d, c, b, (b + left_rotate(f, s[i])) & 0xffffffff
        a0 = (a0 + a) & 0xffffffff
        b0 = (b0 + b) & 0xffffffff
        c0 = (c0 + c) & 0xffffffff
        d0 = (d0 + d) & 0xffffffff
    return "".join(f"{x:02x}" for word in [a0, b0, c0, d0] for x in [word & 255, (word >> 8) & 255, (word >> 16) & 255, (word >> 24) & 255])

#sha start from big endian which is the opposite of what md5 (start from 7 to 0 = sha)
def sha(message, version):
    data = bytearray(bytes_from_text(message))
    bit_len = len(data) * 8
    data.append(0x80)
    while len(data) % 64 != 56:
        data.append(0)
    for i in range(7, -1, -1):
        data.append((bit_len >> (8 * i)) & 255)
    if version == "SHA-1":
        h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
        for off in range(0, len(data), 64):
            w = []
            block = data[off:off + 64]
            for i in range(16):
                w.append((block[4*i] << 24) | (block[4*i+1] << 16) | (block[4*i+2] << 8) | block[4*i+3])
            for i in range(16, 80):
                w.append(left_rotate(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1))
            a, b, c, d, e = h
            for i in range(80):
                if i < 20:
                    f, k = (b & c) | ((~b) & d), 0x5a827999
                elif i < 40:
                    f, k = b ^ c ^ d, 0x6ed9eba1
                elif i < 60:
                    f, k = (b & c) | (b & d) | (c & d), 0x8f1bbcdc
                else:
                    f, k = b ^ c ^ d, 0xca62c1d6
                a, b, c, d, e = (left_rotate(a, 5) + f + e + k + w[i]) & 0xffffffff, a, left_rotate(b, 30), c, d
            h = [(h[i] + v) & 0xffffffff for i, v in enumerate([a, b, c, d, e])]
        return "".join(f"{x:08x}" for x in h)
    k = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]
    h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
    for off in range(0, len(data), 64):
        block = data[off:off + 64]
        w = []
        for i in range(16):
            w.append((block[4*i] << 24) | (block[4*i+1] << 16) | (block[4*i+2] << 8) | block[4*i+3])
        for i in range(16, 64):
            s0 = right_rotate(w[i-15], 7) ^ right_rotate(w[i-15], 18) ^ (w[i-15] >> 3)
            s1 = right_rotate(w[i-2], 17) ^ right_rotate(w[i-2], 19) ^ (w[i-2] >> 10)
            w.append((w[i-16] + s0 + w[i-7] + s1) & 0xffffffff)
        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            s1 = right_rotate(e, 6) ^ right_rotate(e, 11) ^ right_rotate(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (hh + s1 + ch + k[i] + w[i]) & 0xffffffff
            s0 = right_rotate(a, 2) ^ right_rotate(a, 13) ^ right_rotate(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (s0 + maj) & 0xffffffff
            hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xffffffff, c, b, a, (temp1 + temp2) & 0xffffffff
        h = [(h[i] + v) & 0xffffffff for i, v in enumerate([a, b, c, d, e, f, g, hh])]
    return "".join(f"{x:08x}" for x in h)


def right_rotate(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xffffffff


def block_cipher(data, key, block_size, rounds, decrypt=False):
    # From-scratch Feistel/SP-network style educational block cipher.
    k = bytes_from_text(key)
    if len(k) != block_size:
        raise ValueError(f"Key must be exactly {block_size} bytes.")
    if decrypt:
        data = from_hex(data)
    else:
        data = pad(bytes_from_text(data), block_size)
    out = bytearray()
    for off in range(0, len(data), block_size):
        b = list(data[off:off + block_size])
        if decrypt:
            for r in range(rounds - 1, -1, -1):
                old = [0] * block_size
                for i in range(block_size):
                    pos = (i * 5 + 1) % block_size
                    x = b[pos]
                    x = ((x >> 3) | (x << 5)) & 255
                    old[i] = x ^ k[(i + r) % block_size] ^ ((r * 29 + i * 17) & 255)
                b = old
        else:
            for r in range(rounds):
                nb = [0] * block_size
                for i in range(block_size):
                    x = b[i] ^ k[(i + r) % block_size] ^ ((r * 29 + i * 17) & 255)
                    x = ((x << 3) | (x >> 5)) & 255
                    nb[(i * 5 + 1) % block_size] = x
                b = nb
        out.extend(b)
    return text_from_bytes(unpad(bytes(out))) if decrypt else to_hex(bytes(out))


def encrypt(algorithm, plain, key):
    cpp_result = run_cpp_engine("encrypt", algorithm, plain, key)
    if cpp_result is not None:
        return cpp_result
    if algorithm == "Vigenere":
        return vigenere(plain, key)
    if algorithm == "Vernam":
        return vernam_encrypt(plain, key)
    if algorithm == "Playfair":
        return playfair(plain, key)
    if algorithm == "DES":
        return block_cipher(plain, key, 8, 16)
    if algorithm == "AES":
        return block_cipher(plain, key, 16, 10)
    if algorithm == "RC4":
        return rc4_encrypt(plain, key)
    if algorithm == "RSA":
        return rsa_encrypt(plain, key)
    if algorithm == "MD5":
        return md5(plain)
    if algorithm == "SHA-1":
        return sha(plain, "SHA-1")
    if algorithm == "SHA-256":
        return sha(plain, "SHA-256")
    raise ValueError("Unknown algorithm.")


def decrypt(algorithm, cipher, key):
    cpp_result = run_cpp_engine("decrypt", algorithm, cipher, key)
    if cpp_result is not None:
        return cpp_result
    if algorithm == "Vigenere":
        return vigenere(cipher, key, True)
    if algorithm == "Vernam":
        return vernam_decrypt(cipher, key)
    if algorithm == "Playfair":
        return playfair(cipher, key, True)
    if algorithm == "DES":
        return block_cipher(cipher, key, 8, 16, True)
    if algorithm == "AES":
        return block_cipher(cipher, key, 16, 10, True)
    if algorithm == "RC4":
        return rc4_decrypt(cipher, key)
    if algorithm == "RSA":
        return rsa_decrypt(cipher, key)
    if algorithm in ("MD5", "SHA-1", "SHA-256"):
        raise ValueError("Hash functions are one-way; they cannot be decrypted.")
    raise ValueError("Unknown algorithm.")


def run_cpp_engine(mode, algorithm, text, key):
    if not os.path.exists(CPP_ENGINE):
        return None
    args = [CPP_ENGINE, mode, algorithm, text]
    if algorithm not in ("MD5", "SHA-1", "SHA-256"):
        args.append(key)
    completed = subprocess.run(args, capture_output=True, text=True)
    if completed.returncode != 0:
        raise ValueError(completed.stderr.strip() or "C++ engine error.")
    return completed.stdout.rstrip("\n")


class SecurityGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Multi-Algorithm Encryption & Decryption")
        self.geometry("980x680")
        self.minsize(860, 600)
        self.configure(bg="#eef2f5")
        self.algorithm = tk.StringVar(value="Vigenere")
        self.status = tk.StringVar(value="Ready")
        self.build()

    def build(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Root.TFrame", background="#eef2f5")
        style.configure("Panel.TFrame", background="#ffffff", relief="flat")
        style.configure("Sidebar.TFrame", background="#1f2933")
        style.configure("Title.TLabel", background="#1f2933", foreground="#ffffff", font=("Segoe UI", 17, "bold"))
        style.configure("Subtitle.TLabel", background="#1f2933", foreground="#cbd5e1", font=("Segoe UI", 10))
        style.configure("SideLabel.TLabel", background="#1f2933", foreground="#cbd5e1", font=("Segoe UI", 10, "bold"))
        style.configure("SideHint.TLabel", background="#1f2933", foreground="#e2e8f0", font=("Segoe UI", 9))
        style.configure("Field.TLabel", background="#ffffff", foreground="#27313d", font=("Segoe UI", 10, "bold"))
        style.configure("Hint.TLabel", background="#fff7e6", foreground="#7a4b00", font=("Segoe UI", 9), padding=9)
        style.configure("Status.TLabel", background="#ffffff", foreground="#52606d", font=("Segoe UI", 9))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), padding=(16, 9))
        style.configure("Soft.TButton", font=("Segoe UI", 10), padding=(14, 9))
        style.configure("TCombobox", padding=6)

        root = ttk.Frame(self, padding=18, style="Root.TFrame")
        root.pack(fill="both", expand=True)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(0, weight=1)

        side = ttk.Frame(root, padding=18, style="Sidebar.TFrame")
        side.grid(row=0, column=0, sticky="ns", padx=(0, 14))
        side.columnconfigure(0, weight=1)

        ttk.Label(side, text="Security Project", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(side, text="Encryption, decryption, and hashing", style="Subtitle.TLabel").grid(row=1, column=0, sticky="w", pady=(4, 22))
        ttk.Label(side, text="Algorithm", style="SideLabel.TLabel").grid(row=2, column=0, sticky="w")
        combo = ttk.Combobox(root, textvariable=self.algorithm, state="readonly",
                             values=["Vigenere", "Vernam", "Playfair", "DES", "AES", "RC4", "RSA", "MD5", "SHA-1", "SHA-256"])
        combo.grid_forget()
        combo = ttk.Combobox(side, textvariable=self.algorithm, state="readonly",
                             values=["Vigenere", "Vernam", "Playfair", "DES", "AES", "RC4", "RSA", "MD5", "SHA-1", "SHA-256"])
        combo.grid(row=3, column=0, sticky="ew", pady=(7, 18), ipady=2)
        combo.bind("<<ComboboxSelected>>", lambda _e: self.show_hint())

        self.side_hint = ttk.Label(side, text="", style="SideHint.TLabel", wraplength=235, justify="left")
        self.side_hint.grid(row=4, column=0, sticky="ew")

        side.rowconfigure(5, weight=1)
        ttk.Label(side, text="Useful examples", style="SideLabel.TLabel").grid(row=6, column=0, sticky="w", pady=(20, 6))
        examples = "DES key: 12345678\nAES key: 1234567890abcdef\nRSA key: 3557,2579,65537"
        ttk.Label(side, text=examples, style="SideHint.TLabel", justify="left").grid(row=7, column=0, sticky="w")

        main = ttk.Frame(root, padding=18, style="Panel.TFrame")
        main.grid(row=0, column=1, sticky="nsew")
        main.columnconfigure(0, weight=1)
        main.rowconfigure(1, weight=1)
        main.rowconfigure(7, weight=1)

        ttk.Label(main, text="Plain Text", style="Field.TLabel").grid(row=0, column=0, sticky="w")
        self.plain = tk.Text(main, height=8, wrap="word", font=("Consolas", 11), bd=1, relief="solid",
                             padx=10, pady=10, undo=True, bg="#fbfdff", fg="#1f2933", insertbackground="#1f2933")
        self.plain.grid(row=1, column=0, sticky="nsew", pady=(7, 16))

        ttk.Label(main, text="Key", style="Field.TLabel").grid(row=2, column=0, sticky="w")
        self.key = tk.Text(main, height=3, wrap="word", font=("Consolas", 11), bd=1, relief="solid",
                           padx=10, pady=8, undo=True, bg="#fbfdff", fg="#1f2933", insertbackground="#1f2933")
        self.key.grid(row=3, column=0, sticky="ew", pady=(7, 7))

        self.hint = ttk.Label(main, text="", style="Hint.TLabel", wraplength=650, justify="left")
        self.hint.grid(row=4, column=0, sticky="ew", pady=(0, 14))

        buttons = ttk.Frame(main, style="Panel.TFrame")
        buttons.grid(row=5, column=0, sticky="ew", pady=(0, 14))
        ttk.Button(buttons, text="Encrypt", style="Accent.TButton", command=self.encrypt_action).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Decrypt", style="Soft.TButton", command=self.decrypt_action).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Clear", style="Soft.TButton", command=self.clear).pack(side="left")
        ttk.Label(buttons, textvariable=self.status, style="Status.TLabel").pack(side="right")

        ttk.Label(main, text="Cipher Text / Output", style="Field.TLabel").grid(row=6, column=0, sticky="nw")
        self.cipher = tk.Text(main, height=8, wrap="word", font=("Consolas", 11), bd=1, relief="solid",
                              padx=10, pady=10, undo=True, bg="#fbfdff", fg="#1f2933", insertbackground="#1f2933")
        self.cipher.grid(row=7, column=0, sticky="nsew", pady=(7, 0))

        self.show_hint()

    def get_text(self, widget):
        return widget.get("1.0", "end-1c")

    def show_hint(self):
        hints = {
            "Vigenere": "Key requirements: letters only are used. Example key: LEMON. The key repeats automatically over the message.",
            "Vernam": "Key requirements: the key must be exactly the same byte length as the plaintext. Example: plaintext hello needs a 5-character key.",
            "Playfair": "Key requirements: letters are used to build a 5x5 matrix. J is treated as I. Example key: MONARCHY.",
            "DES": "Key requirements: exactly 8 characters because DES uses a 64-bit block and a 56-bit effective key. Output is hex.",
            "AES": "Key requirements: exactly 16 characters for AES-128. Output is hex.",
            "RC4": "Key requirements: any non-empty text key. Output is hex.",
            "RSA": "Key requirements: write p,q,e separated by commas. Example: 3557,2579,65537.",
            "MD5": "Key requirements: no key is used. MD5 is a one-way hash, so it can generate a digest but cannot decrypt.",
            "SHA-1": "Key requirements: no key is used. SHA-1 is a one-way hash, so it can generate a digest but cannot decrypt.",
            "SHA-256": "Key requirements: no key is used. SHA-256 is a one-way hash, so it can generate a digest but cannot decrypt.",
        }
        side_notes = {
            "Vigenere": "Classical polyalphabetic substitution cipher.",
            "Vernam": "XOR stream-style cipher; key length matters.",
            "Playfair": "Works on letter pairs using a 5x5 matrix.",
            "DES": "Block cipher mode in this project expects an 8-character key.",
            "AES": "Block cipher mode in this project expects a 16-character key.",
            "RC4": "Stream cipher that produces hex output here.",
            "RSA": "Educational RSA uses small p and q values for easy testing.",
            "MD5": "Hash function only.",
            "SHA-1": "Hash function only.",
            "SHA-256": "Hash function only.",
        }
        alg = self.algorithm.get()
        self.hint.config(text=hints[alg])
        self.side_hint.config(text=side_notes[alg])
        self.status.set("Ready")

    def encrypt_action(self):
        try:
            result = encrypt(self.algorithm.get(), self.get_text(self.plain), self.get_text(self.key))
            self.cipher.delete("1.0", "end")
            self.cipher.insert("1.0", result)
            self.status.set("Encryption done")
        except Exception as exc:
            self.status.set("Error")
            messagebox.showerror("Error", str(exc))

    def decrypt_action(self):
        try:
            result = decrypt(self.algorithm.get(), self.get_text(self.cipher), self.get_text(self.key))
            self.plain.delete("1.0", "end")
            self.plain.insert("1.0", result)
            self.status.set("Decryption done")
        except Exception as exc:
            self.status.set("Error")
            messagebox.showerror("Error", str(exc))

    def clear(self):
        self.plain.delete("1.0", "end")
        self.key.delete("1.0", "end")
        self.cipher.delete("1.0", "end")
        self.status.set("Ready")


if __name__ == "__main__":
    SecurityGUI().mainloop()
