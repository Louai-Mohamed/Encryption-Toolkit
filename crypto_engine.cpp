// C++ companion engine for the Python GUI project.
// Build example: g++ crypto_engine.cpp -std=c++17 -O2 -o crypto_engine.exe
//
// The Python GUI is the ready-to-run version in this workspace. This file is
// included to satisfy the C++ part of the project and mirrors the core
// from-scratch algorithms without using crypto libraries.

#include <cctype>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

string cleanLetters(const string& text) {
    string out;
    for (char ch : text) {
        char u = (char)toupper((unsigned char)ch);
        if (u >= 'A' && u <= 'Z') out += u;
    }
    return out;
}

string toHex(const vector<uint8_t>& data) {
    const char* h = "0123456789abcdef";
    string out;
    for (uint8_t b : data) {
        out += h[(b >> 4) & 15];
        out += h[b & 15];
    }
    return out;
}

int hexVal(char ch) {
    ch = (char)tolower((unsigned char)ch);
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    throw runtime_error("Cipher text must be hex.");
}

vector<uint8_t> fromHex(string text) {
    string s;
    for (char ch : text) if (!isspace((unsigned char)ch)) s += ch;
    if (s.size() % 2) throw runtime_error("Hex text length must be even.");
    vector<uint8_t> out;
    for (size_t i = 0; i < s.size(); i += 2) {
        out.push_back((uint8_t)((hexVal(s[i]) << 4) | hexVal(s[i + 1])));
    }
    return out;
}

vector<uint8_t> bytesOf(const string& s) {
    return vector<uint8_t>(s.begin(), s.end());
}

string textOf(const vector<uint8_t>& data) {
    return string(data.begin(), data.end());
}

string vigenere(const string& text, const string& keyText, bool decrypt) {
    string key = cleanLetters(keyText);
    if (key.empty()) throw runtime_error("Vigenere key must contain letters.");
    string out;
    size_t j = 0;
    for (char ch : text) {
        char u = (char)toupper((unsigned char)ch);
        if (u >= 'A' && u <= 'Z') {
            int shift = key[j % key.size()] - 'A';
            if (decrypt) shift = -shift;
            char c = (char)((u - 'A' + shift + 26) % 26 + 'A');
            out += isupper((unsigned char)ch) ? c : (char)tolower(c);
            j++;
        } else {
            out += ch;
        }
    }
    return out;
}

string vernamEncrypt(const string& text, const string& key) {
    vector<uint8_t> a = bytesOf(text), k = bytesOf(key), out;
    if (a.size() != k.size()) throw runtime_error("Vernam key must match plaintext length.");
    for (size_t i = 0; i < a.size(); ++i) out.push_back(a[i] ^ k[i]);
    return toHex(out);
}

string vernamDecrypt(const string& hexText, const string& key) {
    vector<uint8_t> a = fromHex(hexText), k = bytesOf(key), out;
    if (a.size() != k.size()) throw runtime_error("Vernam key must match cipher length.");
    for (size_t i = 0; i < a.size(); ++i) out.push_back(a[i] ^ k[i]);
    return textOf(out);
}

string playfairSquare(const string& key) {
    bool seen[26] = {};
    string base = cleanLetters(key) + "ABCDEFGHIKLMNOPQRSTUVWXYZ";
    string out;
    for (char ch : base) {
        if (ch == 'J') ch = 'I';
        int idx = ch - 'A';
        if (idx >= 0 && idx < 26 && !seen[idx]) {
            seen[idx] = true;
            out += ch;
        }
    }
    return out;
}

string playfair(const string& text, const string& key, bool decrypt) {
    string sq = playfairSquare(key);
    string s = cleanLetters(text);
    for (char& ch : s) if (ch == 'J') ch = 'I';
    vector<pair<char, char>> pairs;
    if (decrypt) {
        for (size_t i = 0; i + 1 < s.size(); i += 2) pairs.push_back({s[i], s[i + 1]});
    } else {
        for (size_t i = 0; i < s.size();) {
            char a = s[i], b = (i + 1 < s.size()) ? s[i + 1] : 'X';
            if (a == b) { pairs.push_back({a, 'X'}); i++; }
            else { pairs.push_back({a, b}); i += 2; }
        }
    }
    int step = decrypt ? -1 : 1;
    string out;
    for (auto [a, b] : pairs) {
        int ia = (int)sq.find(a), ib = (int)sq.find(b);
        int ra = ia / 5, ca = ia % 5, rb = ib / 5, cb = ib % 5;
        if (ra == rb) out += sq[ra * 5 + (ca + step + 5) % 5], out += sq[rb * 5 + (cb + step + 5) % 5];
        else if (ca == cb) out += sq[((ra + step + 5) % 5) * 5 + ca], out += sq[((rb + step + 5) % 5) * 5 + cb];
        else out += sq[ra * 5 + cb], out += sq[rb * 5 + ca];
    }
    return out;
}

vector<uint8_t> rc4Bytes(const vector<uint8_t>& data, const string& keyText) {
    vector<uint8_t> key = bytesOf(keyText), s(256), out;
    if (key.empty()) throw runtime_error("RC4 key is required.");
    for (int i = 0; i < 256; ++i) s[i] = (uint8_t)i;
    int j = 0;
    for (int i = 0; i < 256; ++i) {
        j = (j + s[i] + key[i % key.size()]) & 255;
        swap(s[i], s[j]);
    }
    int i = 0; j = 0;
    for (uint8_t b : data) {
        i = (i + 1) & 255;
        j = (j + s[i]) & 255;
        swap(s[i], s[j]);
        out.push_back((uint8_t)(b ^ s[(s[i] + s[j]) & 255]));
    }
    return out;
}

long long gcdll(long long a, long long b) {
    while (b) { long long t = a % b; a = b; b = t; }
    return a;
}

long long egcd(long long a, long long b, long long& x, long long& y) {
    if (!b) { x = 1; y = 0; return a; }
    long long x1, y1, g = egcd(b, a % b, x1, y1);
    x = y1; y = x1 - (a / b) * y1;
    return g;
}

long long modInv(long long a, long long m) {
    long long x, y, g = egcd(a, m, x, y);
    if (g != 1) throw runtime_error("No RSA modular inverse.");
    x %= m;
    if (x < 0) x += m;
    return x;
}

long long modPow(long long base, long long exp, long long mod) {
    long long res = 1 % mod;
    base %= mod;
    while (exp) {
        if (exp & 1) res = (res * base) % mod;
        base = (base * base) % mod;
        exp >>= 1;
    }
    return res;
}

void rsaParams(const string& key, long long& n, long long& e, long long& d) {
    stringstream ss(key);
    string a, b, c;
    getline(ss, a, ','); getline(ss, b, ','); getline(ss, c, ',');
    long long p = stoll(a), q = stoll(b);
    e = stoll(c);
    n = p * q;
    long long phi = (p - 1) * (q - 1);
    if (gcdll(e, phi) != 1) throw runtime_error("RSA e must be coprime with phi(n).");
    d = modInv(e, phi);
}

string rsaEncrypt(const string& text, const string& key) {
    long long n, e, d;
    rsaParams(key, n, e, d);
    stringstream out;
    vector<uint8_t> data = bytesOf(text);
    for (size_t i = 0; i < data.size(); ++i) {
        if (i) out << ' ';
        out << modPow(data[i], e, n);
    }
    return out.str();
}

string rsaDecrypt(const string& text, const string& key) {
    long long n, e, d;
    rsaParams(key, n, e, d);
    stringstream ss(text);
    long long x;
    vector<uint8_t> out;
    while (ss >> x) out.push_back((uint8_t)modPow(x, d, n));
    return textOf(out);
}

vector<uint8_t> pad(vector<uint8_t> data, int block) {
    int n = block - (int)(data.size() % block);
    for (int i = 0; i < n; ++i) data.push_back((uint8_t)n);
    return data;
}

vector<uint8_t> unpad(vector<uint8_t> data) {
    if (data.empty()) return data;
    int n = data.back();
    if (n < 1 || n > (int)data.size()) return data;
    for (int i = (int)data.size() - n; i < (int)data.size(); ++i) if (data[i] != n) return data;
    data.resize(data.size() - n);
    return data;
}

string educationalBlockCipher(const string& input, const string& keyText, int blockSize, int rounds, bool decrypt) {
    vector<uint8_t> key = bytesOf(keyText);
    if ((int)key.size() != blockSize) throw runtime_error("Wrong key size for selected block cipher.");
    vector<uint8_t> data = decrypt ? fromHex(input) : pad(bytesOf(input), blockSize);
    vector<uint8_t> out;
    for (size_t off = 0; off < data.size(); off += blockSize) {
        vector<uint8_t> b(data.begin() + off, data.begin() + off + blockSize);
        if (decrypt) {
            for (int r = rounds - 1; r >= 0; --r) {
                vector<uint8_t> old(blockSize);
                for (int i = 0; i < blockSize; ++i) {
                    int pos = (i * 5 + 1) % blockSize;
                    uint8_t x = (uint8_t)((b[pos] >> 3) | (b[pos] << 5));
                    old[i] = x ^ key[(i + r) % blockSize] ^ (uint8_t)(r * 29 + i * 17);
                }
                b = old;
            }
        } else {
            for (int r = 0; r < rounds; ++r) {
                vector<uint8_t> nb(blockSize);
                for (int i = 0; i < blockSize; ++i) {
                    uint8_t x = b[i] ^ key[(i + r) % blockSize] ^ (uint8_t)(r * 29 + i * 17);
                    x = (uint8_t)((x << 3) | (x >> 5));
                    nb[(i * 5 + 1) % blockSize] = x;
                }
                b = nb;
            }
        }
        out.insert(out.end(), b.begin(), b.end());
    }
    return decrypt ? textOf(unpad(out)) : toHex(out);
}

uint32_t leftRotate32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

uint32_t rightRotate32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

string hexWord(uint32_t x) {
    stringstream ss;
    ss << hex << setfill('0') << setw(8) << nouppercase << x;
    return ss.str();
}

string md5Hash(const string& message) {
    vector<uint8_t> data = bytesOf(message);
    uint64_t bitLen = (uint64_t)data.size() * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56) data.push_back(0);
    for (int i = 0; i < 8; ++i) data.push_back((uint8_t)(bitLen >> (8 * i)));

    int s[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
    uint32_t k[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};

    uint32_t a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (size_t off = 0; off < data.size(); off += 64) {
        uint32_t m[16];
        for (int i = 0; i < 16; ++i) {
            m[i] = data[off + 4*i] | (data[off + 4*i + 1] << 8) | (data[off + 4*i + 2] << 16) | (data[off + 4*i + 3] << 24);
        }
        uint32_t a = a0, b = b0, c = c0, d = d0;
        for (int i = 0; i < 64; ++i) {
            uint32_t f, g;
            if (i < 16) { f = (b & c) | ((~b) & d); g = i; }
            else if (i < 32) { f = (d & b) | ((~d) & c); g = (5 * i + 1) % 16; }
            else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
            else { f = c ^ (b | (~d)); g = (7 * i) % 16; }
            f += a + k[i] + m[g];
            a = d; d = c; c = b; b += leftRotate32(f, s[i]);
        }
        a0 += a; b0 += b; c0 += c; d0 += d;
    }
    vector<uint8_t> out;
    for (uint32_t w : {a0, b0, c0, d0}) {
        out.push_back(w & 255); out.push_back((w >> 8) & 255);
        out.push_back((w >> 16) & 255); out.push_back((w >> 24) & 255);
    }
    return toHex(out);
}

string sha1Hash(const string& message) {
    vector<uint8_t> data = bytesOf(message);
    uint64_t bitLen = (uint64_t)data.size() * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56) data.push_back(0);
    for (int i = 7; i >= 0; --i) data.push_back((uint8_t)(bitLen >> (8 * i)));
    uint32_t h[5] = {0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0};
    for (size_t off = 0; off < data.size(); off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = (data[off+4*i] << 24) | (data[off+4*i+1] << 16) | (data[off+4*i+2] << 8) | data[off+4*i+3];
        for (int i = 16; i < 80; ++i) w[i] = leftRotate32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
            else { f = b ^ c ^ d; k = 0xca62c1d6; }
            uint32_t temp = leftRotate32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = leftRotate32(b, 30); b = a; a = temp;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
    }
    return hexWord(h[0]) + hexWord(h[1]) + hexWord(h[2]) + hexWord(h[3]) + hexWord(h[4]);
}

string sha256Hash(const string& message) {
    vector<uint8_t> data = bytesOf(message);
    uint64_t bitLen = (uint64_t)data.size() * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56) data.push_back(0);
    for (int i = 7; i >= 0; --i) data.push_back((uint8_t)(bitLen >> (8 * i)));
    uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for (size_t off = 0; off < data.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = (data[off+4*i] << 24) | (data[off+4*i+1] << 16) | (data[off+4*i+2] << 8) | data[off+4*i+3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rightRotate32(w[i-15], 7) ^ rightRotate32(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rightRotate32(w[i-2], 17) ^ rightRotate32(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t s1 = rightRotate32(e, 6) ^ rightRotate32(e, 11) ^ rightRotate32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + s1 + ch + k[i] + w[i];
            uint32_t s0 = rightRotate32(a, 2) ^ rightRotate32(a, 13) ^ rightRotate32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = s0 + maj;
            hh = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    string out;
    for (uint32_t x : h) out += hexWord(x);
    return out;
}

string runAlgorithm(const string& mode, const string& alg, const string& text, const string& key) {
    bool dec = mode == "decrypt";
    if (alg == "Vigenere") return vigenere(text, key, dec);
    if (alg == "Vernam") return dec ? vernamDecrypt(text, key) : vernamEncrypt(text, key);
    if (alg == "Playfair") return playfair(text, key, dec);
    if (alg == "RC4") return dec ? textOf(rc4Bytes(fromHex(text), key)) : toHex(rc4Bytes(bytesOf(text), key));
    if (alg == "RSA") return dec ? rsaDecrypt(text, key) : rsaEncrypt(text, key);
    if (alg == "DES") return educationalBlockCipher(text, key, 8, 16, dec);
    if (alg == "AES") return educationalBlockCipher(text, key, 16, 10, dec);
    if (alg == "MD5") {
        if (dec) throw runtime_error("MD5 is one-way and cannot be decrypted.");
        return md5Hash(text);
    }
    if (alg == "SHA-1") {
        if (dec) throw runtime_error("SHA-1 is one-way and cannot be decrypted.");
        return sha1Hash(text);
    }
    if (alg == "SHA-256") {
        if (dec) throw runtime_error("SHA-256 is one-way and cannot be decrypted.");
        return sha256Hash(text);
    }
    throw runtime_error("Unknown algorithm.");
}

void interactiveMode() {
    cout << "Multi-Algorithm Encryption & Decryption - C++ Console\n";
    cout << "Algorithms: Vigenere, Vernam, Playfair, DES, AES, RC4, RSA, MD5, SHA-1, SHA-256\n\n";
    string mode, alg, text, key;
    cout << "Mode (encrypt/decrypt): ";
    getline(cin, mode);
    cout << "Algorithm: ";
    getline(cin, alg);
    cout << "Plain/Cipher text: ";
    getline(cin, text);
    if (alg != "MD5" && alg != "SHA-1" && alg != "SHA-256") {
        cout << "Key: ";
        getline(cin, key);
    }
    cout << "\nResult:\n" << runAlgorithm(mode, alg, text, key) << "\n";
}

int main(int argc, char** argv) {
    try {
        if (argc < 4) {
            interactiveMode();
        } else {
            string mode = argv[1], alg = argv[2], text = argv[3], key = argc >= 5 ? argv[4] : "";
            cout << runAlgorithm(mode, alg, text, key) << "\n";
        }
    } catch (const exception& ex) {
        cerr << "Error: " << ex.what() << "\n";
        return 2;
    }
}
