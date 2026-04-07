
# 🔐 AES File Encryptor

A simple, interactive command-line tool to securely encrypt and decrypt files using **AES-256-CBC** encryption in Python.

---

## 🚀 Features

- **AES-256-CBC encryption** — industry-standard symmetric encryption
- **Password-based key derivation** using PBKDF2 with 100,000 iterations (SHA-256)
- **Random salt & IV** generated per encryption for maximum security
- **PKCS#7 padding** handled automatically
- **Interactive CLI** — no flags or arguments needed; guided prompts walk you through each step
- Encrypted files are saved with a `.enc` extension; decrypted files with a `.dec` extension

---

## 🧰 Requirements

- Python 3.6+
- [pycryptodome](https://pypi.org/project/pycryptodome/)

Install the dependency with:

```bash
pip install pycryptodome
```

---

## 📦 Installation

```bash
git clone https://github.com/nadina-k/AES_File-_Encryptor.git
cd AES_File-_Encryptor
pip install pycryptodome
```

---

## ▶️ Usage

Run the script:

```bash
python Encrypt.py
```

You will be presented with an interactive menu:

```
Please choose an option:
1. Encrypt a file
2. Decrypt a file
3. Exit
```

### Encrypting a file

1. Choose option **1**
2. Enter the path to the file you want to encrypt (e.g. `documents/secret.txt`)
3. Enter a password

The encrypted file will be saved as `<original_filename>.enc` in the same directory.

### Decrypting a file

1. Choose option **2**
2. Enter the path to the `.enc` file (e.g. `documents/secret.txt.enc`)
3. Enter the password used during encryption

The decrypted file will be saved as `<original_filename>.dec`.

---

## 🔒 How It Works

1. **Key derivation** — PBKDF2 derives a 256-bit key from your password and a random 16-byte salt using 100,000 SHA-256 iterations.
2. **Encryption** — AES-256 in CBC mode encrypts the padded file data using a randomly generated 16-byte IV.
3. **Output format** — The `.enc` file stores `salt (16 bytes) + IV (16 bytes) + ciphertext`.
4. **Decryption** — The salt and IV are read from the file header, the key is re-derived, and the plaintext is recovered.

---

## ⚠️ Notes

- **Do not lose your password.** There is no way to recover an encrypted file without it.
- The original file is **not deleted** after encryption. Remove it manually if needed.
- This tool is intended for personal or educational use.

---

## 📄 License

This project is open source. Feel free to use and modify it.
