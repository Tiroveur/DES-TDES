# DES-TDES

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
![NumPy](https://img.shields.io/badge/NumPy-013243?style=flat-square&logo=numpy&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/Tiroveur/DES-TDES.svg)](https://github.com/Tiroveur/DES-TDES/stargazers)

Implementation of the **DES** and **Triple DES (3DES)** encryption algorithms in Python.

This project provides a simple and modular approach to encryption and decryption using the Data Encryption Standard and its extended variant.  
It supports both command-line and interactive execution modes.

## Features

- Encrypt and decrypt text using DES or Triple DES (3DES)
- Command-line argument support for automation
- Interactive menu for manual operation
- Padding options: **PKCS5** (default), zero, or none
- Modular Python implementation for easy integration

## Requirements

- Python 3.12.3 or higher
- pip    24.0   or higher

- Dependencies listed in `requirements.txt`

## Installation

1. Clone the repository:

```bash
git clone https://github.com/Tiroveur/DES-TDES.git
cd DES-TDES
```

2. (Recommended) Create and activate a virtual environment:

```bash
python -m venv env
source env/bin/activate      # Linux/macOS
env\Scripts\activate         # Windows
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

## Project Structure

```bash
.
├── LICENSE
├── README.md
├── requirements.txt
└── src
    ├── DES.py
    ├── main.py
    └── TripleDES.py
```

## Usage

### Command-line Mode

Encrypt with DES:

```bash
python src/main.py --algo des --mode encrypt --text "Hello world" --key "MyKey"
```

Decrypt with DES:

```bash
python src/main.py --algo des --mode decrypt --text "EncryptedText" --key "MyKey"
```

Encrypt with Triple DES:

```bash
python src/main.py --algo 3des --mode encrypt --text "Hello world" --key1 "Key1" --key2 "Key2" --key3 "Key3"
```

Decrypt with Triple DES:

```bash
python src/main.py --algo 3des --mode decrypt --text "EncryptedText" --key1 "Key1" --key2 "Key2" --key3 "Key3"
```

### Interactive Mode

Simply run:

```bash
python src/main.py
```

Follow the prompts to select the algorithm, enter keys, mode, and text.

## Notes

- It is recommended to handle encrypted output as **binary data** to avoid issues with non-printable characters.
- Padding is automatically applied based on the selected method (**PKCS5** by default).

## License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) for details.
