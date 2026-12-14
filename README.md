# StegoGuard 🔐
### Secure Message Hiding Using Steganography

StegoGuard is a Python-based desktop application that combines **cryptography and image steganography** to protect confidential text messages. It encrypts messages and hides the encrypted data inside PNG images, allowing information to be concealed within ordinary-looking image files.

The application uses **AES-256-GCM encryption** for message confidentiality and authentication, **PBKDF2-HMAC-SHA256** for password-based key derivation, and **Least Significant Bit (LSB)** steganography for hiding data inside image pixels.

## ✨ Features

- **Secure Message Encryption:** Encrypts secret messages using AES-256-GCM.
- **Password-Based Protection:** Derives encryption keys using PBKDF2-HMAC-SHA256.
- **Image Steganography:** Hides encrypted messages inside PNG images using LSB encoding.
- **Message Extraction:** Extracts hidden data and decrypts it using the correct password.
- **MySQL Integration:** Maintains application activity history using MySQL.
- **Security Center:** Provides a dedicated interface for security-related information.
- **Modern Desktop Interface:** Uses CustomTkinter for a dark-themed graphical user interface.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application development |
| CustomTkinter | Graphical user interface |
| Pillow | Image processing |
| Cryptography | Encryption and key derivation |
| AES-256-GCM | Authenticated encryption |
| PBKDF2-HMAC-SHA256 | Password-based key derivation |
| LSB Steganography | Hiding encrypted data in images |
| MySQL Server | Activity history storage |
| MySQL Connector/Python | Database connectivity |

## 🔒 Security Implementation

**AES-256-GCM**

Encrypts messages and provides authentication to detect unauthorized modifications.

**PBKDF2-HMAC-SHA256**

Derives a cryptographic key from the user's password using a salt and repeated hashing.

**LSB Steganography**

Stores hidden information in the least significant bits of image color channels, making the changes difficult to notice visually.

**PNG Image Support**

PNG is used because it preserves pixel data. JPEG compression can damage hidden information and make extraction unsuccessful.

## ⚙️ How It Works

### Hiding a Message

1. Enter the secret text message.
2. Provide a password.
3. Generate an encryption key using PBKDF2.
4. Encrypt the message using AES-256-GCM.
5. Embed the encrypted data into a selected PNG image using LSB steganography.
6. Save the resulting image.

### Extracting a Message

1. Select the PNG image containing hidden data.
2. Enter the correct password.
3. Extract the encrypted data from the image.
4. Decrypt the data using AES-256-GCM.
5. Display the original message if authentication succeeds.

## 📁 Project Structure

```text
StegoGuard/
│
├── main.py
├── requirements.txt
├── stegoguard_database.sql
├── README.md
├── .gitignore
│
└── output/
```

## 🚀 Installation and Setup

### Prerequisites

- Python 3.x
- MySQL Server
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/Hania-Eman1/StegoGuard.git
```

### 2. Navigate to the Project Folder

```bash
cd StegoGuard
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure the Database

Open MySQL Shell or MySQL Workbench and execute the SQL script:

```text
stegoguard_database.sql
```

This creates the `stegoguard_db` database and the required activity table.

### 5. Configure MySQL Credentials

Set your local MySQL username and password in the application's database configuration. Keep credentials private and never commit them to the repository.

### 6. Run the Application

```bash
python main.py
```

## 📌 Important Notes

- PNG images are required for reliable message hiding and extraction.
- The correct password is necessary to decrypt the hidden message.
- Avoid modifying or recompressing encoded images.
- Never share encryption passwords or database credentials.
- Activity history should store operation metadata, not secret messages or passwords.

## 🎯 Project Objective

The objective of StegoGuard is to demonstrate how cryptography and steganography can work together to provide an additional layer of information security. It provides a practical implementation of encrypted message hiding through a desktop application with database integration.

---

**Developed using Python, Cryptography, Image Processing, and MySQL.**
