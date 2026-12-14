"""
StegoGuard - Secure Message Hiding using Steganography
Information Security Project
Team:
- Hania Eman (FA24-BCS-005)
- Khadija Sohail (FA24-BCS-022)
- Noorulain Malik (FA24-BCS-036)
Supervisor: Maryam Ali

Run:
    python main.py

Required packages:
    pip install -r requirements.txt

Database:
    MySQL Server must be running. Set DB_PASSWORD below to your MySQL password.
"""

import os
import mysql.connector
from mysql.connector import Error as MySQLError
import struct
import tkinter as tk
from tkinter import filedialog, messagebox
from datetime import datetime

import customtkinter as ctk
from PIL import Image, ImageTk
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------- APP SETTINGS ---------------------------- #

APP_NAME = "StegoGuard"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
# Change DB_PASSWORD to the password you use for your MySQL root account.
DB_HOST = "localhost"
DB_USER = "root"
DB_PASSWORD = "@Root123"
DB_NAME = "stegoguard_db"

os.makedirs(OUTPUT_DIR, exist_ok=True)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG = "#0B1120"
SIDEBAR = "#101A2D"
CARD = "#162238"
CARD_LIGHT = "#1C2B45"
ACCENT = "#3B82F6"
ACCENT_HOVER = "#2563EB"
CYAN = "#22D3EE"
GREEN = "#22C55E"
RED = "#EF4444"
TEXT = "#F1F5F9"
MUTED = "#94A3B8"
BORDER = "#263650"

MAGIC = b"SGD1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
PBKDF2_ITERATIONS = 300_000


# ---------------------------- DATABASE ---------------------------- #

def get_db_connection():
    """Connect Python to the StegoGuard MySQL database."""
    return mysql.connector.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME
    )


def initialize_database():
    """Create the database and activity table if they do not exist."""
    # First connect to MySQL Server without selecting a database.
    server_connection = mysql.connector.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASSWORD
    )
    server_cursor = server_connection.cursor()
    server_cursor.execute(
        f"CREATE DATABASE IF NOT EXISTS {DB_NAME} "
        "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
    )
    server_cursor.close()
    server_connection.close()

    # Now create the activity table inside stegoguard_db.
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS activity (
            id INT AUTO_INCREMENT PRIMARY KEY,
            action VARCHAR(100) NOT NULL,
            details TEXT NOT NULL,
            timestamp DATETIME NOT NULL
        )
    """)
    connection.commit()
    cursor.close()
    connection.close()


def add_activity(action, details):
    """Save activity information, never the secret message or password."""
    connection = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO activity (action, details, timestamp) VALUES (%s, %s, %s)",
            (action, details, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        )
        connection.commit()
        cursor.close()
    except MySQLError as error:
        print("History database error:", error)
    finally:
        if connection is not None and connection.is_connected():
            connection.close()


def get_activities():
    connection = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute(
            "SELECT action, details, timestamp FROM activity ORDER BY id DESC"
        )
        rows = cursor.fetchall()
        cursor.close()
        return rows
    except MySQLError as error:
        print("History database error:", error)
        return []
    finally:
        if connection is not None and connection.is_connected():
            connection.close()


# ---------------------------- ENCRYPTION ---------------------------- #

def derive_key(password, salt):
    """Create a 256-bit key from the user's password and a random salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_message(message, password):
    """
    Encrypt text using AES-256-GCM.
    The returned payload contains: magic + salt + nonce + ciphertext/tag.
    """
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    encrypted = AESGCM(key).encrypt(nonce, message.encode("utf-8"), None)
    return MAGIC + salt + nonce + encrypted


def decrypt_message(payload, password):
    """Authenticate and decrypt a StegoGuard payload."""
    minimum_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 16
    if len(payload) < minimum_size or not payload.startswith(MAGIC):
        raise ValueError("This image does not contain a valid StegoGuard message.")

    offset = len(MAGIC)
    salt = payload[offset:offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = payload[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE
    encrypted = payload[offset:]

    key = derive_key(password, salt)
    try:
        decrypted = AESGCM(key).decrypt(nonce, encrypted, None)
        return decrypted.decode("utf-8")
    except Exception:
        raise ValueError("Incorrect password or the hidden data has been damaged.")


# ---------------------------- STEGANOGRAPHY ---------------------------- #

def bytes_to_bits(data):
    return ''.join(format(byte, "08b") for byte in data)


def bits_to_bytes(bits):
    return bytes(int(bits[index:index + 8], 2)
                 for index in range(0, len(bits), 8))


def image_capacity(image):
    """Return maximum payload bytes available after the 4-byte length header."""
    rgb = image.convert("RGB")
    usable_bits = rgb.width * rgb.height * 3
    return max(0, (usable_bits // 8) - 4)


def encode_message(image_path, payload, output_path):
    """
    Store payload length followed by payload bits in RGB channel LSBs.
    PNG is required because JPEG compression can destroy LSB data.
    """
    if not image_path.lower().endswith(".png"):
        raise ValueError("Please select a PNG image. JPEG is not supported.")

    image = Image.open(image_path).convert("RGB")
    pixels = list(image.getdata())

    payload_with_length = struct.pack(">I", len(payload)) + payload
    bits = bytes_to_bits(payload_with_length)

    available_bits = len(pixels) * 3
    if len(bits) > available_bits:
        raise ValueError(
            f"Message is too large for this image.\n"
            f"Required: {len(payload)} bytes\n"
            f"Available: {image_capacity(image)} bytes"
        )

    bit_index = 0
    new_pixels = []

    for pixel in pixels:
        new_channels = []
        for channel in pixel:
            if bit_index < len(bits):
                channel = (channel & 254) | int(bits[bit_index])
                bit_index += 1
            new_channels.append(channel)
        new_pixels.append(tuple(new_channels))

    result = Image.new("RGB", image.size)
    result.putdata(new_pixels)
    result.save(output_path, format="PNG")
    return image.size, image_capacity(image)


def decode_message(image_path):
    """Read the length header and return the embedded encrypted payload."""
    image = Image.open(image_path).convert("RGB")
    pixels = list(image.getdata())

    header_bits = []
    for pixel in pixels:
        for channel in pixel:
            header_bits.append(str(channel & 1))
            if len(header_bits) == 32:
                break
        if len(header_bits) == 32:
            break

    if len(header_bits) < 32:
        raise ValueError("The selected image is too small.")

    payload_length = struct.unpack(">I", bits_to_bytes(''.join(header_bits)))[0]
    maximum_payload = (len(pixels) * 3 // 8) - 4

    if payload_length <= 0 or payload_length > maximum_payload:
        raise ValueError("No valid StegoGuard message was found in this image.")

    total_bits = (4 + payload_length) * 8
    extracted_bits = []
    for pixel in pixels:
        for channel in pixel:
            extracted_bits.append(str(channel & 1))
            if len(extracted_bits) == total_bits:
                break
        if len(extracted_bits) == total_bits:
            break

    if len(extracted_bits) != total_bits:
        raise ValueError("The hidden data appears to be incomplete.")

    all_data = bits_to_bytes(''.join(extracted_bits))
    stored_length = struct.unpack(">I", all_data[:4])[0]
    if stored_length != payload_length:
        raise ValueError("The hidden data length is invalid.")

    return all_data[4:]


# ---------------------------- REUSABLE GUI HELPERS ---------------------------- #

class StegoGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        initialize_database()

        self.title("StegoGuard | Secure Message Hiding")
        self.geometry("1180x760")
        self.minsize(1000, 650)
        self.configure(fg_color=BG)

        self.current_page = None
        self.selected_image_path = None
        self.selected_extract_path = None
        self.hide_preview_image = None
        self.extract_preview_image = None
        self.nav_buttons = {}

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.create_sidebar()
        self.create_main_area()
        self.show_page("Dashboard")

    def create_sidebar(self):
        self.sidebar = ctk.CTkFrame(
            self, width=235, corner_radius=0, fg_color=SIDEBAR
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        logo = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        logo.pack(fill="x", padx=20, pady=(28, 32))

        ctk.CTkLabel(
            logo, text="🛡", font=ctk.CTkFont(size=34)
        ).pack(side="left", padx=(0, 10))

        title_box = ctk.CTkFrame(logo, fg_color="transparent")
        title_box.pack(side="left")
        ctk.CTkLabel(
            title_box, text="STEGO", font=ctk.CTkFont(size=21, weight="bold"),
            text_color=TEXT
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_box, text="GUARD", font=ctk.CTkFont(size=12, weight="bold"),
            text_color=CYAN
        ).pack(anchor="w")

        ctk.CTkLabel(
            self.sidebar, text="MAIN MENU", text_color=MUTED,
            font=ctk.CTkFont(size=10, weight="bold")
        ).pack(anchor="w", padx=24, pady=(0, 10))

        menu_items = [
            ("Dashboard", "⌂"),
            ("Hide Message", "✉"),
            ("Extract Message", "⌕"),
            ("Security Center", "◆"),
            ("Activity History", "◷")
        ]

        for page, symbol in menu_items:
            button = ctk.CTkButton(
                self.sidebar,
                text=f"  {symbol}     {page}",
                anchor="w",
                height=44,
                corner_radius=9,
                fg_color="transparent",
                hover_color=CARD_LIGHT,
                text_color=MUTED,
                font=ctk.CTkFont(size=13),
                command=lambda p=page: self.show_page(p)
            )
            button.pack(fill="x", padx=13, pady=4)
            self.nav_buttons[page] = button

        ctk.CTkFrame(self.sidebar, height=1, fg_color=BORDER).pack(
            fill="x", padx=20, pady=(25, 18)
        )

        ctk.CTkLabel(
            self.sidebar, text="INFORMATION SECURITY PROJECT",
            text_color=MUTED, font=ctk.CTkFont(size=9)
        ).pack(anchor="w", padx=20)

        ctk.CTkLabel(
            self.sidebar, text="Version 1.0.0",
            text_color="#64748B", font=ctk.CTkFont(size=10)
        ).pack(anchor="w", padx=20, pady=(5, 0))

        bottom = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=20, pady=20)
        ctk.CTkLabel(
            bottom, text="●  LOCAL SYSTEM",
            text_color=GREEN, font=ctk.CTkFont(size=10, weight="bold")
        ).pack(anchor="w")

    def create_main_area(self):
        self.main = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.main.grid(row=0, column=1, sticky="nsew", padx=0, pady=0)
        self.main.grid_rowconfigure(1, weight=1)
        self.main.grid_columnconfigure(0, weight=1)

        self.header = ctk.CTkFrame(self.main, fg_color=BG, corner_radius=0)
        self.header.grid(row=0, column=0, sticky="ew", padx=30, pady=(22, 12))
        self.header.grid_columnconfigure(0, weight=1)

        self.page_title = ctk.CTkLabel(
            self.header, text="", text_color=TEXT,
            font=ctk.CTkFont(size=25, weight="bold")
        )
        self.page_title.grid(row=0, column=0, sticky="w")

        self.page_subtitle = ctk.CTkLabel(
            self.header, text="", text_color=MUTED,
            font=ctk.CTkFont(size=12)
        )
        self.page_subtitle.grid(row=1, column=0, sticky="w", pady=(4, 0))

        self.content = ctk.CTkScrollableFrame(
            self.main, fg_color=BG, corner_radius=0
        )
        self.content.grid(row=1, column=0, sticky="nsew", padx=25, pady=(0, 20))

    def show_page(self, page):
        self.current_page = page
        for name, button in self.nav_buttons.items():
            if name == page:
                button.configure(fg_color=ACCENT, text_color="white")
            else:
                button.configure(fg_color="transparent", text_color=MUTED)

        for widget in self.content.winfo_children():
            widget.destroy()

        page_info = {
            "Dashboard": ("Dashboard", "Your secure message-hiding workspace"),
            "Hide Message": ("Hide a Secret Message", "Encrypt your message and conceal it inside a PNG image"),
            "Extract Message": ("Extract a Secret Message", "Recover and decrypt a message from a StegoGuard image"),
            "Security Center": ("Security Center", "Understand the protection techniques used by StegoGuard"),
            "Activity History": ("Activity History", "Review recent operations performed in this application")
        }
        self.page_title.configure(text=page_info[page][0])
        self.page_subtitle.configure(text=page_info[page][1])

        if page == "Dashboard":
            self.build_dashboard()
        elif page == "Hide Message":
            self.build_hide_page()
        elif page == "Extract Message":
            self.build_extract_page()
        elif page == "Security Center":
            self.build_security_page()
        elif page == "Activity History":
            self.build_history_page()

    def card(self, parent, title=None):
        frame = ctk.CTkFrame(
            parent, fg_color=CARD, corner_radius=14,
            border_width=1, border_color=BORDER
        )
        if title:
            ctk.CTkLabel(
                frame, text=title, text_color=TEXT,
                font=ctk.CTkFont(size=15, weight="bold")
            ).pack(anchor="w", padx=18, pady=(16, 10))
        return frame

    def section_label(self, parent, text):
        ctk.CTkLabel(
            parent, text=text, text_color=TEXT,
            font=ctk.CTkFont(size=14, weight="bold")
        ).pack(anchor="w", pady=(15, 8))

    def primary_button(self, parent, text, command, width=180):
        return ctk.CTkButton(
            parent, text=text, command=command, width=width, height=42,
            corner_radius=9, fg_color=ACCENT, hover_color=ACCENT_HOVER,
            font=ctk.CTkFont(size=13, weight="bold")
        )

    def secondary_button(self, parent, text, command, width=150):
        return ctk.CTkButton(
            parent, text=text, command=command, width=width, height=38,
            corner_radius=9, fg_color=CARD_LIGHT, hover_color="#30415F",
            text_color=TEXT, font=ctk.CTkFont(size=12)
        )

    def show_status(self, label, message, success=True):
        label.configure(
            text=message,
            text_color=GREEN if success else RED
        )

    # ---------------------------- DASHBOARD ---------------------------- #

    def build_dashboard(self):
        welcome = ctk.CTkFrame(self.content, fg_color=CARD, corner_radius=16)
        welcome.pack(fill="x", pady=(5, 18))

        left = ctk.CTkFrame(welcome, fg_color="transparent")
        left.pack(side="left", fill="both", expand=True, padx=24, pady=24)

        ctk.CTkLabel(
            left, text="WELCOME TO STEGOGUARD",
            text_color=CYAN, font=ctk.CTkFont(size=11, weight="bold")
        ).pack(anchor="w")
        ctk.CTkLabel(
            left, text="Hide your message.\nProtect your privacy.",
            text_color=TEXT, justify="left",
            font=ctk.CTkFont(size=27, weight="bold")
        ).pack(anchor="w", pady=(10, 8))
        ctk.CTkLabel(
            left,
            text="A simple security application combining encryption\nand image steganography.",
            text_color=MUTED, justify="left",
            font=ctk.CTkFont(size=12)
        ).pack(anchor="w", pady=(0, 15))
        self.primary_button(
            left, "  Hide a Message  →",
            lambda: self.show_page("Hide Message"), width=190
        ).pack(anchor="w")

        right = ctk.CTkFrame(welcome, fg_color=CARD_LIGHT, corner_radius=14, width=160, height=160)
        right.pack(side="right", padx=25, pady=25)
        right.pack_propagate(False)
        ctk.CTkLabel(right, text="🛡", font=ctk.CTkFont(size=65)).pack(expand=True)
        ctk.CTkLabel(
            right, text="AES-256  •  LSB",
            text_color=CYAN, font=ctk.CTkFont(size=10, weight="bold")
        ).pack(pady=(0, 15))

        stats = ctk.CTkFrame(self.content, fg_color="transparent")
        stats.pack(fill="x", pady=(0, 15))
        stats.grid_columnconfigure((0, 1, 2), weight=1)

        activities = get_activities()
        hidden = sum(1 for row in activities if row[0] == "Message Hidden")
        extracted = sum(1 for row in activities if row[0] == "Message Extracted")

        for col, (number, label, color) in enumerate([
            (str(hidden), "Messages Hidden", CYAN),
            (str(extracted), "Messages Extracted", GREEN),
            (str(len(activities)), "Total Activities", TEXT)
        ]):
            box = ctk.CTkFrame(stats, fg_color=CARD, corner_radius=12)
            box.grid(row=0, column=col, sticky="ew", padx=5)
            ctk.CTkLabel(
                box, text=number, text_color=color,
                font=ctk.CTkFont(size=28, weight="bold")
            ).pack(anchor="w", padx=17, pady=(14, 0))
            ctk.CTkLabel(
                box, text=label, text_color=MUTED,
                font=ctk.CTkFont(size=11)
            ).pack(anchor="w", padx=17, pady=(0, 14))

        self.section_label(self.content, "How StegoGuard works")
        steps = ctk.CTkFrame(self.content, fg_color="transparent")
        steps.pack(fill="x")
        steps.grid_columnconfigure((0, 1, 2), weight=1)
        for col, (num, title, desc) in enumerate([
            ("01", "Encrypt", "Protect text with a password-derived AES key."),
            ("02", "Hide", "Embed encrypted data into PNG pixel bits."),
            ("03", "Extract", "Recover and decrypt with the correct password.")
        ]):
            box = ctk.CTkFrame(steps, fg_color=CARD, corner_radius=12)
            box.grid(row=0, column=col, sticky="nsew", padx=5)
            ctk.CTkLabel(
                box, text=num, text_color=CYAN,
                font=ctk.CTkFont(size=22, weight="bold")
            ).pack(anchor="w", padx=15, pady=(14, 5))
            ctk.CTkLabel(
                box, text=title, text_color=TEXT,
                font=ctk.CTkFont(size=14, weight="bold")
            ).pack(anchor="w", padx=15)
            ctk.CTkLabel(
                box, text=desc, text_color=MUTED,
                wraplength=210, justify="left",
                font=ctk.CTkFont(size=11)
            ).pack(anchor="w", padx=15, pady=(5, 15))

        self.section_label(self.content, "Project information")
        info = self.card(self.content)
        info.pack(fill="x")
        ctk.CTkLabel(
            info,
            text=("Developed by: Hania Eman, Khadija Sohail and Noorulain Malik\n"
                  "Supervisor: Maryam Ali\n"
                  "Department of Computer Science | COMSATS University Islamabad, Abbottabad Campus"),
            text_color=MUTED, justify="left",
            font=ctk.CTkFont(size=11)
        ).pack(anchor="w", padx=18, pady=15)

    # ---------------------------- HIDE PAGE ---------------------------- #

    def build_hide_page(self):
        layout = ctk.CTkFrame(self.content, fg_color="transparent")
        layout.pack(fill="both", expand=True)
        layout.grid_columnconfigure((0, 1), weight=1)

        left = self.card(layout, "01  Select Cover Image")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=5)

        self.hide_image_preview = ctk.CTkLabel(
            left, text="🖼\n\nNo image selected\nChoose a PNG image",
            text_color=MUTED, fg_color=CARD_LIGHT,
            corner_radius=10, width=300, height=210,
            font=ctk.CTkFont(size=14)
        )
        self.hide_image_preview.pack(padx=16, pady=8, fill="x")

        self.primary_button(
            left, "Choose PNG Image", self.choose_hide_image
        ).pack(padx=16, pady=10, anchor="w")

        self.hide_image_info = ctk.CTkLabel(
            left, text="Supported format: PNG",
            text_color=MUTED, font=ctk.CTkFont(size=10)
        )
        self.hide_image_info.pack(anchor="w", padx=16, pady=(0, 15))

        right = self.card(layout, "02  Enter Secret Message")
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 0), pady=5)

        ctk.CTkLabel(
            right, text="Your message", text_color=MUTED
        ).pack(anchor="w", padx=16, pady=(5, 5))
        self.message_box = ctk.CTkTextbox(
            right, height=125, fg_color=CARD_LIGHT,
            border_color=BORDER, border_width=1,
            text_color=TEXT, corner_radius=8
        )
        self.message_box.pack(fill="x", padx=16)

        ctk.CTkLabel(
            right, text="Password", text_color=MUTED
        ).pack(anchor="w", padx=16, pady=(14, 5))
        self.hide_password = ctk.CTkEntry(
            right, placeholder_text="Enter a strong password",
            show="*", height=40, fg_color=CARD_LIGHT,
            border_color=BORDER
        )
        self.hide_password.pack(fill="x", padx=16)

        self.hide_strength = ctk.CTkLabel(
            right, text="Password strength: Not checked",
            text_color=MUTED, font=ctk.CTkFont(size=10)
        )
        self.hide_strength.pack(anchor="w", padx=16, pady=(6, 0))
        self.hide_password.bind("<KeyRelease>", self.update_password_strength)

        self.hide_capacity = ctk.CTkLabel(
            right, text="Image capacity: Select an image first",
            text_color=MUTED, font=ctk.CTkFont(size=10)
        )
        self.hide_capacity.pack(anchor="w", padx=16, pady=(12, 0))

        self.primary_button(
            right, "  Encrypt & Hide Message  →",
            self.hide_message, width=230
        ).pack(anchor="w", padx=16, pady=(18, 10))

        self.hide_status = ctk.CTkLabel(
            self.content, text="",
            font=ctk.CTkFont(size=12), wraplength=700
        )
        self.hide_status.pack(anchor="w", pady=(12, 0))

        note = ctk.CTkLabel(
            self.content,
            text="Tip: Use PNG images. Do not edit or compress the generated image after hiding the message.",
            text_color=MUTED, font=ctk.CTkFont(size=10), wraplength=800
        )
        note.pack(anchor="w", pady=(12, 5))

    def choose_hide_image(self):
        path = filedialog.askopenfilename(
            title="Select a PNG image",
            filetypes=[("PNG Images", "*.png")]
        )
        if not path:
            return
        try:
            image = Image.open(path).convert("RGB")
            preview = image.copy()
            preview.thumbnail((300, 190))
            self.hide_preview_image = ctk.CTkImage(
                light_image=preview, dark_image=preview, size=preview.size
            )
            self.hide_image_preview.configure(
                image=self.hide_preview_image, text=""
            )
            self.selected_image_path = path
            capacity = image_capacity(image)
            self.hide_image_info.configure(
                text=f"{os.path.basename(path)}  •  {image.width} × {image.height}"
            )
            self.hide_capacity.configure(
                text=f"Approximate payload capacity: {capacity:,} bytes"
            )
            self.show_status(self.hide_status, "PNG image selected.", True)
        except Exception as error:
            self.show_status(self.hide_status, f"Could not open image: {error}", False)

    def update_password_strength(self, event=None):
        password = self.hide_password.get()
        if not password:
            result, color = "Not checked", MUTED
        else:
            score = 0
            score += len(password) >= 8
            score += any(c.islower() for c in password)
            score += any(c.isupper() for c in password)
            score += any(c.isdigit() for c in password)
            score += any(not c.isalnum() for c in password)
            if score <= 2:
                result, color = "Weak", RED
            elif score <= 4:
                result, color = "Medium", "#F59E0B"
            else:
                result, color = "Strong", GREEN
        self.hide_strength.configure(
            text=f"Password strength: {result}", text_color=color
        )

    def hide_message(self):
        message = self.message_box.get("1.0", "end").strip()
        password = self.hide_password.get()

        if not self.selected_image_path:
            self.show_status(self.hide_status, "Please select a PNG image first.", False)
            return
        if not message:
            self.show_status(self.hide_status, "Please enter a secret message.", False)
            return
        if len(password) < 8:
            self.show_status(self.hide_status, "Use a password with at least 8 characters.", False)
            return

        try:
            encrypted_payload = encrypt_message(message, password)
            default_name = "stegoguard_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".png"
            output_path = filedialog.asksaveasfilename(
                title="Save StegoGuard image",
                initialdir=OUTPUT_DIR,
                initialfile=default_name,
                defaultextension=".png",
                filetypes=[("PNG Images", "*.png")]
            )
            if not output_path:
                return
            if not output_path.lower().endswith(".png"):
                output_path += ".png"

            size, capacity = encode_message(
                self.selected_image_path, encrypted_payload, output_path
            )
            add_activity(
                "Message Hidden",
                f"Saved {os.path.basename(output_path)} | Image {size[0]}x{size[1]}"
            )
            self.show_status(
                self.hide_status,
                f"Success! Encrypted message hidden in:\n{output_path}",
                True
            )
            messagebox.showinfo(
                "StegoGuard",
                "Your message was encrypted and hidden successfully!\n\n"
                f"Saved image:\n{output_path}"
            )
        except Exception as error:
            self.show_status(self.hide_status, str(error), False)

    # ---------------------------- EXTRACT PAGE ---------------------------- #

    def build_extract_page(self):
        card = self.card(self.content, "Recover a Hidden Message")
        card.pack(fill="x", pady=5)

        self.extract_image_preview = ctk.CTkLabel(
            card, text="🖼\n\nNo StegoGuard image selected",
            text_color=MUTED, fg_color=CARD_LIGHT,
            corner_radius=10, width=400, height=210,
            font=ctk.CTkFont(size=14)
        )
        self.extract_image_preview.pack(fill="x", padx=18, pady=(5, 12))

        self.secondary_button(
            card, "Choose StegoGuard PNG", self.choose_extract_image, width=210
        ).pack(anchor="w", padx=18)

        self.extract_image_info = ctk.CTkLabel(
            card, text="Select the PNG image containing your hidden message.",
            text_color=MUTED, font=ctk.CTkFont(size=10)
        )
        self.extract_image_info.pack(anchor="w", padx=18, pady=(8, 14))

        ctk.CTkLabel(
            card, text="Password used during hiding",
            text_color=MUTED
        ).pack(anchor="w", padx=18, pady=(5, 5))

        self.extract_password = ctk.CTkEntry(
            card, placeholder_text="Enter the correct password",
            show="*", height=42, fg_color=CARD_LIGHT,
            border_color=BORDER, width=400
        )
        self.extract_password.pack(anchor="w", padx=18)

        self.primary_button(
            card, "  Extract & Decrypt Message  →",
            self.extract_message, width=240
        ).pack(anchor="w", padx=18, pady=16)

        result_card = self.card(self.content, "Decrypted Message")
        result_card.pack(fill="x", pady=(12, 5))

        self.extracted_text = ctk.CTkTextbox(
            result_card, height=130, fg_color=CARD_LIGHT,
            border_color=BORDER, border_width=1,
            text_color=TEXT, corner_radius=8
        )
        self.extracted_text.pack(fill="x", padx=16, pady=(5, 10))
        self.extracted_text.configure(state="disabled")

        buttons = ctk.CTkFrame(result_card, fg_color="transparent")
        buttons.pack(fill="x", padx=16, pady=(0, 12))
        self.secondary_button(
            buttons, "Copy Message", self.copy_extracted, width=130
        ).pack(side="left")

        self.extract_status = ctk.CTkLabel(
            self.content, text="", text_color=MUTED,
            font=ctk.CTkFont(size=12), wraplength=750
        )
        self.extract_status.pack(anchor="w", pady=(10, 0))

    def choose_extract_image(self):
        path = filedialog.askopenfilename(
            title="Select StegoGuard PNG",
            filetypes=[("PNG Images", "*.png")]
        )
        if not path:
            return
        try:
            image = Image.open(path).convert("RGB")
            preview = image.copy()
            preview.thumbnail((400, 190))
            self.extract_preview_image = ctk.CTkImage(
                light_image=preview, dark_image=preview, size=preview.size
            )
            self.extract_image_preview.configure(
                image=self.extract_preview_image, text=""
            )
            self.selected_extract_path = path
            self.extract_image_info.configure(
                text=f"{os.path.basename(path)}  •  {image.width} × {image.height}"
            )
            self.show_status(self.extract_status, "Image selected.", True)
        except Exception as error:
            self.show_status(self.extract_status, f"Could not open image: {error}", False)

    def extract_message(self):
        if not self.selected_extract_path:
            self.show_status(self.extract_status, "Please select an image first.", False)
            return
        password = self.extract_password.get()
        if not password:
            self.show_status(self.extract_status, "Please enter the password.", False)
            return

        try:
            payload = decode_message(self.selected_extract_path)
            message = decrypt_message(payload, password)

            self.extracted_text.configure(state="normal")
            self.extracted_text.delete("1.0", "end")
            self.extracted_text.insert("1.0", message)
            self.extracted_text.configure(state="disabled")

            add_activity(
                "Message Extracted",
                f"Recovered message from {os.path.basename(self.selected_extract_path)}"
            )
            self.show_status(
                self.extract_status, "Message authenticated and decrypted successfully.", True
            )
        except Exception as error:
            self.extracted_text.configure(state="normal")
            self.extracted_text.delete("1.0", "end")
            self.extracted_text.configure(state="disabled")
            self.show_status(self.extract_status, str(error), False)

    def copy_extracted(self):
        self.extracted_text.configure(state="normal")
        text = self.extracted_text.get("1.0", "end").strip()
        self.extracted_text.configure(state="disabled")
        if not text:
            self.show_status(self.extract_status, "There is no extracted message to copy.", False)
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.show_status(self.extract_status, "Message copied to clipboard.", True)

    # ---------------------------- SECURITY CENTER ---------------------------- #

    def build_security_page(self):
        intro = self.card(self.content)
        intro.pack(fill="x", pady=5)
        ctk.CTkLabel(
            intro, text="Multiple layers of protection",
            text_color=TEXT, font=ctk.CTkFont(size=19, weight="bold")
        ).pack(anchor="w", padx=18, pady=(17, 5))
        ctk.CTkLabel(
            intro,
            text="StegoGuard combines encryption and steganography. Encryption protects the content, "
                 "while steganography conceals the encrypted data inside an image.",
            text_color=MUTED, wraplength=800, justify="left"
        ).pack(anchor="w", padx=18, pady=(0, 17))

        security_items = [
            ("01", "AES-256-GCM Encryption",
             "Encrypts the message before it is hidden. GCM also checks authenticity, so modified "
             "encrypted data or an incorrect password causes decryption to fail."),
            ("02", "PBKDF2 Password-Based Key Derivation",
             "Uses PBKDF2-HMAC-SHA256 with a random 16-byte salt and 300,000 iterations to derive "
             "a 256-bit encryption key from the user's password."),
            ("03", "LSB Steganography",
             "Stores the encrypted payload in the least significant bit of RGB image channels. "
             "The pixel changes are very small, so the image usually looks unchanged."),
            ("04", "Random Salt and Nonce",
             "A fresh random salt and nonce are created for each encryption operation. They are "
             "stored with the encrypted payload; they are not secret passwords."),
            ("05", "Local Activity History",
             "MySQL stores the operation type, file name and time. The application does not "
             "save the secret message or password in its activity database.")
        ]

        for number, title, description in security_items:
            item = self.card(self.content)
            item.pack(fill="x", pady=6)
            row = ctk.CTkFrame(item, fg_color="transparent")
            row.pack(fill="x", padx=16, pady=14)
            ctk.CTkLabel(
                row, text=number, text_color=CYAN,
                font=ctk.CTkFont(size=20, weight="bold"), width=45
            ).pack(side="left", anchor="n")
            text_box = ctk.CTkFrame(row, fg_color="transparent")
            text_box.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(
                text_box, text=title, text_color=TEXT,
                font=ctk.CTkFont(size=14, weight="bold")
            ).pack(anchor="w")
            ctk.CTkLabel(
                text_box, text=description, text_color=MUTED,
                wraplength=750, justify="left",
                font=ctk.CTkFont(size=11)
            ).pack(anchor="w", pady=(5, 0))

        warning = self.card(self.content, "Important Security Notes")
        warning.pack(fill="x", pady=(10, 5))
        ctk.CTkLabel(
            warning,
            text=("• Use a long, unique password and share it with the intended receiver securely.\n"
                  "• Keep the generated image in PNG format. JPEG compression, resizing, filters or editing can damage hidden data.\n"
                  "• LSB steganography is a basic educational technique; it does not guarantee that the presence of hidden data cannot be detected."),
            text_color=MUTED, justify="left", wraplength=800
        ).pack(anchor="w", padx=18, pady=(0, 16))

    # ---------------------------- HISTORY PAGE ---------------------------- #

    def build_history_page(self):
        top = ctk.CTkFrame(self.content, fg_color="transparent")
        top.pack(fill="x", pady=(5, 12))
        ctk.CTkLabel(
            top, text="Recent application operations",
            text_color=MUTED, font=ctk.CTkFont(size=12)
        ).pack(side="left")
        self.secondary_button(
            top, "Refresh", lambda: self.show_page("Activity History"), width=100
        ).pack(side="right")

        entries = get_activities()
        if not entries:
            empty = self.card(self.content)
            empty.pack(fill="x", pady=10)
            ctk.CTkLabel(
                empty, text="◷", text_color=CYAN,
                font=ctk.CTkFont(size=35)
            ).pack(pady=(20, 5))
            ctk.CTkLabel(
                empty, text="No activity recorded yet",
                text_color=TEXT, font=ctk.CTkFont(size=15, weight="bold")
            ).pack(pady=(0, 5))
            ctk.CTkLabel(
                empty, text="Your hide and extract operations will appear here.",
                text_color=MUTED, font=ctk.CTkFont(size=11)
            ).pack(pady=(0, 20))
            return

        for action, details, timestamp in entries:
            item = self.card(self.content)
            item.pack(fill="x", pady=5)
            row = ctk.CTkFrame(item, fg_color="transparent")
            row.pack(fill="x", padx=16, pady=12)

            color = GREEN if action == "Message Hidden" else CYAN
            ctk.CTkLabel(
                row, text="●", text_color=color,
                font=ctk.CTkFont(size=15), width=25
            ).pack(side="left", anchor="n")

            body = ctk.CTkFrame(row, fg_color="transparent")
            body.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(
                body, text=action, text_color=TEXT,
                font=ctk.CTkFont(size=13, weight="bold")
            ).pack(anchor="w")
            ctk.CTkLabel(
                body, text=details, text_color=MUTED,
                font=ctk.CTkFont(size=10), wraplength=650, justify="left"
            ).pack(anchor="w", pady=(3, 0))
            ctk.CTkLabel(
                row, text=timestamp, text_color=MUTED,
                font=ctk.CTkFont(size=10)
            ).pack(side="right", anchor="n")


# ---------------------------- START APPLICATION ---------------------------- #

if __name__ == "__main__":
    try:
        app = StegoGuardApp()
        app.mainloop()
    except MySQLError as error:
        messagebox.showerror(
            "MySQL Connection Error",
            "StegoGuard could not connect to MySQL.\n\n"
            "Make sure MySQL Server is running and DB_PASSWORD in main.py "
            "matches your MySQL password.\n\n"
            f"Details: {error}"
        )
