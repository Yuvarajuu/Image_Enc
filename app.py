import os
import base64
import hashlib
from flask import Flask, render_template, request, send_file
from Crypto.Cipher import AES
from PIL import Image
import io

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = "uploads"
app.config["SECRET_KEY"] = "secret-key"

os.makedirs("uploads", exist_ok=True)
os.makedirs("static", exist_ok=True)


# ===== AES Helpers =====
def pad(data):
    return data + (16 - len(data) % 16) * chr(16 - len(data) % 16)

def unpad(data):
    return data[:-ord(data[-1])]

def get_key(password):
    return hashlib.md5(password.encode()).digest()


# ===== Core Functions =====
def encrypt_image(file, password="secret-key"):
    base64_data = base64.b64encode(file.read()).decode("utf-8")
    key = get_key(password)
    cipher = AES.new(key, AES.MODE_ECB)
    encrypted_bytes = cipher.encrypt(pad(base64_data).encode("utf-8"))
    encrypted_b64 = base64.b64encode(encrypted_bytes).decode("utf-8")
    return encrypted_b64

def decrypt_image(encrypted_b64, password="secret-key"):
    encrypted_bytes = base64.b64decode(encrypted_b64)
    key = get_key(password)
    cipher = AES.new(key, AES.MODE_ECB)
    decrypted_padded = cipher.decrypt(encrypted_bytes).decode("utf-8")
    decrypted_base64 = unpad(decrypted_padded)
    decoded = base64.b64decode(decrypted_base64)
    image = Image.open(io.BytesIO(decoded))
    output_path = os.path.join("static", "decrypted.png")
    image.save(output_path)
    return output_path


# ===== Routes =====
@app.route("/", methods=["GET", "POST"])
def index():
    encrypted_text = None
    decrypted_image = None

    if request.method == "POST":
        # Encrypt flow
        if "file" in request.files:
            file = request.files["file"]
            if file.filename != "":
                encrypted_text = encrypt_image(file)
        
        # Decrypt flow
        if "encrypted_text" in request.form and request.form["encrypted_text"].strip():
            text = request.form["encrypted_text"].strip()
            decrypted_image = decrypt_image(text)

    return render_template("index.html", encrypted_text=encrypted_text, decrypted_image=decrypted_image)


@app.route("/download/<filename>")
def download(filename):
    return send_file(os.path.join("static", filename), as_attachment=True)


if __name__ == "__main__":
    app.run(debug=True)
