#!/data/data/com.termux/files/usr/bin/bash

echo "[+] Termux Wi-Fi Pentest Scanner Setup"
echo "[+] Updating packages..."
pkg update -y && pkg upgrade -y

echo "[+] Installing required Termux packages (python, termux-api)..."
pkg install -y python termux-api

echo "[+] Installing Python dependencies..."
pip install -r requirements.txt

chmod +x wifi_scanner.py

echo ""
echo "[i] IMPORTANT: Make sure you have installed 'Termux:API' application from F-Droid"
echo "[i] and granted Location permissions to Termux & Termux:API on your Android device."
echo "[+] Setup complete! Run the tool using: python wifi_scanner.py"
