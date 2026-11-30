# SENDER laptop

This is one of the two "victim" laptops. It records a voice message, encrypts it
with AES-256, and sends it to the **receiver**.

## Setup (one time)
1. Install **Python 3.10+** (on Windows, tick *"Add Python to PATH"* in the installer).
2. Copy this whole `sender` folder to the laptop.

## Run
- **Windows:** double-click **`run.bat`**
- **Mac / Linux:** `./run.sh`

It installs what it needs and opens the app at **http://localhost:8501**.

## Use
1. Go to the **🎤 Send a message** tab.
2. **Receiver IP** = the receiver laptop's IP address (ask the receiver — it's shown
   in that laptop's sidebar). **Receiver port** = **12347**.
3. Click **Record**, speak, then **🔐 Encrypt & Send**.

> You are sending to the receiver's *real* IP. You do not need to know anything about
> the attacker — that's the whole point of the demo.
