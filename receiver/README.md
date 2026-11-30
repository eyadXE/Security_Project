# RECEIVER laptop

This is the other "victim" laptop. It listens for incoming voice messages,
decrypts them, and plays them.

## Setup (one time)
1. Install **Python 3.10+** (on Windows, tick *"Add Python to PATH"* in the installer).
2. Copy this whole `receiver` folder to the laptop.

## Run
- **Windows:** double-click **`run.bat`**
- **Mac / Linux:** `./run.sh`

It opens the app at **http://localhost:8501**.

## Use
1. The sidebar shows **"Listening on &lt;your-IP&gt;:12347"** — **tell the sender that IP.**
2. Open the **📥 Received messages** tab and click **🔄 Refresh** to see messages as
   they arrive. Each one plays in the browser.

> The receiver can't tell a genuine message from a forged one — that's the lesson the
> attack demonstrates.
