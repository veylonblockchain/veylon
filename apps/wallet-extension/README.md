# Veylon Blockchain Wallet, browser extension

The web wallet packaged as an extension for Chrome, Edge and other Chromium browsers (version 116 or newer).

- Keys are made on your computer and stored encrypted with your password (Argon2id + AES-256-GCM).
- All code is inside the package. Nothing is loaded from the internet except data from Veylon nodes.
- The extension asks for no browser permissions.

## Install from the package

1. Unzip `veylon-wallet-<version>.zip` into a new folder.
2. Open `chrome://extensions` (or `edge://extensions`) and turn on **Developer mode**.
3. Press **Load unpacked** and choose that folder.

Keep **Developer mode** on: the browser switches off extensions installed this way when it is off.
A browser-store listing, which needs neither step, is not published yet.

Check the download first: its SHA-256 must match the line in `SHA256SUMS`.

## Build it yourself

    python build.py

The same source gives the same bytes, so your SHA-256 matches the published one.

No external security audit has been done; only internal review.
