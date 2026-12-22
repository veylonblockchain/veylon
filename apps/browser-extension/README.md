# Veylon Browser Extension (Manifest V3 — v3.0.9)

Official Post-Quantum Veylon L1 Browser Extension for **Chrome, Brave, Edge, and Firefox**.

## What it does (and does not)
- **Status:** block height, peer count and treasury balance read from the live node (`/api/protocol/transparency`); shows "Offline" when no node answers.
- **Wallet:** a button that opens the real Veylon wallet. The extension never creates, stores or imports keys or recovery phrases. (Versions before 3.0.10 showed made-up addresses without a real key; 3.0.10 removes them on first start.)
- **Mainnet / Developer Mode:** Developer Mode switches the status view to the testnet (tVEY has no value).
- **`.vey` HoloGate:** opens a name in the VeilOS page on the website.
- **Address check:** tells which signature type an address format uses. It does not move, swap or bridge anything.
- **Shortcuts:** Launchpad and Market are test arenas, Explorer and SuperApp open on the website.
- It talks only to the Veylon door `veylon-gcp.fthelper.app` and the website; it has no other permissions than `storage`.

## Install Unpacked
1. Unzip `veylon-browser-extension-<version>.zip (see the release page)`.
2. **Chrome / Brave / Edge:** Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the unzipped folder.
3. **Firefox:** Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on...**, and select `manifest.json`.
