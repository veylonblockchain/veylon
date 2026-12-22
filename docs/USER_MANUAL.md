# Veylon testnet — user manual

> Testnet. Tokens have **no value**. Software is experimental and **not audited**. Privacy proofs are placeholders.

## Using the web wallet (no installation)
Open the website (locally: http://127.0.0.1:8545/wallet.html) → **Wallet**.

1. **Create** — choose a password, click **"Create wallet & get 100 free test VEY"**. Your keys are generated in your browser
   (post-quantum ML-DSA-65 + ML-KEM-768) and stored only in this browser, encrypted with your password. The faucet sends you 100 test VEY;
   it appears after ~4 seconds.
   **Back up your seed** (Reveal seed) — without it, clearing the browser loses the wallet.
2. **Receive** — click **Copy address** and give it to the sender. Addresses are long (2,509 characters) because post-quantum keys are large.
3. **Send privately** — paste the recipient address, enter an amount (and optional memo), click **Send now (private)**.
   Sender, recipient, amount and memo are hidden from everyone else; the explorer shows "amounts: hidden".
4. **Stake** — pick a validator, amount, **Stake**. Rewards accumulate each block; **Withdraw rewards** moves them back into your private
   balance. **Unstake** starts the unbonding period, after which you withdraw. Staking amounts are public.

Other buttons: Import (from seed), Lock / Unlock, Copy viewing key (read-only access for an accountant/auditor), Rescan chain,
Remove wallet from this browser. Footer → **change** sets a different RPC endpoint.

## Explorer
http://127.0.0.1:8545/explorer.html — latest blocks, validators (stake, active set, jailed), peers, governance proposals,
live supply check (always 1,000,000,000 VEY). For private transactions it shows only fee, nullifiers, commitments and size.

## Command-line wallet (operators/power users)
See `WALLET_UX.md` — `veylon-wallet new | address | faucet | balance | send | stake | unstake | withdraw | export-viewing-key | status`.

## FAQ
- *Why is my transaction "pending"?* It is in the mempool; it is final once committed (≈ 4 s on the local testnet).
- *Can I lose funds by staking?* Yes, if your validator double-signs it is slashed 5 % (including delegators).
- *Is this quantum-safe?* Signatures and note encryption use NIST post-quantum standards; see `SECURITY.md` for remaining classical parts and
  the placeholder proof.
