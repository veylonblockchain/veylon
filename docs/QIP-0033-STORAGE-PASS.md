# QIP-0033: Storage Pass (paying for VeilOS files with VEY without getting in the way)

Status: **design only**. Nothing in this document is built, tested or live. Today VeilOS uploads, edits and deletes are free and unpaid on both networks. No mainnet change without a testnet proof and the owner's written decision.

## 1. Goal

Upload, edit and delete files in VeilOS (desktop, Android, iPhone web/PWA) and pay for storage with VEY, with no pop-up for every action and no fee shock. Reading, playing music or video and viewing documents stay free.

## 2. Rules that come from the owner

- L1 VEY is never burned. Storage rent is split between the hosts that keep the shards and the Genesis Treasury.
- Cost per action must stay near zero (about 0.000001 VEY per L1 transaction). Users pay for space and time, not for every click.
- No promise of size, speed or price before measured.

## 3. How it would work

```mermaid
flowchart LR
  A[User buys a Storage Pass: one signed transaction] --> B[Prepaid rent is held in a pass account]
  B --> C[Session key, limited amount and time]
  C --> D[Upload / edit / delete: signed locally, no wallet pop-up]
  D --> E[Batch settlement once per epoch: one L1 transaction]
  E --> F[80% hosts, 20% Genesis Treasury]
```

1. **Free starter quota** (size to be decided after measuring real host cost). Enough to try VeilOS and keep notes. Nothing to pay, no wallet needed.
2. **Storage Pass**: the user signs one transaction (ML-DSA-65) that moves VEY into a pass account for 1 to 5 years. The price comes from QIP-0030 §11: proposed 10 VEY per GiB per year counted with the 2x erasure overhead, with a floor of 0.001 VEY per site or file group per year.
3. **Session key**: the pass authorises a second ML-DSA-65 key that lives in the Vault Key on the device, with a spending limit and an expiry date. Upload, edit and delete are signed by it silently. It can be revoked at any time. On iPhone it is protected by the device (Face ID or passcode) once per session.
4. **Edit** stores a new version and releases the old one. **Delete** returns the unused rent of that file to the pass balance.
5. **Settlement** is batched: the node collects the signed receipts of an epoch and submits one L1 transaction per user, so 100 uploads cost one fee.
6. **When the pass runs out**: files stay readable and downloadable for a grace period (proposal: 30 days), the user is warned in the desktop tray, then shards expire. Nothing is deleted without warning.

## 4. What it needs (not built)

| Piece | Needed change | Status |
|---|---|---|
| Pass account and session key | New L1 transaction types, testnet module first | design |
| Rent split 80/20 | Same split model as QIP-0030 §11 | design |
| Batch settlement | Node collects receipts, one L1 transaction per epoch | design |
| Host proof of storage | 64-byte SamplingPoR proofs already described for VeilOS; hosts get paid only with a valid proof | partly designed |
| UI | Pass balance in the tray, "Add storage" button, warnings | not built |

## 5. Honest limits and risks

- Today a file lives on the node that received it plus its shards. Real hosts competing for rent need the QIP-0030 host bonds first. Until then a pass would only be a prepayment with no independent host behind it, and it must not be sold as that.
- Free quota can be abused with many identities. Proposal: small quota per Vault Key plus a tiny proof-of-work for the first upload. To be tested hostile.
- Price per GiB is a proposal from a model, not a measurement.
- Offline devices cannot buy a pass; the offline purse (QIP-0026) could top up a pass later. Not designed in detail.

## 6. Decisions needed from the owner

1. Free starter quota: yes or no, and a size after measuring.
2. Rent price per GiB per year, and the 80/20 split between hosts and Genesis Treasury.
3. Grace period after a pass ends.
4. Testnet first: build the pass module on the test chain only.

## 7. Order of work

1. Testnet pass and session-key module with hostile tests (wrong key, expired key, overspend, replay, revoke).
2. Batch settlement and measurement of real cost per upload.
3. VeilOS UI (tray balance, add storage, warnings) in the desktop, Android and iPhone web shell.
4. Mainnet only after the owner's written decision.
