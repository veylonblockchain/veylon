/* tslint:disable */
/* eslint-disable */

/**
 * Bitcoin block headers from a built-in starting block, checked one by one.
 */
export class BtcChain {
    free(): void;
    [Symbol.dispose](): void;
    base(): number;
    /**
     * The block id at a height, to see where another server's chain leaves this one. "" when not known.
     */
    block_hash(height: number): string;
    /**
     * Confirmations of a transaction, proven by its Merkle path.
     */
    confirmations(tx: string, height: number, branch_json: string, pos: number): number;
    /**
     * Add consecutive headers (a JSON list of 80-byte hex) starting at `from_height`.
     */
    connect(from_height: number, headers_json: string): number;
    /**
     * The header at a height, for saving. "" when not known.
     */
    header_hex(height: number): string;
    constructor(network: string, checkpoint_json: string);
    /**
     * The payment of a swap lock, proven to be in a block: `{txid, vout, sats, exact, confirmations}`.
     */
    payment(swap: Swap, timeout: number, tx_hex: string, height: number, branch_json: string, pos: number): string;
    tip(): number;
}

/**
 * One swap, proven by its three signed messages.
 */
export class Swap {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * What a Bitcoin transaction says about the lock: `{exact, vout, sats}`. The transaction is not
     * proven to be in a block by this; use `BtcChain::payment` for that.
     */
    funding(timeout: number, tx_hex: string): string;
    /**
     * The Bitcoin address of the lock with this timeout.
     */
    lock_address(timeout: number): string;
    constructor(chain: string, offer_json: string, take_json: string, accept_json: string);
    /**
     * The next step for `role`. `btc_json` and `htlc_json` are "" when there is nothing yet;
     * `htlc_json` is the node's answer exactly as received.
     */
    next(side: string, mine_json: string, now: number, btc_tip: number, btc_json: string, vey_height: number, htlc_json: string): string;
    /**
     * The secret, read from a Bitcoin transaction that took the lock. "" for a refund or another spend.
     */
    secret_from_btc(timeout: number, funding_txid: string, vout: number, spend_hex: string): string;
    /**
     * The id of a transaction that spends this payment of the lock, or "" when it spends something else.
     * Nothing more is proven: the transaction is real only once it is shown to be in a block.
     */
    spends(funding_txid: string, vout: number, spend_hex: string): string;
    terms(): string;
}

export class WebWallet {
    free(): void;
    [Symbol.dispose](): void;
    account_id(): string;
    address(): string;
    balance(): string;
    /**
     * Test chain only. Buy the curve. Amounts are base units. Returns the signed transaction.
     */
    build_curve_buy(token_hex: string, vey_in_base: string, min_out_base: string, deadline: bigint, fee: string, nonce: bigint): string;
    /**
     * Test chain only. List a token on the VEY curve. `supply_base` is base units. `logo_hex` is 64 hex or empty.
     */
    build_curve_create(symbol: string, name: string, decimals: number, supply_base: string, logo_hex: string, creator_bps: number, sniper: boolean, max_trade_bps: number, fee: string, nonce: bigint): string;
    /**
     * Test chain only. Sell back to the curve, up to the VEY it holds. Amounts are base units.
     */
    build_curve_sell(token_hex: string, token_in_base: string, min_out_base: string, deadline: bigint, fee: string, nonce: bigint): string;
    /**
     * T7: register or renew a ".vey" name. Signed by the transparent account key; the price
     * (tiered by label length) is computed here and must match the chain's schedule.
     * nonce = the account's next transparent nonce (from /api/account).
     */
    build_domain_register(name: string, terms: number, fee: string, nonce: bigint, height: number): string;
    /**
     * `label.parent.vey`. `target_hex` is the account that will control it; empty removes it.
     */
    build_domain_sub(parent: string, label: string, target_hex: string, fee: string, nonce: bigint): string;
    /**
     * Short name `vey1@...`: claim suggestion `counter` of length tier `tier`. No balance is needed;
     * the proof of work takes a few seconds.
     */
    build_handle_claim(tier: number, counter: number, anchor_hex: string, pow_bits: number): string;
    /**
     * Point the name at `to` (a full address; empty = this wallet) or switch it off / on.
     */
    build_handle_update(name: string, to: string, active: boolean, seq: number, anchor_hex: string, pow_bits: number): string;
    /**
     * Take a locked payment by showing the 32-byte secret (hex).
     */
    build_htlc_claim(htlc_hex: string, preimage_hex: string, fee: string, nonce: bigint): string;
    /**
     * Lock VEY for another account until a block. `hash_alg` is sha256, hash160 or blake3.
     * `hashlock_hex` is the hash of a 32-byte secret the recipient keeps. The fee comes out of the lock.
     */
    build_htlc_create(to_account_hex: string, amount: string, hash_alg: string, hashlock_hex: string, refund_height: bigint, fee: string, nonce: bigint): string;
    /**
     * Take a locked payment back after the refund block.
     */
    build_htlc_refund(htlc_hex: string, fee: string, nonce: bigint): string;
    /**
     * Forge L2: anchor a rollup state root (+ optional data blob, hex) on Veylon; this wallet is the sequencer.
     */
    build_l2_commit(rollup: number, l2_height: bigint, state_root_hex: string, data_hex: string, fee: string): string;
    /**
     * Test chain only. Lock public VEY. Returns the signed transaction and the lock id.
     */
    build_l2_deposit(rollup: number, amount_base: string, fee_base: string, nonce: bigint): string;
    /**
     * Test chain only. Return a lock that no batch has credited, or an unspent credited lock
     * after the fast lane has posted nothing for the halt window. Returns the signed transaction.
     */
    build_l2_deposit_refund(lock_hex: string, fee_base: string, nonce: bigint): string;
    /**
     * Test chain only. Pay a credited lock back. `blob_hex` is the anchored withdrawal batch.
     */
    build_l2_exit_claim(lock_hex: string, blob_hex: string, fee_base: string, nonce: bigint): string;
    /**
     * DEX v1: add liquidity at the pool's current ratio; `token_max` caps the tokens taken.
     */
    build_pool_add(token_hex: string, vey_amount: string, token_max: string, min_shares: string, fee: string, nonce: bigint): string;
    /**
     * DEX v1 (Veylon Pools, testnet): open the VEY pool of `token_hex` with a first deposit of both sides (base units).
     */
    build_pool_create(token_hex: string, vey_amount: string, token_amount: string, fee: string, nonce: bigint): string;
    /**
     * DEX v1.1: lock pool shares until block `until` (testnet).
     */
    build_pool_lock(token_hex: string, shares: string, until: string, fee: string, nonce: bigint): string;
    /**
     * DEX v1: give back pool shares for VEY and the token, with minimums.
     */
    build_pool_remove(token_hex: string, shares: string, min_vey: string, min_token: string, fee: string, nonce: bigint): string;
    /**
     * DEX v1: swap in one pool. `vey_in` true = VEY for the token; false = token for VEY.
     * `min_out` (base units) must be > 0; `deadline` is the last L1 block height that accepts it.
     */
    build_pool_swap(token_hex: string, vey_in: boolean, amount_in: string, min_out: string, deadline: bigint, fee: string, nonce: bigint): string;
    /**
     * Lock `value` + `bond` for the accounts in `members_json` (array of account ids).
     */
    build_purse_open(value: string, bond: string, members_json: string, expiry: bigint, redeem_until: bigint, fee_base: bigint, nonce: bigint): string;
    /**
     * The signed redemption of a cheque made out to this wallet. Any node or relay may carry it.
     */
    build_purse_redeem(cheque_hex: string, fee_base: bigint): string;
    build_send(to: string, amount: string, fee: string, memo: string): string;
    build_stake(validator: number, amount: string, fee: string): string;
    /**
     * Forge: create a native VRC-1 token (fee >= 1 VEY, paid from shielded balance). `supply` is in base units.
     */
    build_token_create(symbol: string, name: string, decimals: number, supply: string, fee: string): string;
    /**
     * DEX v1.1: token + pool in one transaction (testnet). `lock_until` "0" = no lock. Amounts in base units.
     */
    build_token_launch(symbol: string, name: string, decimals: number, supply: string, vey_amount: string, token_amount: string, lock_until: string, fee: string, nonce: bigint): string;
    /**
     * Forge: send `amount` base units of token `token_hex` to account id `to_account_hex`.
     */
    build_token_transfer(token_hex: string, to_account_hex: string, amount: string, fee: string): string;
    /**
     * Plain account transfer (base units) to an account id (64 hex). Used to pay the Genesis Treasury for storage.
     */
    build_transfer(to_account_hex: string, amount: string, fee: string, nonce: bigint): string;
    /**
     * Move private (shielded) VEY to this wallet's public account, e.g. to pay a ".vey" name.
     */
    build_unshield(amount_base: bigint, fee_base: bigint): string;
    /**
     * Move private VEY straight to another public account (64 hex), e.g. the Genesis Treasury. The amount becomes public.
     */
    build_unshield_to(to_account_hex: string, amount_base: bigint, fee_base: bigint): string;
    build_unstake(validator: number, amount: string, nonce: bigint): string;
    /**
     * Staking (test chain): take the reward of one lock.
     */
    build_vault_claim(position_hex: string, fee: string, nonce: bigint): string;
    /**
     * Staking (test chain): stop one lock.
     */
    build_vault_exit(position_hex: string, fee: string, nonce: bigint): string;
    /**
     * Staking (test chain): lock `amount` VEY base units; `days` is 0 (flexible), 30, 90 or 180.
     */
    build_vault_lock(amount: string, days: number, fee: string, nonce: bigint): string;
    build_withdraw(amount_base: bigint, nonce: bigint): string;
    /**
     * Developer testnet (Veylon Capsule): pack the files, split them into 8 fragments and sign the
     * site record with this wallet's account key. `files_json` = [{"path":..,"data":hex}].
     * Returns {record, bundle, root, fragment_bytes}.
     */
    capsule_record(chain_id: string, name: string, files_json: string, issued_ms: number): string;
    /**
     * The recipient's offline check against the purse record synced while online.
     */
    check_cheque(purse_json: string, cheque_hex: string, height: bigint, previous_total: bigint): string;
    clear_pending(): void;
    /**
     * Signed offline contact card (JSON) for a name generated from this wallet's key.
     */
    contact_card(name: string): string;
    export_state(): string;
    static from_seed(seed_hex: string): WebWallet;
    /**
     * Lock id for a lock this wallet creates with `nonce`. Known before the transaction is in a block.
     */
    htlc_id(nonce: bigint): string;
    import_state(json: string): void;
    /**
     * `json` is an array of committed blocks (from /api/blocks).
     */
    ingest_blocks(json: string): bigint;
    ingest_genesis(json: string): void;
    /**
     * `json` is the `/api/scan` response `{from, to, tip, blocks:[CompactBlock]}`.
     */
    ingest_scan(json: string): bigint;
    /**
     * Same as `ingest_scan`, but only the outputs listed in `hits` (from `scan_hits` on the same page) are decrypted here.
     */
    ingest_scan_hinted(json: string, hits: Uint32Array | number[]): bigint;
    /**
     * How many notes one payment may spend now: 16 from the wide-scheme height (QIP-0039, mainnet block 58 000), else 4.
     */
    input_cap(): number;
    /**
     * The next version of this wallet's pool, built on the record `record` at chain height `height`.
     * `change` is one of `{"invite":{"code","blocks"}}`, `{"approve":{"address","invite_pk","sig"}}`,
     * `{"remove":"<account>"}`, `{"refuse":"<invite_pk>"}`, `{"revoke":"<code hash>"}`,
     * `{"settings":{"name","fee_bps"}}`.
     */
    mining_pool_change(chain_id: string, record: string, height: number, change: string): string;
    /**
     * The first version of a pool of this wallet: only a name and a fee.
     */
    mining_pool_create(chain_id: string, name: string, fee_bps: number): string;
    /**
     * Is this record a pool of this wallet?
     */
    mining_pool_owns(record: string): boolean;
    /**
     * Create a brand-new wallet with a random seed (OS/browser CSPRNG).
     */
    constructor();
    notes(): string;
    /**
     * "done/needed" hashes of the cache.
     */
    paths_progress(): string;
    prepare_paths(budget: number): boolean;
    /**
     * The same signed redemption in a compact form for a relay device:
     * "VR1" | fee | key length | payee key | signature length | signature | packed cheque.
     */
    purse_redeem_envelope(cheque_hex: string, fee_base: bigint): string;
    /**
     * Free notes locked by a payment that never reached a block (older than `max_age_blocks`). Returns how many.
     */
    release_stale_pending(max_age_blocks: bigint): bigint;
    reset_state(): void;
    /**
     * For a helper thread: which outputs of a `/api/scan` page are addressed to this wallet (positions over all outputs of the page).
     */
    scan_hits(json: string): Uint32Array;
    seed(): string;
    /**
     * The node says whether zero-knowledge payments are switched on (`zk` in `/api/scan`).
     */
    set_zk(on: boolean): void;
    /**
     * One offline payment: `total` (base units) given to `payee` from `purse` so far. Returns the
     * packed cheque as hex, ready for QR or copy and paste.
     */
    sign_cheque(purse: string, payee: string, total_base: bigint): string;
    /**
     * L2 (testnet): sign a transfer (`kind` "transfer") or a withdrawal request ("withdraw") for the L2 sequencer; returns JSON.
     */
    sign_l2_tx(rollup: number, kind: string, to_account_hex: string, amount: string, nonce: bigint): string;
    /**
     * The signed Bitcoin transaction that takes the lock with the secret. `secret_hex` is "" for
     * the side that made the secret.
     */
    swap_btc_claim(swap: Swap, side: string, timeout: number, funding_txid: string, vout: number, sats: number, to_address: string, fee_sats: number, secret_hex: string): string;
    /**
     * My Bitcoin public key for the offer or take with this number.
     */
    swap_btc_key(nonce: number): string;
    /**
     * The signed Bitcoin transaction that takes my own coins back after the timeout.
     */
    swap_btc_refund(swap: Swap, side: string, timeout: number, funding_txid: string, vout: number, sats: number, to_address: string, fee_sats: number): string;
    /**
     * The fingerprint of the secret of my take.
     */
    swap_hash(take_nonce: number): string;
    /**
     * My secret for this swap, as the taker. Showing it on either chain is what releases the coins.
     */
    swap_secret(swap: Swap): string;
    /**
     * Sign a swap message for the network of this wallet. Returns the message as it travels.
     */
    swap_sign(body_json: string): string;
    synced_height(): bigint;
    /**
     * Build the fast-path cache of the note tree, at most `budget` hashes per call; true when it is complete.
     * The page calls it in small steps after a sync and shows `paths_progress`, so a payment never waits for it.
     * While on, new coins are not hashed into the tree as they arrive (a long first read hashes afterwards in several threads).
     */
    tree_lazy(v: boolean): void;
    tree_put(level: number, start: number, nodes: Uint8Array | number[]): void;
    /**
     * Root of this wallet's note tree: it is the anchor of the next payment. A node accepts a payment only
     * if it knows this root, so the wallet can compare it with the node's (self-check after a chain reorganisation).
     */
    tree_root(): string;
    /**
     * The next hashes the tree cache needs, or empty when none: 16 header bytes (level u32, first node u64, count u32, little-endian)
     * then `count` 64-byte pairs. Hash them with `hash_pairs` (in any thread) and give the answer to `tree_put`.
     */
    tree_work(max: number): Uint8Array;
    /**
     * Number of transactions of kinds unknown to this wallet build that were skipped while syncing
     * (non-zero => the page should be reloaded to get an updated wallet).
     */
    unknown_tx_count(): bigint;
    viewing_key(): string;
}

/**
 * Argon2id (64 MiB, 3 passes, 1 lane): 32-byte AES-256-GCM key that encrypts the wallet at rest.
 */
export function argon2id_key(password: string, salt: Uint8Array | number[]): Uint8Array;

/**
 * Which purse a packed cheque belongs to, whom it pays and the running total.
 */
export function cheque_info(cheque_hex: string): string;

/**
 * Check an offline contact card. Returns JSON {name, address, fingerprint}.
 */
export function contact_card_check(chain_id: string, card: string): string;

export function domain_quote(name: string, terms: number): string;

/**
 * Same as domain_quote, with the fee schedule of the given chain (testnet-v2 keeps its original schedule).
 */
export function domain_quote_for(chain_id: string, height: number, name: string, terms: number): string;

/**
 * Domain rules of a chain for the wallet UI (flex = days 1..max_days or forever, 1-100 chars).
 */
export function domain_rules(chain_id: string, height: number): string;

/**
 * Rebuild the redemption transaction from a relay envelope. A relay cannot change anything in it:
 * the payee's signature covers the whole transaction.
 */
export function envelope_tx(envelope_hex: string): string;

/**
 * One character away from each other (for the look-alike warning).
 */
export function handle_looks_alike(a: string, b: string): boolean;

/**
 * Canonical form of a typed name, or why it is not a Veylon handle.
 */
export function handle_parse(input: string): string;

/**
 * The payer's own check of what a node answered: the record and the two raw blocks, each passed as
 * the text the node sent. Returns JSON {name, address, fingerprint}.
 */
export function handle_verify(chain_id: string, name: string, record: string, claim_block: string, last_block: string): string;

/**
 * Hash pairs of 32-byte children into parents (the note tree's own function); for helper threads.
 */
export function hash_pairs(flat: Uint8Array | number[]): Uint8Array;

/**
 * `{"id","name","fee_bps","members","seq"}` of a record whose signature holds.
 */
export function mining_pool_check(chain_id: string, record: string): string;

/**
 * The request to join a pool with `address`, signed by the key the invite code stands for. The code
 * itself is not part of it. Needs no wallet.
 */
export function mining_pool_join(pool_id: string, address: string, code: string): string;

/**
 * A QR code of `text` as an SVG image (error correction L, quiet zone included).
 */
export function qr_svg(text: string): string;

/**
 * True if `sig_hex` is a release-key (ML-DSA-65) signature of `data` (format of `veylon-node release sign`).
 */
export function release_verify(data: Uint8Array | number[], sig_hex: string, pk_hex: string): boolean;

/**
 * Select the address network before creating/using a wallet: "testnet-v2" (veyt1...), "mainnet" (vey1...), "testnet-1" (legacy).
 */
export function set_network(name: string): void;

/**
 * Is this an address of that Bitcoin network ("bitcoin", "signet" or "regtest")?
 */
export function swap_address_ok(network: string, address: string): boolean;

/**
 * A fresh number for a new offer or take.
 */
export function swap_new_nonce(): number;

/**
 * Check a received message: signature and contents. Returns `{id, from, body}`.
 */
export function swap_open(chain: string, message_json: string): string;

/**
 * The waiting times of one direction, in blocks. `pays` is what the taker pays with: "btc" or "vey".
 */
export function swap_rules(taker_pays: string): string;

/**
 * T7: quote the price of a ".vey" name for 'terms' terms. Returns JSON
 * {"label","terms","price_base","price"} or an error for an invalid name / term count.
 * Token creation fee (base units) on the given chain.
 */
export function token_create_fee(chain_id: string): bigint;

/**
 * `checked` is a JSON list of results of [`vey_check_answer`]; returns the one to use.
 */
export function vey_agree(checked: string, need: number): string;

/**
 * One resolver's answer, checked. Returns the checked answer as JSON.
 */
export function vey_check_answer(answer: string, chain_id: string, name: string, nonce: string): string;

/**
 * `shards` is a JSON list of `[index, hex]`. Returns `{files:[{path,mime,data(hex)}], refused}`.
 */
export function vey_open_site(record: string, manifest: string, shards: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_btcchain_free: (a: number, b: number) => void;
    readonly __wbg_swap_free: (a: number, b: number) => void;
    readonly __wbg_webwallet_free: (a: number, b: number) => void;
    readonly argon2id_key: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly btcchain_base: (a: number) => number;
    readonly btcchain_block_hash: (a: number, b: number) => [number, number];
    readonly btcchain_confirmations: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number];
    readonly btcchain_connect: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly btcchain_header_hex: (a: number, b: number) => [number, number];
    readonly btcchain_new: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly btcchain_payment: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly btcchain_tip: (a: number) => number;
    readonly cheque_info: (a: number, b: number) => [number, number, number, number];
    readonly contact_card_check: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly domain_quote: (a: number, b: number, c: number) => [number, number, number, number];
    readonly domain_quote_for: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly domain_rules: (a: number, b: number, c: number) => [number, number];
    readonly envelope_tx: (a: number, b: number) => [number, number, number, number];
    readonly handle_looks_alike: (a: number, b: number, c: number, d: number) => number;
    readonly handle_parse: (a: number, b: number) => [number, number, number, number];
    readonly handle_verify: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number, number];
    readonly hash_pairs: (a: number, b: number) => [number, number];
    readonly mining_pool_check: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly mining_pool_join: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly qr_svg: (a: number, b: number) => [number, number, number, number];
    readonly release_verify: (a: number, b: number, c: number, d: number, e: number, f: number) => number;
    readonly set_network: (a: number, b: number) => [number, number];
    readonly swap_address_ok: (a: number, b: number, c: number, d: number) => number;
    readonly swap_funding: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly swap_lock_address: (a: number, b: number) => [number, number, number, number];
    readonly swap_new: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly swap_new_nonce: () => number;
    readonly swap_next: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number) => [number, number, number, number];
    readonly swap_open: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly swap_rules: (a: number, b: number) => [number, number, number, number];
    readonly swap_secret_from_btc: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly swap_spends: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly swap_terms: (a: number) => [number, number];
    readonly token_create_fee: (a: number, b: number) => bigint;
    readonly vey_agree: (a: number, b: number, c: number) => [number, number, number, number];
    readonly vey_check_answer: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly vey_open_site: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly webwallet_account_id: (a: number) => [number, number];
    readonly webwallet_address: (a: number) => [number, number];
    readonly webwallet_balance: (a: number) => [number, number];
    readonly webwallet_build_curve_buy: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: bigint, i: number, j: number, k: bigint) => [number, number, number, number];
    readonly webwallet_build_curve_create: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number, o: number, p: bigint) => [number, number, number, number];
    readonly webwallet_build_curve_sell: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: bigint, i: number, j: number, k: bigint) => [number, number, number, number];
    readonly webwallet_build_domain_register: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint, h: number) => [number, number, number, number];
    readonly webwallet_build_domain_sub: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: bigint) => [number, number, number, number];
    readonly webwallet_build_handle_claim: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly webwallet_build_handle_update: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number, number];
    readonly webwallet_build_htlc_claim: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: bigint) => [number, number, number, number];
    readonly webwallet_build_htlc_create: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: bigint, k: number, l: number, m: bigint) => [number, number, number, number];
    readonly webwallet_build_htlc_refund: (a: number, b: number, c: number, d: number, e: number, f: bigint) => [number, number, number, number];
    readonly webwallet_build_l2_commit: (a: number, b: number, c: bigint, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly webwallet_build_l2_deposit: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint) => [number, number, number, number];
    readonly webwallet_build_l2_deposit_refund: (a: number, b: number, c: number, d: number, e: number, f: bigint) => [number, number, number, number];
    readonly webwallet_build_l2_exit_claim: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: bigint) => [number, number, number, number];
    readonly webwallet_build_pool_add: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: bigint) => [number, number, number, number];
    readonly webwallet_build_pool_create: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: bigint) => [number, number, number, number];
    readonly webwallet_build_pool_lock: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: bigint) => [number, number, number, number];
    readonly webwallet_build_pool_remove: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: bigint) => [number, number, number, number];
    readonly webwallet_build_pool_swap: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: bigint, j: number, k: number, l: bigint) => [number, number, number, number];
    readonly webwallet_build_purse_open: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: bigint, i: bigint, j: bigint, k: bigint) => [number, number, number, number];
    readonly webwallet_build_purse_redeem: (a: number, b: number, c: number, d: bigint) => [number, number, number, number];
    readonly webwallet_build_send: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly webwallet_build_stake: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly webwallet_build_token_create: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number, number];
    readonly webwallet_build_token_launch: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number, o: number, p: number, q: bigint) => [number, number, number, number];
    readonly webwallet_build_token_transfer: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly webwallet_build_transfer: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: bigint) => [number, number, number, number];
    readonly webwallet_build_unshield: (a: number, b: bigint, c: bigint) => [number, number, number, number];
    readonly webwallet_build_unshield_to: (a: number, b: number, c: number, d: bigint, e: bigint) => [number, number, number, number];
    readonly webwallet_build_unstake: (a: number, b: number, c: number, d: number, e: bigint) => [number, number, number, number];
    readonly webwallet_build_vault_claim: (a: number, b: number, c: number, d: number, e: number, f: bigint) => [number, number, number, number];
    readonly webwallet_build_vault_exit: (a: number, b: number, c: number, d: number, e: number, f: bigint) => [number, number, number, number];
    readonly webwallet_build_vault_lock: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint) => [number, number, number, number];
    readonly webwallet_build_withdraw: (a: number, b: bigint, c: bigint) => [number, number, number, number];
    readonly webwallet_capsule_record: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly webwallet_check_cheque: (a: number, b: number, c: number, d: number, e: number, f: bigint, g: bigint) => [number, number, number, number];
    readonly webwallet_clear_pending: (a: number) => void;
    readonly webwallet_contact_card: (a: number, b: number, c: number) => [number, number, number, number];
    readonly webwallet_export_state: (a: number) => [number, number];
    readonly webwallet_from_seed: (a: number, b: number) => [number, number, number];
    readonly webwallet_htlc_id: (a: number, b: bigint) => [number, number];
    readonly webwallet_import_state: (a: number, b: number, c: number) => [number, number];
    readonly webwallet_ingest_blocks: (a: number, b: number, c: number) => [bigint, number, number];
    readonly webwallet_ingest_genesis: (a: number, b: number, c: number) => [number, number];
    readonly webwallet_ingest_scan: (a: number, b: number, c: number) => [bigint, number, number];
    readonly webwallet_ingest_scan_hinted: (a: number, b: number, c: number, d: number, e: number) => [bigint, number, number];
    readonly webwallet_input_cap: (a: number) => number;
    readonly webwallet_mining_pool_change: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly webwallet_mining_pool_create: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly webwallet_mining_pool_owns: (a: number, b: number, c: number) => number;
    readonly webwallet_new: () => number;
    readonly webwallet_notes: (a: number) => [number, number];
    readonly webwallet_paths_progress: (a: number) => [number, number];
    readonly webwallet_prepare_paths: (a: number, b: number) => number;
    readonly webwallet_purse_redeem_envelope: (a: number, b: number, c: number, d: bigint) => [number, number, number, number];
    readonly webwallet_release_stale_pending: (a: number, b: bigint) => bigint;
    readonly webwallet_reset_state: (a: number) => void;
    readonly webwallet_scan_hits: (a: number, b: number, c: number) => [number, number, number, number];
    readonly webwallet_seed: (a: number) => [number, number];
    readonly webwallet_set_zk: (a: number, b: number) => void;
    readonly webwallet_sign_cheque: (a: number, b: number, c: number, d: number, e: number, f: bigint) => [number, number, number, number];
    readonly webwallet_sign_l2_tx: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: bigint) => [number, number, number, number];
    readonly webwallet_swap_btc_claim: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number) => [number, number, number, number];
    readonly webwallet_swap_btc_key: (a: number, b: number) => [number, number, number, number];
    readonly webwallet_swap_btc_refund: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number) => [number, number, number, number];
    readonly webwallet_swap_hash: (a: number, b: number) => [number, number, number, number];
    readonly webwallet_swap_secret: (a: number, b: number) => [number, number, number, number];
    readonly webwallet_swap_sign: (a: number, b: number, c: number) => [number, number, number, number];
    readonly webwallet_synced_height: (a: number) => bigint;
    readonly webwallet_tree_lazy: (a: number, b: number) => void;
    readonly webwallet_tree_put: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly webwallet_tree_root: (a: number) => [number, number];
    readonly webwallet_tree_work: (a: number, b: number) => [number, number];
    readonly webwallet_unknown_tx_count: (a: number) => bigint;
    readonly webwallet_viewing_key: (a: number) => [number, number];
    readonly rustsecp256k1_v0_10_0_default_error_callback_fn: (a: number, b: number) => void;
    readonly rustsecp256k1_v0_10_0_default_illegal_callback_fn: (a: number, b: number) => void;
    readonly rustsecp256k1_v0_10_0_context_create: (a: number) => number;
    readonly rustsecp256k1_v0_10_0_context_destroy: (a: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
