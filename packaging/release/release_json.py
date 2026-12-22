import json, os, sys, hashlib, datetime
V, C = sys.argv[1], sys.argv[2]
D = os.path.join(os.path.dirname(__file__), '..', '..', 'website-v2', 'downloads')
T = json.load(open(os.path.join(os.path.dirname(__file__), 'test-status.json')))
files = []
for plat, f, contains in [('linux-x86_64', f'veylon-{V}-linux-x86_64.tar.gz', ['veylon-node', 'veylon-wallet', 'veylon-miner', 'install-veylon.sh', 'app-menu launchers', 'web apps']),
                          ('windows-x86_64', f'veylon-{V}-windows-x86_64.zip', ['veylon-node.exe', 'veylon-wallet.exe', 'veylon-miner.exe', 'Start-Veylon-Wallet/Node/Miner.bat', 'Veylon-Console.bat', 'web apps'])]:
    p = os.path.join(D, f); b = open(p, 'rb').read()
    files.append(dict(platform=plat, file=f, size=len(b), sha256=hashlib.sha256(b).hexdigest(), contains=contains, **T[plat]))
rel = dict(version=V, commit=C, built=datetime.date.today().isoformat(), network='mainnet', mainnet=dict(chain_id='veylon-mainnet', launch_utc='2026-12-12T10:12:00Z', genesis_time_ms=1797070320000, genesis_hash='0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0', shielded_enabled=True, evm_enabled=True, bridges_enabled=True, bridge_committees=0, staking='scaffold-only', audit='NO external third-party audit of shielded, EVM or bridges/HTLCs (owner decision 2026-12-12)'), testnet='testnet-v2', files=files, pending=T['pending'])
json.dump(rel, open(os.path.join(D, 'release.json'), 'w'), indent=1)
print('release.json:', [(x['file'], x['size']) for x in files])
