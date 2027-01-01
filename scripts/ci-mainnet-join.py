#!/usr/bin/env python3
"""CI check: a fresh node built from this commit joins mainnet as an ordinary node, syncs to the tip of
a public door and agrees with it on a block hash. It prints only heights, hashes and memory: a public CI
log must not carry peer addresses, so the node's own log is never printed. It never mines: no wallet is
made and mining is checked to be off.

Usage: ci-mainnet-join.py <veylon-node binary> <door URL>
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

binary, door = sys.argv[1], sys.argv[2].rstrip('/')
LOCAL = 'http://127.0.0.1:9545'


def get(url):
    # a door behind a web proxy may refuse the default Python user agent (HTTP 403)
    req = urllib.request.Request(url, headers={'User-Agent': 'veylon-ci'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


subprocess.run([binary, 'init', '--network', 'mainnet', '--dir', 'node', '--yes'], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with open('node/node.toml') as f:
    assert '[mining]\nenabled = false' in f.read(), 'mining must be off'
env = dict(os.environ, QV_NO_DOOR_PROMPT='1', QV_NO_UPDATE_CHECK='1', QV_NO_AUTO_UPDATE='1')
log = open('node.log', 'w')
node = subprocess.Popen([binary, 'start', '--dir', 'node'], env=env, stdout=log, stderr=log)
started, peak = time.time(), 0
try:
    while time.time() - started < 6000:
        time.sleep(30)
        assert node.poll() is None, 'the node stopped'
        rss = int(subprocess.check_output(['ps', '-o', 'rss=', '-p', str(node.pid)]).strip()) // 1024
        peak = max(peak, rss)
        try:
            mine = get(LOCAL + '/api/status')['height']
            tip = get(door + '/api/status')['height']
        except Exception as e:
            print('waiting:', type(e).__name__, getattr(e, 'code', ''), flush=True)
            continue
        secs = int(time.time() - started)
        print(f'{secs} s: this node {mine}, public door {tip}, memory {rss} MB', flush=True)
        if mine >= tip - 3:
            h = tip - 10
            ours = get(f'{LOCAL}/api/block/{h}')['hash']
            theirs = get(f'{door}/api/block/{h}')['hash']
            assert ours == theirs, f'different block at {h}: {ours} and {theirs}'
            print(f'SYNCED in {secs} s, same block at height {h}: {ours}; peak memory {peak} MB')
            break
    else:
        sys.exit('did not reach the tip in time')
finally:
    node.kill()
