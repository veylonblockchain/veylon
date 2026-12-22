# Websites on .vey names

**Status: TESTNET.** Built and proven on a local test network. Not on mainnet, not public, no
external audit. Nothing here changes consensus rules.

## How it works

1. The chain says who owns a name. Nothing else does.
2. The owner signs a site record (ML-DSA, post-quantum) over the hash list of the site's files.
3. The files are split into 8 fragments; any 4 rebuild the site. Each node keeps 3 per site.
4. A reader checks the owner, the signature and every file hash. The server that delivered the
   bytes does not have to be trusted.

```
owner --signed record--> node A --fragments--> nodes B, C, D
                                                  |
 reader <--- signed answers + fragments ----------+   (checked on the reader's device)
```

Limits: 2 MB and 200 files per site, 200 sites per node.

Publish: `veylon-node vey publish <folder> --name alice.vey --key <wallet key> --node host:port`
Read: `veylon-node vey resolve alice.vey --node host:port --node host:port --out <folder>`

## The four doors

| Door | What the visitor needs | Who checks the content | Proven |
|---|---|---|---|
| Gateway `/g/<name>.vey/` | any browser | the gateway node (the visitor trusts it) | test network |
| Browser extension | Chrome or Edge, loaded by hand | the visitor's computer | test network |
| Installable web viewer (phone) | a browser | the phone | test network, Android emulator |
| Resolver in every node (`/p2p/vey/resolve`) | the command line or a program | the program | test network |

- **Gateway.** Every node serves it, so anyone can run another one. The page is sandboxed: it
  cannot read other sites, the node's API or browser storage, and it cannot call the network.
- **Extension.** Typing `name.vey/` or `vey name` opens a viewer that checks everything. It has no
  built-in node list: the visitor names at least two nodes run by different people.
- **Phone.** A separate installable web page. It is not inside the wallet or Explorer yet.
- **Resolver.** Each answer is signed by the node over the reader's random number, so an old or
  altered answer is rejected. At least two nodes must agree. Nodes list the nodes that earned
  trust by being stable (see NODE-TRUST-PROTOCOL.md), so fragments are easy to find.

## Measured on the test network (2026-12-14)

| Step | Result |
|---|---|
| Automated proof, `tools/vey_proof.py` | 13 of 13 checks passed |
| Publish 5 files, 384,476 bytes | 0.5 s |
| Fragments reach the other nodes | 1.1 s, 7 of 8 distinct |
| Publishing node stopped, first page from the gateway | 167 ms, then 2 ms |
| Forged record, altered answer, damaged fragment | all refused |
| Operator refusal | 403 on that node, 200 on another, owner unchanged |
| Gateway on an Android phone browser (emulator) | page shown |
| Web viewer, two nodes named | owner agreed and files checked in 0.2 to 6.5 s |
| Web viewer on the phone (earlier build) | 4.3 s |

The extension was run before the last change to how nodes are asked, not after it. Phone and
browser tests reach the local nodes through a cable-style port forward, not the internet.

## Who is trusted for what

| Threat | Result |
|---|---|
| A node sends a changed file or damaged fragment | rejected by hash, another fragment is used |
| Someone publishes on a name they do not own | every node refuses the record |
| A relay changes a resolver answer | signature check fails |
| One node lies about the owner | the second node disagrees, nothing is shown |
| A node lists friends to outvote others | only nodes the reader named are asked for the owner |
| All the named nodes lie together | **not covered** (see limitations) |

## Learned from others

| Project | What it does | Adopted | Adapted | Rejected |
|---|---|---|---|---|
| [ENS](https://docs.ens.domains/ensip/7) with [eth.limo](https://eth-limo.gitbook.io/documentation/introduction/what-is-eth.limo/gateway-basics) | content hash under a name, shown by a web gateway | content hash under a name, any gateway | path `/g/name.vey/` instead of wildcard DNS | trusting the gateway as the only way to read |
| [Handshake](https://github.com/rithvikvibhu/hnsd) | light resolver that syncs block headers and checks name proofs | the goal: verify against the chain | planned next step (light header check) | requiring a change to system DNS |
| [Unstoppable Domains](https://github.com/unstoppabledomains/resolution) | resolution libraries and a resolution API | a public resolver API | the API is in every node, not one service | dependence on one provider's API |
| [IPFS gateways](https://specs.ipfs.tech/http-gateways/subdomain-gateway/) | content addressing; [browser-side verification](https://blog.ipfs.tech/verified-fetch/) | verification in the browser | isolation through a sandbox rule instead of subdomains | path gateways without isolation |

The sandbox choice has a price: sites on the gateway get no cookies, storage or network calls.
They are static pages.

## In the ordinary web

| Thing | Works? |
|---|---|
| Open a `.vey` site in any browser | via a gateway |
| Type `name.vey` directly | with the extension |
| Search engines | only a public HTTPS gateway could be indexed, and indexing is never promised |
| Email `user@name.vey` | does not work |
| Public TLS certificate for `name.vey` | does not work (`.vey` is not a domain on the public internet) |
| App store deep links | do not work |
| Sites with a server or database | do not work |

## Abuse and safety

- **Lookalike names and impersonation.** A name proves who registered it, not that they are who
  the name suggests. Gateways send `X-Vey-Owner` and `X-Vey-Content` headers.
- **Illegal content.** The ownership record cannot be erased, but an operator decides what their
  node shows. Put names, one per line, in `<data>/vey/refused.txt`; a line with `*` turns hosting
  off. The node answers 403, deletes its fragments and refuses new uploads. Ownership and the
  resolver answer do not change, and other nodes decide for themselves.
- **Flooding.** A limited number of requests per source every 10 seconds, on top of the node's
  connection limits.

## Costs

| Item | Cost | State |
|---|---|---|
| Node, resolver, gateway code | $0 | built |
| Extension loaded by hand | $0 | built |
| Installable web viewer | $0 | built |
| Test network | $0 | used |
| [Let's Encrypt](https://letsencrypt.org/about/) certificate for a gateway | $0 | not set up |
| [Edge Add-ons](https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/create-dev-account) listing | $0, needs the owner's account | owner's decision |
| [Chrome Web Store](https://developer.chrome.com/docs/webstore/register) listing | $5 once | not bought, owner's decision |
| Public server for a gateway | no free option is guaranteed | owner's decision |
| Own domain for a gateway | about $10 to $11 a year for `.com` (third-party figure) | not bought |
| [Cloudflare Workers](https://developers.cloudflare.com/workers/platform/limits/) front | free tier, needs an account | not built |
| Registering a name on mainnet | paid in VEY under the existing rules | unchanged |

## Limitations

- No public gateway address yet, so nothing is indexed. No robots file, sitemap or canonical link.
- A reader checks that the answers are signed and agree, and that the registration signature
  matches. It does **not** check that the block is on the real chain. Two colluding nodes named by
  the reader could lie. A light header check is the next step.
- Names whose owner moved to a new key are not proven by the registration signature.
- No community node serves this yet; all proofs use local test nodes.
- The viewer is not inside the wallet or Explorer, and the wallet does not show other chains'
  names.
- No Firefox version.
- Every node hosts published sites unless its operator refuses them.
