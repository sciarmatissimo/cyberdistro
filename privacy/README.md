# Privacy & anonymity

Anonymity is a **central, visible** feature, not a hidden option. It is built
on the **official Tor Browser** (not repackaged in any way that would alter its
fingerprinting) and on a **fail-closed nftables kill-switch**.

## Three profiles (`privacy/bin/privacy-mode`)

| Profile | Behavior |
|---|---|
| **Standard** | Normal browsing with reduced tracking; no kill-switch |
| **Tor Anonymity** | All traffic goes through Tor; non-Tor traffic is **blocked** (no direct fallback) |
| **Hardened** | Like Tor + extra restrictions on outgoing traffic (e.g. LAN blocking) |

```bash
sudo privacy-mode status
sudo privacy-mode tor        # enables the fail-closed kill-switch
sudo privacy-mode hardened
sudo privacy-mode standard   # removes the kill-switch
```

## Kill-switch (`nftables/killswitch.nft`)
Fail-closed: if Tor is not ready or goes down, traffic is **blocked**, not
diverted in clear text. It only allows: loopback, the `tor` process, and
packets already redirected to the TransPort. Clear-text DNS to the outside is
dropped. Syntax verified with `nft -c` (see `tests/results/`).

## Checks (`privacy/tests/`)
- `check-tor-path.sh` — confirms `IsTor=true` through Tor and that a direct
  request **fails** while the kill-switch is active.
- `check-dns-leak.sh` — confirms that only local resolvers are used and that
  direct external DNS is blocked.
Run them **on the live system** (they need Tor running and a real network).

## Limits of anonymity — ALWAYS to be stated
No system guarantees absolute anonymity. Tor does **not** protect against:
- logging into personal accounts or voluntarily exposing identifying data;
- every traffic-correlation attack;
- every form of fingerprinting (especially if the browser is modified);
- malware or a compromised device;
- deanonymization through files downloaded/opened outside the protected
  environment.

We don't implement improvised proxy chains, nor VPN+Tor combinations sold as
"automatically safer". We don't change Tor Browser's settings.
