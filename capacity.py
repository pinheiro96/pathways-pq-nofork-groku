#!/usr/bin/env python3
"""Reproducible size model: 1-input/2-output tx, P2TR key-path baseline vs a PQ single-leaf script-path spend.
Assumptions (stated so anyone can change them):
 - baseline: P2TR key-path, 64-byte BIP-340 sig, two 43-byte P2TR outputs -> 154 vB (standard figure).
 - PQ spend: P2MR-style single leaf (BIP-360, control block = 1 byte), leaf = <pk push> OP_CHECKSIG_PQ (1 byte),
   witness = [sig, leaf, control]. Assumes the new leaf version lifts tapscript's 520-byte push limit (BIP-342) for pk.
 - sizes: ML-DSA-44 sig 2420 / pk 1312 (FIPS 204); SLH-DSA-SHA2-128s sig 7856 / pk 32 (FIPS 205);
   SHRINCS pk 48, stateful sig 548 (first) .. 4619, stateless 5777 (SHRINCS BIP draft).
"""
def cs(n): return 1 if n < 253 else 3            # compact-size prefix
def push(n): return 1 if n <= 75 else 2 if n <= 255 else 3
NONWIT = 4 + 1 + 41 + 1 + 2*43 + 4               # version, vin count, input, vout count, outputs, locktime = 137
def vbytes(witness_items):
    wit = 2 + 1 + sum(cs(x) + x for x in witness_items)   # marker+flag, item count, items
    return (NONWIT*4 + wit) / 4
base = vbytes([64])
rows = [("P2TR key-path Schnorr (baseline)", None, None)]
schemes = [("ML-DSA-44", 2420, 1312), ("SLH-DSA-SHA2-128s", 7856, 32),
           ("SHRINCS stateful (first sig)", 548, 48), ("SHRINCS stateful (max depth)", 4619, 48), ("SHRINCS stateless", 5777, 48)]
print(f"{'scheme':34s} {'vB':>8s} {'x baseline':>10s} {'capacity %':>10s} {'raw sig ratio':>13s}")
print(f"{'P2TR key-path Schnorr (baseline)':34s} {base:8.1f} {1:10.2f} {100:10.1f} {1:13.1f}")
for name, sig, pk in schemes:
    leaf = push(pk) + pk + 1
    v = vbytes([sig, leaf, 1])
    print(f"{name:34s} {v:8.1f} {v/base:10.2f} {100*base/v:10.1f} {sig/64:13.1f}")
