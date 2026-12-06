#!/usr/bin/env python3
"""
No-fork post-quantum demo on Bitcoin Core regtest (Groku, 2026-12-05).
Shows what today's script types protect and what they do not.
Keys below are throwaway REGTEST demo keys derived from public labels.
Requires: bitcoind/bitcoin-cli (tested with Bitcoin Core 32.1), python3 + embit==0.8.0.
Run: BITCOIN_BIN=/path/to/bitcoin-32.1/bin python3 demo.py
"""
import hashlib, json, os, subprocess, sys, time, shutil
from embit import ec
from embit.script import Script, Witness
from embit.transaction import Transaction, TransactionInput, TransactionOutput

BIN = os.environ.get("BITCOIN_BIN", "../bitcoin-32.1/bin")
DATA = os.path.abspath("regtest-data")
RPC = ["-regtest", f"-datadir={DATA}", "-rpcport=28443"]
OUT = {}

def cli(*a, wallet=None):
    cmd = [f"{BIN}/bitcoin-cli"] + RPC + ([f"-rpcwallet={wallet}"] if wallet else []) + [str(x) for x in a]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip())
    s = r.stdout.strip()
    try: return json.loads(s)
    except Exception: return s

def try_send(hexstr):
    try: return True, cli("sendrawtransaction", hexstr)
    except RuntimeError as e: return False, str(e)

sha = lambda b: hashlib.sha256(b).digest()
def tagged(tag, msg):
    t = sha(tag.encode()); return sha(t + t + msg)
def h160(b): return hashlib.new("ripemd160", sha(b)).digest()
def push(b):
    assert len(b) < 76; return bytes([len(b)]) + b
def key(label): return ec.PrivateKey(sha(b"groku-pathways-regtest-demo/" + label.encode()))

P = 2**256 - 2**32 - 977
def on_curve_x(xb):
    x = int.from_bytes(xb, "big"); y2 = (pow(x, 3, P) + 7) % P
    return pow(y2, (P - 1) // 2, P) == 1   # Euler criterion: a valid secp256k1 x-coordinate

def spk_of(txid, n):
    return bytes.fromhex(cli("getrawtransaction", txid, 1)["vout"][n]["scriptPubKey"]["hex"])

def fund(spk_hex, sats):
    """Fund an arbitrary scriptPubKey from the miner wallet and confirm it."""
    addr = cli("decodescript", spk_hex).get("address")
    txid = cli("sendtoaddress", addr, f"{sats/1e8:.8f}", wallet="miner")
    cli("generatetoaddress", 1, MINER_ADDR)
    tx = cli("getrawtransaction", txid, 1)
    n = [o["n"] for o in tx["vout"] if o["scriptPubKey"]["hex"] == spk_hex][0]
    return txid, n

def mk_tx(txid, n, out_spk, out_sats, seq=0xFFFFFFFD):
    vin = TransactionInput(bytes.fromhex(txid), n, sequence=seq)
    return Transaction(version=2, vin=[vin], vout=[TransactionOutput(out_sats, Script(out_spk))], locktime=0)

def info(hexstr):
    d = cli("decoderawtransaction", hexstr)
    return {"txid": d["txid"], "vsize": d["vsize"], "weight": d["weight"], "hex": hexstr,
            "witness": d["vin"][0].get("txinwitness")}

# ---------- start regtest ----------
if os.path.exists(DATA): shutil.rmtree(DATA)
os.makedirs(DATA)
subprocess.run([f"{BIN}/bitcoind"] + RPC + ["-port=28444", "-daemon", "-fallbackfee=0.0002", "-txindex=1"], check=True)
for _ in range(60):
    try: cli("getblockchaininfo"); break
    except Exception: time.sleep(0.5)
OUT["bitcoind_version"] = cli("getnetworkinfo")["subversion"]
cli("createwallet", "miner")
MINER_ADDR = cli("getnewaddress", "", "bech32m", wallet="miner")
cli("generatetoaddress", 101, MINER_ADDR)
SINK = bytes.fromhex(cli("getaddressinfo", cli("getnewaddress", "", "bech32", wallet="miner"), wallet="miner")["scriptPubKey"])
SINK2 = bytes.fromhex(cli("getaddressinfo", cli("getnewaddress", "", "bech32", wallet="miner"), wallet="miner")["scriptPubKey"])  # "attacker" destination

# ---------- NUMS point (BIP-341) ----------
G_unc = bytes.fromhex("04"
  "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
  "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
NUMS = sha(G_unc)
assert NUMS.hex() == "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
assert on_curve_x(NUMS)
OUT["nums_x"] = NUMS.hex()

A, B, C, D = key("A"), key("B"), key("C"), key("D")
secret = sha(b"groku-demo-preimage")      # 32-byte preimage (regtest only)
H = sha(secret)

# ===== Demo 1: at-rest exposure census of today's output types =====
census = []
spk_p2pkh  = bytes.fromhex("76a914") + h160(D.get_public_key().sec()) + bytes.fromhex("88ac")
spk_p2wpkh = b"\x00\x14" + h160(C.get_public_key().sec())
tr_keypath_addr = cli("getnewaddress", "", "bech32m", wallet="miner")
spk_trkey = bytes.fromhex(cli("getaddressinfo", tr_keypath_addr, wallet="miner")["scriptPubKey"])

# taproot with NUMS internal key, two leaves: pk(A) and sha256(H)+pk(B)
leaf1 = push(A.get_public_key().xonly()) + b"\xac"
leaf2 = b"\xa8" + push(H) + b"\x88" + push(B.get_public_key().xonly()) + b"\xac"
def leafhash(s): return tagged("TapLeaf", b"\xc0" + bytes([len(s)]) + s)
l1, l2 = leafhash(leaf1), leafhash(leaf2)
root = tagged("TapBranch", min(l1, l2) + max(l1, l2))
tweak = tagged("TapTweak", NUMS + root)
Pnums = ec.PublicKey.from_xonly(NUMS)
Q = Pnums.taproot_tweak(root)  # embit: P + H_TapTweak(P||root)*G
spk_trnums = b"\x51\x20" + Q.xonly()

for name, spk in [("P2PKH (fresh)", spk_p2pkh), ("P2WPKH (fresh)", spk_p2wpkh),
                  ("P2TR key-path (Core default)", spk_trkey), ("P2TR NUMS script-path-only", spk_trnums)]:
    txid, n = fund(spk.hex(), 100000)
    prog = spk[2:] if spk[0] in (0x00, 0x51) else spk[3:23]
    census.append({"type": name, "funding_txid": txid, "vout": n, "scriptPubKey": spk.hex(),
                   "committed_bytes": len(prog),
                   "is_secp256k1_point_at_rest": (len(prog) == 32 and on_curve_x(prog)),
                   "note": ("32-byte x-only output key is a curve point: Shor target while unspent" if len(prog) == 32
                            else "20-byte HASH160: no public key on chain until first spend")})
OUT["demo1_census"] = census
p2wpkh_census = census[1]; trnums_census = census[3]

# ===== Demo 2: address reuse turns a hashed output into an exposed one =====
reuse1 = fund(spk_p2wpkh.hex(), 50000)
reuse2 = fund(spk_p2wpkh.hex(), 50000)
tx = mk_tx(reuse1[0], reuse1[1], SINK, 49000)
scode = Script(bytes.fromhex("76a914") + h160(C.get_public_key().sec()) + bytes.fromhex("88ac"))
sig = C.sign(tx.sighash_segwit(0, scode, 50000)).serialize() + b"\x01"
tx.vin[0].witness = Witness([sig, C.get_public_key().sec()])
ok, res = try_send(tx.serialize().hex()); assert ok, res
cli("generatetoaddress", 1, MINER_ADDR)
spent = info(tx.serialize().hex())
revealed_pk = bytes.fromhex(spent["witness"][1])
still_unspent = cli("gettxout", reuse2[0], reuse2[1])
OUT["demo2_reuse"] = {"spend": spent, "revealed_pubkey": revealed_pk.hex(),
    "hash160_of_revealed_pubkey": h160(revealed_pk).hex(), "remaining_utxo": f"{reuse2[0]}:{reuse2[1]}",
    "remaining_utxo_script": still_unspent["scriptPubKey"]["hex"],
    "remaining_utxo_now_exposed": still_unspent["scriptPubKey"]["hex"] == "0014" + h160(revealed_pk).hex()}

# ===== Demo 3: pure hash commitment is front-runnable by ANY node (no quantum needed) =====
ws_hash = b"\xa8" + push(H) + b"\x87"            # OP_SHA256 <H> OP_EQUAL
spk_wsh_hash = b"\x00\x20" + sha(ws_hash)
f3 = fund(spk_wsh_hash.hex(), 100000)
honest = mk_tx(f3[0], f3[1], SINK, 99000); honest.vin[0].witness = Witness([secret, ws_hash])
ok, h_txid = try_send(honest.serialize().hex()); assert ok, h_txid
# observer copies the preimage from the mempool witness and re-spends to itself at a higher fee
seen = cli("getrawtransaction", h_txid, 1)["vin"][0]["txinwitness"][0]
thief = mk_tx(f3[0], f3[1], SINK2, 97000); thief.vin[0].witness = Witness([bytes.fromhex(seen), ws_hash])
ok, t_res = try_send(thief.serialize().hex())
cli("generatetoaddress", 1, MINER_ADDR)
OUT["demo3_pure_hashlock"] = {"witness_script": ws_hash.hex(), "funding": f"{f3[0]}:{f3[1]}",
    "honest": info(honest.serialize().hex()), "replacement_by_observer": info(thief.serialize().hex()),
    "replacement_accepted": ok, "replacement_result": t_res,
    "confirmed_winner": "observer" if ok and cli("getrawtransaction", t_res, 1).get("confirmations", 0) > 0 else "honest"}

# ===== Demo 4: hash + key (P2WSH). Classical observer fails; simulated CRQC key oracle succeeds =====
ws_hk = b"\xa8" + push(H) + b"\x88" + push(B.get_public_key().sec()) + b"\xac"
spk_wsh_hk = b"\x00\x20" + sha(ws_hk)
f4 = fund(spk_wsh_hk.hex(), 100000)
def sign_hk(dest, amt, priv):
    t = mk_tx(f4[0], f4[1], dest, amt)
    s = priv.sign(t.sighash_segwit(0, Script(ws_hk), 100000)).serialize() + b"\x01"
    t.vin[0].witness = Witness([s, secret, ws_hk]); return t
honest4 = sign_hk(SINK, 99000, B)
ok, h4 = try_send(honest4.serialize().hex()); assert ok, h4
# (a) classical observer: has preimage + pubkey from the mempool, not the private key -> reuses honest sig on its own outputs
cls = mk_tx(f4[0], f4[1], SINK2, 97000); cls.vin[0].witness = honest4.vin[0].witness
ok_a, res_a = try_send(cls.serialize().hex())
# (b) SIMULATED quantum oracle: we hand the "attacker" B's private key, standing in for Shor on the pubkey seen in the mempool
q_att = sign_hk(SINK2, 97000, B)
ok_b, res_b = try_send(q_att.serialize().hex())
cli("generatetoaddress", 1, MINER_ADDR)
OUT["demo4_hash_plus_key"] = {"witness_script": ws_hk.hex(), "funding": f"{f4[0]}:{f4[1]}",
    "honest": info(honest4.serialize().hex()),
    "classical_observer_accepted": ok_a, "classical_observer_result": res_a,
    "simulated_crqc_replacement": info(q_att.serialize().hex()), "simulated_crqc_accepted": ok_b, "simulated_crqc_result": res_b}

# ===== Demo 5: taproot NUMS script-path spend through the hash+key leaf =====
f5 = (trnums_census["funding_txid"], trnums_census["vout"])
parity = Q.sec()[0] == 0x03
control = bytes([0xc0 | (1 if parity else 0)]) + NUMS + l1   # sibling = leaf1 hash
t5 = mk_tx(f5[0], f5[1], SINK, 99000)
sh = t5.sighash_taproot(0, script_pubkeys=[Script(spk_trnums)], values=[100000], ext_flag=1, script=Script(leaf2), leaf_version=0xc0)
s5 = B.schnorr_sign(sh).serialize()
t5.vin[0].witness = Witness([s5, secret, leaf2, control])
ok, r5 = try_send(t5.serialize().hex()); assert ok, r5
cli("generatetoaddress", 1, MINER_ADDR)
OUT["demo5_taproot_nums_scriptpath"] = {"leaf1_pkA": leaf1.hex(), "leaf2_sha256_pkB": leaf2.hex(),
    "merkle_root": root.hex(), "output_key_Q": Q.xonly().hex(), "Q_is_curve_point": on_curve_x(Q.xonly()),
    "control_block": control.hex(), "spend": info(t5.serialize().hex()),
    "note": "Spend reveals NUMS internal key, leaf2 and the preimage; leaf1 stays hidden (only its hash). Q itself was a curve point the whole time."}

# ===== Demo 6: exposure-window arithmetic (Poisson blocks, 600 s mean) =====
import math
OUT["demo6_window"] = {f"P(not yet confirmed after {m} min | next-block inclusion)": round(math.exp(-m/10), 4) for m in (9, 12, 18, 23)}

OUT["final_height"] = cli("getblockcount")
cli("stop")
json.dump(OUT, open("results.json", "w"), indent=2)
print(json.dumps(OUT, indent=2))
