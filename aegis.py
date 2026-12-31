"""Aegis 3.2: skarbiec agentów z Crypto-Agility, kanarkiem (Commit-Reveal) i trybem Wabik.

NIE DO PRAWDZIWYCH PIENIĘDZY. Prototyp badawczy (jeden węzeł, tylko biblioteka standardowa).
"""
import copy
import hashlib
import hmac
import json
import math
import os
import secrets
import time

CHAIN_ID = "aegis-hybrid-3.2"
SECURITY_TREASURY = "aegis1_security_treasury"
CANARY_REWARD = 500
REVEAL_DELAY = 60        # sekundy między commit a reveal
MAX_STRIKES = 3          # tyle naruszeń w godzinę zamraża skarbiec

ALGOS = {
    "LAMPORT-SHA256": hashlib.sha256,
    "LAMPORT-SHA3-256": hashlib.sha3_256,
    "LAMPORT-BLAKE2S": hashlib.blake2s,
}


def sha3(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def decoy_hash(address: str) -> str:
    return sha3(address.encode()).hex()


def canary_commit(algo: str, researcher: str, secret: bytes) -> str:
    return sha3(algo.encode() + b":" + researcher.encode() + b":" + secret).hex()


DEFAULT_CANARIES = {
    algo: hashlib.sha512(f"aegis-canary:{algo}".encode()).digest()[:32].hex()
    for algo in ALGOS
}


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def is_hex64(x) -> bool:
    return type(x) is str and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def is_amount(x) -> bool:
    return type(x) is int and 0 < x <= 10**18


def keypair(seed: bytes, index: int, algo: str = "LAMPORT-SHA3-256"):
    """Deterministyczna para kluczy Lamporta powiązana z wybranym algorytmem."""
    if algo not in ALGOS:
        raise ValueError(f"nieznany algorytm: {algo}")
    hfn = ALGOS[algo]
    sk = [[hmac.new(seed, f"{algo}:{index}:{i}:{b}".encode(), hashlib.sha256).digest()
           for b in (0, 1)] for i in range(256)]
    pk = [[hfn(x).digest() for x in pair] for pair in sk]
    return sk, pk


def pk_hash(algo: str, pk) -> str:
    return sha3(algo.encode() + b":" + b"".join(a + b for a, b in pk)).hex()


def address_of(seed: bytes, algo: str = "LAMPORT-SHA3-256") -> str:
    return "aegis1_" + pk_hash(algo, keypair(seed, 0, algo)[1])[:40]


def bits(message: bytes, algo: str):
    digest = ALGOS[algo](message).digest()
    return [(byte >> i) & 1 for byte in digest for i in range(7, -1, -1)]


def verify(message: bytes, sig, pk, algo: str) -> bool:
    if algo not in ALGOS or len(sig) != 256 or len(pk) != 256:
        return False
    hfn = ALGOS[algo]
    return (all(len(s) == 32 for s in sig)
            and all(len(p) == 2 and len(p[0]) == 32 and len(p[1]) == 32 for p in pk)
            and all(hfn(s).digest() == p[b] for s, p, b in zip(sig, pk, bits(message, algo))))


class Network:
    def __init__(self, genesis: dict, path=None, clock=time.time, canaries=None):
        if not all(is_amount(v) for v in genesis.values()):
            raise ValueError("błędna alokacja początkowa")
        self.clock, self.path = clock, None
        self.balances = dict(genesis)
        self.canaries = dict(canaries or DEFAULT_CANARIES)
        self.active_algos = {algo: True for algo in ALGOS}
        self.vaults, self.owners, self.used_keys = {}, {}, set()
        self.canary_commits = {}
        self.head = sha3(canonical([CHAIN_ID, genesis, self.canaries])).hex()
        self.last_ts = 0.0
        if path and os.path.exists(path):
            self._replay(path)
        elif path:
            with open(path, "x") as f:
                f.write(json.dumps({"genesis": self.head}) + "\n")
        self.path = path

    def nonce(self, address: str, role: str) -> int:
        record = self.owners.get(address) if role == "owner" else self.vaults.get(address)
        return record["nonce"] if record else 0

    def _key_taken(self, key: str) -> bool:
        """Sprawdza, czy klucz był już zużyty lub jest przypisany do jakiejkolwiek roli."""
        if key in self.used_keys:
            return True
        if any(o["key"] == key or o.get("backup_key") == key for o in self.owners.values()):
            return True
        if any(v["key"] == key for v in self.vaults.values()):
            return True
        return False

    def _safe_ts(self, ts) -> float:
        raw = self.clock() if ts is None else ts
        if type(raw) not in (int, float) or not math.isfinite(raw):
            raise ValueError("błędny znacznik czasu")
        return float(max(raw, self.last_ts))

    def _append_log(self, entry: dict):
        self.head = sha3(canonical(entry)).hex()
        if self.path:
            with open(self.path, "a") as f:
                f.write(json.dumps({**entry, "hash": self.head}) + "\n")
                f.flush()
                os.fsync(f.fileno())

    def commit_canary(self, commit_hash: str, ts=None):
        """Krok 1 (Commit): rejestruje ukryty skrót zgłoszenia bez ujawniania sekretu."""
        ts = self._safe_ts(ts)
        if not is_hex64(commit_hash) or commit_hash in self.canary_commits:
            return False, "błędny lub zduplikowany commit"
        self.canary_commits[commit_hash] = ts
        self.last_ts = ts
        self._append_log({
            "prev": self.head, "ts": ts, "type": "canary_commit",
            "commit": commit_hash, "ok": True
        })
        return True, "OK"

    def submit_canary(self, algo: str, cracked_secret: bytes, researcher: str, ts=None):
        """Krok 2 (Reveal): weryfikuje wcześniejszy commit i dowód złamania algorytmu."""
        ts = self._safe_ts(ts)
        ok, reason = False, "błędny algorytm, brak commitu lub zły dowód"
        if (algo in self.active_algos and self.active_algos[algo]
                and type(researcher) is str and researcher
                and type(cracked_secret) is bytes and len(cracked_secret) <= 128):
            c_hash = canary_commit(algo, researcher, cracked_secret)
            if (c_hash in self.canary_commits
                    and ts - self.canary_commits[c_hash] >= REVEAL_DELAY
                    and ALGOS[algo](cracked_secret).hexdigest() == self.canaries.get(algo)):
                self.active_algos[algo] = False
                reward = min(CANARY_REWARD, self.balances.get(SECURITY_TREASURY, 0))
                if reward > 0:
                    self.balances[SECURITY_TREASURY] -= reward
                    self.balances[researcher] = self.balances.get(researcher, 0) + reward
                ok, reason = True, f"wyłączono {algo}, nagroda: {reward}"

        if not ok:
            return ok, reason
        self.last_ts = ts
        self._append_log({
            "prev": self.head, "ts": ts, "type": "canary",
            "algo": algo, "secret": cracked_secret.hex(), "to": researcher, "ok": ok
        })
        return ok, reason

    def submit(self, op: dict, sig, pk, ts=None):
        """Zwraca (ok, powód). Poprawnie podpisana operacja zawsze zużywa klucz."""
        try:
            ts = self._safe_ts(ts)
            op = copy.deepcopy(op)
            sender, kind, algo = op["from"], op["kind"], op["algo"]
            nonce, next_hash = op["nonce"], op["next_pk_hash"]
            if op["chain"] != CHAIN_ID or kind not in ("set_vault", "freeze", "pay", "recover"):
                return False, "zła sieć lub typ operacji"
            if not self.active_algos.get(algo, False):
                return False, "algorytm wyłączony przez system bezpieczeństwa"
            if not is_hex64(next_hash):
                return False, "zły następny klucz"

            role = "agent" if kind == "pay" else "owner"
            if role == "agent":
                record = self.vaults.get(sender)
                expected = record["key"] if record else None
            else:
                record = self.owners.get(sender)
                if kind == "recover":
                    expected = record.get("backup_key") if record else None
                else:
                    expected = record["key"] if record else None
                    if not record and "aegis1_" + pk_hash(algo, pk)[:40] == sender:
                        expected = pk_hash(algo, pk)

            if expected is None or expected in self.used_keys or pk_hash(algo, pk) != expected:
                return False, "nieuprawniony lub zużyty klucz"
            if next_hash == expected or self._key_taken(next_hash):
                return False, "następny klucz był już użyty lub zajęty"

            backup_key = op.get("backup_pk_hash")
            if backup_key is not None:
                if (role != "owner" or not is_hex64(backup_key)
                        or backup_key in (expected, next_hash) or self._key_taken(backup_key)):
                    return False, "zły klucz zapasowy"

            if type(nonce) is not int or nonce != self.nonce(sender, role):
                return False, "zły nonce"
            if not verify(canonical(op), sig, pk, algo):
                return False, "zły podpis"
        except (KeyError, TypeError, ValueError):
            return False, "błędne dane"

        self.used_keys.add(expected)
        if role == "owner":
            prev_backup = None if kind == "recover" else (record.get("backup_key") if record else None)
            new_backup = backup_key if backup_key is not None else prev_backup
            self.owners[sender] = {"key": next_hash, "nonce": nonce + 1, "backup_key": new_backup}
        else:
            record["key"], record["nonce"] = next_hash, nonce + 1

        ok, reason = getattr(self, "_" + kind)(op, ts)
        self.last_ts = ts
        self._append_log({
            "prev": self.head, "ts": ts, "type": "op", "op": op, "ok": ok,
            "sig": [s.hex() for s in sig],
            "pk": [[a.hex(), b.hex()] for a, b in pk]
        })
        return ok, reason

    def _recover(self, op, ts):
        return True, "OK"

    def _set_vault(self, op, ts):
        key, limit, allowed = op.get("agent_key"), op.get("limit"), op.get("whitelist")
        if not is_hex64(key) or not is_amount(limit):
            return False, "błędne parametry skarbca"
        if type(allowed) is not list or not all(type(a) is str for a in allowed):
            return False, "błędna biała lista"
        decoys = op.get("decoys", [])   # skróty SHA3 adresów-pułapek
        if type(decoys) is not list or not all(is_hex64(d) for d in decoys):
            return False, "błędna lista wabików"
        if any(decoy_hash(a) in decoys for a in allowed):
            return False, "wabik nie może być na białej liście"
        if self._key_taken(key):
            return False, "klucz agenta był już użyty lub należy do innej roli"
        old = self.vaults.get(op["from"], {})
        if "key" in old:
            self.used_keys.add(old["key"])
        self.vaults[op["from"]] = {
            "key": key, "nonce": old.get("nonce", 0), "limit": limit,
            "whitelist": set(allowed), "frozen": False, "spent": old.get("spent", []),
            "decoys": set(decoys), "strikes": []
        }
        return True, "OK"

    def _freeze(self, op, ts):
        vault = self.vaults.get(op["from"])
        if not vault:
            return False, "brak skarbca"
        vault["frozen"] = True
        return True, "OK"

    def _pay(self, op, ts):
        sender, to, amount = op["from"], op.get("to"), op.get("amount")
        vault = self.vaults[sender]
        if vault["frozen"]:
            return False, "skarbiec zamrożony"
        if type(to) is str and decoy_hash(to) in vault["decoys"]:
            vault["frozen"] = True
            return False, "WABIK: skarbiec zamrożony"
        if not is_amount(amount):
            return self._strike(vault, ts, "błędna kwota")
        if type(to) is not str or to not in vault["whitelist"]:
            return self._strike(vault, ts, "odbiorca spoza białej listy")
        vault["spent"] = [(t, a) for t, a in vault["spent"] if ts - t < 3600]
        if sum(a for _, a in vault["spent"]) + amount > vault["limit"]:
            return self._strike(vault, ts, "przekroczony limit godzinowy")
        if self.balances.get(sender, 0) < amount:
            return False, "brak środków"
        self.balances[sender] -= amount
        self.balances[to] = self.balances.get(to, 0) + amount
        vault["spent"].append((ts, amount))
        return True, "OK"

    def _strike(self, vault, ts, reason):
        vault["strikes"] = [t for t in vault["strikes"] if ts - t < 3600] + [ts]
        if len(vault["strikes"]) >= MAX_STRIKES:
            vault["frozen"] = True
            reason += "; skarbiec zamrożony"
        return False, reason

    def _replay(self, path):
        with open(path) as f:
            if json.loads(f.readline()).get("genesis") != self.head:
                raise ValueError("inna alokacja początkowa")
            for line in f:
                e = json.loads(line)
                etype = e.get("type")
                if etype == "op":
                    sig = [bytes.fromhex(s) for s in e["sig"]]
                    pk = [[bytes.fromhex(x) for x in pair] for pair in e["pk"]]
                    ok, _ = self.submit(e["op"], sig, pk, ts=e["ts"])
                elif etype == "canary_commit":
                    ok, _ = self.commit_canary(e["commit"], ts=e["ts"])
                elif etype == "canary":
                    ok, _ = self.submit_canary(e["algo"], bytes.fromhex(e["secret"]), e["to"], ts=e["ts"])
                else:
                    raise ValueError("nieznany typ wpisu w rejestrze")
                if ok != e["ok"] or self.head != e["hash"]:
                    raise ValueError("rejestr uszkodzony lub zmieniony")


class Signer:
    """Portfel właściciela, klucza zapasowego lub agenta."""

    def __init__(self, seed: bytes = None, algo: str = "LAMPORT-SHA3-256"):
        if algo not in ALGOS:
            raise ValueError(f"nieznany algorytm: {algo}")
        self.seed = seed or secrets.token_bytes(32)
        self.algo = algo
        self.signed = {}

    def address(self) -> str:
        return address_of(self.seed, self.algo)

    def key_hash(self, index: int = 0) -> str:
        return pk_hash(self.algo, keypair(self.seed, index, self.algo)[1])

    def agent_key(self, net: Network, address: str) -> str:
        return self.key_hash(net.nonce(address, "agent"))

    def sign(self, net: Network, address: str, kind: str,
             key_index: int = None, next_pk_hash: str = None, **fields):
        role = "agent" if kind == "pay" else "owner"
        n = net.nonce(address, role)
        idx = n if key_index is None else key_index
        sk, pk = keypair(self.seed, idx, self.algo)
        nxt = self.key_hash(idx + 1) if next_pk_hash is None else next_pk_hash
        op = {
            "chain": CHAIN_ID, "from": address, "kind": kind, "algo": self.algo,
            "nonce": n, "next_pk_hash": nxt, **fields
        }
        msg = canonical(op)
        digest = sha3(msg)
        if self.signed.setdefault((address, role, idx), digest) != digest:
            raise RuntimeError("odmowa: ten klucz jednorazowy był już użyty")
        return op, [sk[i][b] for i, b in enumerate(bits(msg, self.algo))], pk

    def send(self, net: Network, address: str, kind: str, **fields):
        return net.submit(*self.sign(net, address, kind, **fields))