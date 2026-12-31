import hashlib
import time
from aegis import (
    Network, Signer, DEFAULT_CANARIES,
    SECURITY_TREASURY, REVEAL_DELAY,
    decoy_hash, canary_commit
)


def pause(sec=1.5):
    time.sleep(sec)


if __name__ == "__main__":
    t = [1_700_000_000.0]
    secret = b"demo_ai_zlamalo_sha256"
    canaries = {**DEFAULT_CANARIES, "LAMPORT-SHA256": hashlib.sha256(secret).hexdigest()}

    owner = Signer(algo="LAMPORT-SHA256")
    backup = Signer(algo="LAMPORT-SHA3-256")
    new_owner = Signer(algo="LAMPORT-SHA3-256")
    agent = Signer(algo="LAMPORT-BLAKE2S")

    addr = owner.address()
    net = Network({addr: 1000, SECURITY_TREASURY: 2000}, clock=lambda: t[0], canaries=canaries)
    wabik = "aegis1_pulapka_hakera"

    print("=== AEGIS: SKARBIEC BEZPIECZEŃSTWA DLA AGENTÓW AI ===\n")
    pause()

    print("[1] Właściciel ustawia skarbiec (limit: 100/h, biała lista: Serwer_GPU + ukryty WABIK)")
    ok, msg = owner.send(
        net, addr, "set_vault",
        agent_key=agent.agent_key(net, addr), limit=100,
        whitelist=["Serwer_GPU"], decoys=[decoy_hash(wabik)],
        backup_pk_hash=backup.key_hash(0)
    )
    print(f"    Wynik: {ok} ({msg})\n")
    pause()

    print("[2] Agent AI wykonuje normalną płatność (25 -> Serwer_GPU)...")
    ok, msg = agent.send(net, addr, "pay", to="Serwer_GPU", amount=25)
    print(f"    Wynik: {ok} ({msg}) | Saldo Serwer_GPU: {net.balances['Serwer_GPU']}\n")
    pause(2.0)

    print("[3] ALERT! Zhakowany Agent próbuje przelać 10 na ukryty adres-WABIK...")
    ok, msg = agent.send(net, addr, "pay", to=wabik, amount=10)
    print(f"    Wynik: {ok} ({msg})\n")
    pause(2.0)

    print("[4] Zablokowany Agent próbuje jeszcze zapłacić na dozwolony Serwer_GPU...")
    ok, msg = agent.send(net, addr, "pay", to="Serwer_GPU", amount=10)
    print(f"    Wynik: {ok} ({msg}) -> Środki bezpieczne!\n")
    pause(2.0)

    print(f"[5] Post-AI: Badacz wykrywa lukę w SHA-256 (Commit -> +{REVEAL_DELAY}s -> Reveal)...")
    c_hash = canary_commit("LAMPORT-SHA256", "Badacz_AI", secret)
    net.commit_canary(c_hash)
    t[0] += REVEAL_DELAY
    ok, msg = net.submit_canary("LAMPORT-SHA256", secret, "Badacz_AI")
    print(f"    Sieć: {msg} | Saldo Badacz_AI: {net.balances['Badacz_AI']}\n")
    pause()

    print("[6] Właściciel ratuje konto kluczem zapasowym SHA3-256 (recover)...")
    next_h = new_owner.key_hash(net.nonce(addr, "owner") + 1)
    ok, msg = backup.send(net, addr, "recover", key_index=0, next_pk_hash=next_h)
    print(f"    Migracja konta na SHA3-256: {ok} ({msg})")