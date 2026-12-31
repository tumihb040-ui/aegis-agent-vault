import hashlib
import os
import tempfile
import unittest
from aegis import (
    Network, Signer, DEFAULT_CANARIES,
    SECURITY_TREASURY, CANARY_REWARD, REVEAL_DELAY,
    decoy_hash, canary_commit
)


class TestAegis32(unittest.TestCase):
    def test_agent_multiple_payments_and_rotation(self):
        owner = Signer(algo="LAMPORT-SHA3-256")
        agent = Signer(algo="LAMPORT-SHA3-256")
        addr = owner.address()
        net = Network({addr: 1000})

        self.assertTrue(owner.send(
            net, addr, "set_vault",
            agent_key=agent.agent_key(net, addr), limit=100, whitelist=["GPU_1"]
        )[0])

        self.assertEqual(agent.send(net, addr, "pay", to="GPU_1", amount=1), (True, "OK"))
        self.assertEqual(agent.send(net, addr, "pay", to="GPU_1", amount=20), (True, "OK"))
        self.assertEqual(agent.send(net, addr, "pay", to="GPU_1", amount=30), (True, "OK"))
        self.assertEqual(net.balances["GPU_1"], 51)
        self.assertEqual(net.balances[addr], 949)

    def test_key_collision_and_retired_key_blocked(self):
        owner = Signer(algo="LAMPORT-SHA3-256")
        addr = owner.address()
        net = Network({addr: 1000})

        self.assertFalse(owner.send(
            net, addr, "set_vault", agent_key=owner.key_hash(1), limit=100, whitelist=["GPU_1"]
        )[0])

        agent1 = Signer(algo="LAMPORT-SHA3-256")
        k1 = agent1.agent_key(net, addr)
        self.assertTrue(owner.send(
            net, addr, "set_vault", agent_key=k1, limit=100, whitelist=["GPU_1"]
        )[0])

        agent2 = Signer(algo="LAMPORT-SHA3-256")
        self.assertTrue(owner.send(
            net, addr, "set_vault", agent_key=agent2.agent_key(net, addr), limit=100, whitelist=["GPU_1"]
        )[0])
        self.assertFalse(owner.send(
            net, addr, "set_vault", agent_key=k1, limit=100, whitelist=["GPU_1"]
        )[0])

    def test_decoy_freezes_vault_immediately(self):
        owner = Signer()
        agent = Signer()
        addr = owner.address()
        net = Network({addr: 1000})
        pulapka = "aegis1_pulapka_007"

        self.assertFalse(owner.send(
            net, addr, "set_vault", agent_key=agent.agent_key(net, addr),
            limit=100, whitelist=["GPU_1", pulapka], decoys=[decoy_hash(pulapka)]
        )[0])

        self.assertTrue(owner.send(
            net, addr, "set_vault", agent_key=agent.agent_key(net, addr),
            limit=100, whitelist=["GPU_1"], decoys=[decoy_hash(pulapka)]
        )[0])

        ok, reason = agent.send(net, addr, "pay", to=pulapka, amount=1)
        self.assertFalse(ok)
        self.assertIn("WABIK", reason)
        self.assertEqual(agent.send(net, addr, "pay", to="GPU_1", amount=10), (False, "skarbiec zamrożony"))

    def test_three_strikes_freeze_vault(self):
        owner = Signer()
        agent = Signer()
        addr = owner.address()
        net = Network({addr: 1000})
        self.assertTrue(owner.send(
            net, addr, "set_vault", agent_key=agent.agent_key(net, addr), limit=50, whitelist=["GPU_1"]
        )[0])

        self.assertFalse(agent.send(net, addr, "pay", to="OBCY", amount=10)[0])
        self.assertFalse(agent.send(net, addr, "pay", to="GPU_1", amount=90)[0])
        ok, reason = agent.send(net, addr, "pay", to="GPU_1", amount=-5)
        self.assertFalse(ok)
        self.assertIn("zamrożony", reason)
        self.assertEqual(agent.send(net, addr, "pay", to="GPU_1", amount=10), (False, "skarbiec zamrożony"))

    def test_canary_commit_reveal_delay_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "aegis32.jsonl")
            t = [1_700_000_000.0]
            test_secret = b"zlamany_sekret_testowy"
            canaries = {**DEFAULT_CANARIES, "LAMPORT-SHA256": hashlib.sha256(test_secret).hexdigest()}

            owner = Signer(algo="LAMPORT-SHA256")
            backup = Signer(algo="LAMPORT-SHA3-256")
            new_owner = Signer(algo="LAMPORT-SHA3-256")
            agent = Signer(algo="LAMPORT-BLAKE2S")

            addr = owner.address()
            genesis = {addr: 1000, SECURITY_TREASURY: 2000}
            net = Network(genesis, path=log_path, clock=lambda: t[0], canaries=canaries)

            self.assertTrue(owner.send(
                net, addr, "set_vault",
                agent_key=agent.agent_key(net, addr), limit=100,
                whitelist=["GPU_1"], backup_pk_hash=backup.key_hash(0)
            )[0])

            # Zgłoszenie bez commitu nie przechodzi
            self.assertFalse(net.submit_canary("LAMPORT-SHA256", test_secret, "Haker")[0])

            # Badacz wysyła ukryty commit
            c_hash = canary_commit("LAMPORT-SHA256", "AI_Researcher", test_secret)
            self.assertTrue(net.commit_canary(c_hash)[0])

            # Próba ujawnienia przed upływem REVEAL_DELAY (60s) zostaje odrzucona
            self.assertFalse(net.submit_canary("LAMPORT-SHA256", test_secret, "AI_Researcher")[0])

            # Mija 60 sekund
            t[0] += REVEAL_DELAY

            # Haker nie może podebrać nagrody bez własnego commitu
            self.assertFalse(net.submit_canary("LAMPORT-SHA256", test_secret, "Haker")[0])

            # Badacz ujawnia sekret i zgarnia nagrodę
            self.assertTrue(net.submit_canary("LAMPORT-SHA256", test_secret, "AI_Researcher")[0])
            self.assertFalse(net.active_algos["LAMPORT-SHA256"])
            self.assertEqual(net.balances["AI_Researcher"], CANARY_REWARD)

            # Stary klucz SHA-256 zablokowany, agent BLAKE2S działa, backup odzyskuje konto
            self.assertFalse(owner.send(net, addr, "freeze")[0])
            self.assertTrue(agent.send(net, addr, "pay", to="GPU_1", amount=40)[0])

            next_h = new_owner.key_hash(net.nonce(addr, "owner") + 1)
            self.assertTrue(backup.send(net, addr, "recover", key_index=0, next_pk_hash=next_h)[0])
            self.assertTrue(new_owner.send(net, addr, "freeze")[0])
            self.assertFalse(agent.send(net, addr, "pay", to="GPU_1", amount=10)[0])

            # Pełny replay z dysku
            replayed = Network(genesis, path=log_path, clock=lambda: t[0], canaries=canaries)
            self.assertEqual(replayed.head, net.head)
            self.assertEqual(replayed.balances["AI_Researcher"], CANARY_REWARD)
            self.assertEqual(replayed.balances["GPU_1"], 40)
            self.assertFalse(replayed.active_algos["LAMPORT-SHA256"])

    def test_rejects_tampered_ledger_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "tampered.jsonl")
            owner = Signer()
            agent = Signer()
            addr = owner.address()
            net = Network({addr: 500}, path=log_path)
            self.assertTrue(owner.send(
                net, addr, "set_vault",
                agent_key=agent.agent_key(net, addr), limit=50, whitelist=["GPU_1"]
            )[0])

            with open(log_path, "r") as f:
                content = f.read()
            self.assertIn('"GPU_1"', content)
            with open(log_path, "w") as f:
                f.write(content.replace('"GPU_1"', '"GPU_2"'))

            with self.assertRaises(ValueError):
                Network({addr: 500}, path=log_path)


if __name__ == "__main__":
    unittest.main()