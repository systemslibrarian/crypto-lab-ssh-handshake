"""The SSH game: one laptop, one server, and six connections in a row.

Your job is to predict what the SSH client does at every connection.

This file is a separate Python version of the game on the page. The page uses X25519 and Ed25519.
Python's standard library has neither, so this kit does a textbook Diffie-Hellman exchange and a
small Schnorr signature. The signature still verifies only under the host key that made it, and only
for the exact handshake that was signed.
"""

import hashlib
import itertools
import secrets

from labkit.scenario import Game, Outcome, Round, Rules, shuffled

EXERCISES = ("what-does-the-client-do",)
CONNECTIONS = 6
MODES = ("yes", "ask", "accept-new", "no")
NETWORKS = ("clean", "mitm", "tampered_signature")
WORDS = {
    "connected": "that the client connects",
    "restricted": "that the client warns and goes on with restrictions",
    "refused": "that the client refuses",
}
SHAPE = "one of " + ", ".join(f'"{word}"' for word in WORDS) + "."
HOST = "server.example.com"


def _read(item, place):
    if not isinstance(item, str) or item not in WORDS:
        raise TypeError(f"Item {place} of your list is not a known answer. Each item must be {SHAPE}")
    return item


RULES = Rules("connection", SHAPE, _read, lambda prediction, answer: prediction == answer, WORDS.__getitem__)


# ---------- Diffie-Hellman and a small Schnorr signature ----------

# The 768-bit group of RFC 2409, section 6.1: P and Q = (P - 1) / 2 are prime, and 2 has order Q.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 2


def _hash(*parts):
    """SHA-256 over the parts, each with its length in front, so that no two lists look the same."""
    data = b"".join(len(part).to_bytes(4, "big") + part
                    for part in (one.to_bytes(96, "big") if isinstance(one, int) else one for one in parts))
    return hashlib.sha256(data).digest()


def new_key():
    """Return (private, public)."""
    private = 1 + secrets.randbelow(Q - 1)
    return private, pow(G, private, P)


def sign(private, message):
    nonce = 1 + secrets.randbelow(Q - 1)
    commitment = pow(G, nonce, P)
    challenge = int.from_bytes(_hash(commitment, pow(G, private, P), message), "big")
    return commitment, (nonce + challenge * private) % Q


def verify(public, message, signature):
    commitment, answer = signature
    challenge = int.from_bytes(_hash(commitment, public, message), "big")
    return pow(G, answer, P) == commitment * pow(public, challenge, P) % P


def fingerprint(public):
    return "SHA256:" + _hash(public).hex()


# ---------- The handshake ----------

def respond(host_key, client_share):
    """The side that answers: a new key share, and a signature of the exchange hash with its host key."""
    private, share = new_key()
    exchange_hash = _hash(HOST.encode(), host_key[1], client_share, share, pow(client_share, private, P))
    return host_key[1], share, sign(host_key[0], exchange_hash)


def tamper(answer):
    """The attacker on the network changes the signature."""
    public, share, (commitment, response) = answer
    return public, share, (commitment, (response + 1) % Q)


# ---------- Drawing a scenario ----------

def follow(events, mitm_is_never_pinned=False, no_replaces_the_pin=False, failure_leaves_a_pin=False):
    """Follow the events on paper and return the answers. The arguments make the careless versions."""
    number, pin, record, answers = 1, None, 1, []
    for one in events:
        kind = one["event"]
        if kind == "rotate_host_key":
            number += 1
            record = number
        elif kind == "spoof_dns":
            record = "attacker"
        elif kind == "remove_pin":
            pin = None
        else:
            shown = "attacker" if one["network"] == "mitm" else number
            good, mode = one["network"] != "tampered_signature", one["mode"]
            if pin is None:
                accepted = good and (mode in ("accept-new", "no") or mode == "ask" and shown == record)
                if accepted or failure_leaves_a_pin:
                    pin = number if mitm_is_never_pinned else shown
                answers.append("connected" if accepted else "refused")
            elif not good:
                answers.append("refused")
            elif shown == pin:
                answers.append("connected")
            else:
                answers.append("restricted" if mode == "no" else "refused")
                if mode == "no" and no_replaces_the_pin:
                    pin = shown
    return answers


def network_only(events):
    """The careless version that looks at the network and the mode, and never at the pin."""
    return ["connected" if one["network"] == "clean" else "restricted" if one["network"] == "mitm" and one["mode"] == "no"
            else "refused" for one in events if one["event"] == "connect"]


def _possible(answers):
    """At least two connections, one refusal and one restricted connection, which needs a pin before it."""
    return (answers.count("connected") >= 2 and answers.count("refused") >= 1 and answers.count("restricted") >= 1
            and answers.index("connected") < answers.index("restricted"))


ANSWER_LISTS = [answers for answers in itertools.product(WORDS, repeat=CONNECTIONS) if _possible(answers)]


def _some_event(events):
    """One event between two connections. Only events that change something."""
    spoofed = pinned = False
    for place, one in enumerate(events):
        if one["event"] in ("rotate_host_key", "spoof_dns"):
            spoofed = one["event"] == "spoof_dns"
        elif one["event"] == "remove_pin":
            pinned = False
        elif follow(events[:place + 1])[-1] == "connected":
            pinned = True
    choices = ["rotate_host_key"] + ["spoof_dns"] * (not spoofed) + ["remove_pin"] * pinned
    return {"event": secrets.choice(choices)}


def _history(answers):
    """One history with these answers, or None when the random choices lead nowhere."""
    events = []
    for place, wanted in enumerate(answers):
        if secrets.randbelow(5) < 3:
            events.append(_some_event(events))
        connects = [{"event": "connect", "connection": f"C{place + 1}", "mode": mode, "network": network}
                    for mode in MODES for network in NETWORKS]
        fitting = [one for one in connects if follow(events + [one])[-1] == wanted]
        if not fitting:
            return None
        # The three networks are not equally often possible, so choose the network first.
        network = secrets.choice(sorted({one["network"] for one in fitting}))
        events.append(secrets.choice([one for one in fitting if one["network"] == network]))
    return events


def draw_scenario():
    """Draw the answers first, then a history that has them and that catches the careless answers.

    A few lists of answers have almost no such history. Then the drawing starts again with a new list.
    """
    while True:
        answers = list(secrets.choice(ANSWER_LISTS))
        for _ in range(100):
            events = _history(answers)
            if events is None or {one["mode"] for one in events if "mode" in one} != set(MODES):
                continue
            if answers not in (follow(events, mitm_is_never_pinned=True), network_only(events)):
                return events


# ---------- Running it ----------

def run_laptop(events):
    """Do every handshake, check every signature, and keep the laptop's known_hosts file."""
    server, attacker = new_key(), new_key()
    dns, known_hosts, outcomes = fingerprint(server[1]), {}, []
    owner = {fingerprint(server[1]): "the server", fingerprint(attacker[1]): "the attacker"}
    for one in events:
        kind = one["event"]
        if kind == "rotate_host_key":
            owner[fingerprint(server[1])] = "the old key of the server"
            server = new_key()
            dns = fingerprint(server[1])
            owner[dns] = "the server"
        elif kind == "spoof_dns":
            dns = fingerprint(attacker[1])
        elif kind == "remove_pin":
            known_hosts.pop(HOST, None)
        else:
            private, share = new_key()
            public, server_share, signature = respond(attacker if one["network"] == "mitm" else server, share)
            if one["network"] == "tampered_signature":
                public, server_share, signature = tamper((public, server_share, signature))
            exchange_hash = _hash(HOST.encode(), public, share, server_share, pow(server_share, private, P))
            outcomes.append(_decide(one, known_hosts, dns, fingerprint(public), verify(public, exchange_hash, signature), owner))
    return outcomes


def _decide(one, known_hosts, dns, shown, signature_good, owner):
    name, mode, pin = one["connection"], one["mode"], known_hosts.get(HOST)
    if not signature_good:
        return Outcome("refused", f"At {name} the host signature did not verify, so the client refused, in every mode.")
    peer = {"the server": "the host key of the server", "the attacker": "the host key of the attacker"}[owner[shown]]
    if pin is None:
        if mode == "yes":
            return Outcome("refused", f"At {name} known_hosts had no entry, and the mode yes refuses an unknown host.")
        if mode == "ask" and shown != dns:
            return Outcome("refused", f"At {name} the client asked, and the user said no, because {peer} did not match the SSHFP record.")
        known_hosts[HOST] = shown
        how = "the user said yes, because the key matched the SSHFP record" if mode == "ask" else f"the mode {mode} accepts a new host without a question"
        return Outcome("connected", f"At {name} known_hosts had no entry, and {how}. The client pinned {peer}.")
    if pin == shown:
        return Outcome("connected", f"At {name} the client saw {peer}, and this is the key that it had pinned.")
    pinned = {"the server": "the host key of the server", "the attacker": "the host key of the attacker"}.get(owner[pin], owner[pin])
    if mode == "no":
        return Outcome("restricted", f"At {name} the client saw {peer}, but {pinned} was pinned. The mode no warns, goes on with restrictions and keeps the old pin.")
    return Outcome("refused", f"At {name} the client saw {peer}, but {pinned} was pinned. The mode {mode} refuses a changed key.")


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    events = scenario or draw_scenario()
    names = [f"connection {one['connection']}" for one in events if one["event"] == "connect"]
    return Game(RULES, Round({"events": events}, names, lambda: run_laptop(events)))
