# SSH Handshake Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/what_does_the_client_do.py` and read it. It prints what happened, step by step.
2. Run it. It says that every connection is refused, so it wins no games yet.

   ```sh
   python3 run_game.py starters/what_does_the_client_do.py
   ```

3. Finish the program, so that it names what the client does at every connection.

On Windows, type `py` instead of `python3`.

## The exercise

One laptop connects six times to `server.example.com`. Its `known_hosts` file is empty at the start.
The mode of `StrictHostKeyChecking` can be different each time. Between the connections, things
happen to the server, to the DNS record and to the file. What does the client do each time?

`scenario.info()` returns a dictionary with one name, `events`. It is a list of what happened, in
order. Every event is a dictionary, and its `event` is one of these:

| Event | What happens |
| --- | --- |
| `connect` | the client connects. The event also has `connection`, `mode` and `network` |
| `rotate_host_key` | the server gets a new host key, and the operator publishes its fingerprint in DNS |
| `spoof_dns` | the attacker replaces the DNS record with the fingerprint of the attacker's own key |
| `remove_pin` | the user removes the entry of the server from `known_hosts` with `ssh-keygen -R` |

`connection` is the name, `C1` to `C6`. `mode` is `yes`, `ask`, `accept-new` or `no`. `network` is one of these:

| Network | Who answers |
| --- | --- |
| `clean` | the server answers, and nobody interferes |
| `mitm` | the attacker answers with its own host key, always the same one, and signs correctly with it |
| `tampered_signature` | the server answers, but the attacker changes the host signature on the way |

When the client asks the user in the mode `ask`, the user compares the fingerprint with the SSHFP
record in DNS. The user says yes when they are the same, and no when they are different. The record
has no DNSSEC. At the start it holds the fingerprint of the server's key.

In this lab the client pins no key when the host signature is wrong.

`predict(scenario)` must return a list of six answers, one for each connection, in this order:

| Answer | What the client does |
| --- | --- |
| `"connected"` | it accepts the host key and connects |
| `"restricted"` | it warns that the host key changed, and goes on with restrictions |
| `"refused"` | it does not connect |

You win a game when all six answers are right. The best program that never reads the scenario wins
fewer than 1 game in 100. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the connections are made only after your answer is in. Your
program may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole
run, and the stopped game is not a win and not a loss.

## One difference from the page

The page uses X25519 and Ed25519. Python has neither of its own, so this kit uses a textbook
Diffie-Hellman exchange and a small Schnorr signature. They are too small to be secure. A signature
still verifies only under the host key that made it and only for the handshake that was signed, so the
right answers are the same.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the histories, the handshake, the client and the attacker.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real connections. Real
systems should use a maintained and reviewed SSH client.
