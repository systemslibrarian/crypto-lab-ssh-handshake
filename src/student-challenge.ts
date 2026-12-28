import starter from '../python/starters/what_does_the_client_do.py?raw';
import solution from '../python/solutions/what_does_the_client_do.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createClientDecisionsGame } from './challenge/what-does-the-client-do';

export function mountSshHandshakeChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'ssh-handshake',
    level: 'Intermediate',
    goal: 'Predict what the SSH client does at every connection while keys are rotated, DNS is spoofed and an attacker sits on the network.',
    intro:
      'In section 3 you ran each attack and each rotation on its own. Now they happen one after another to the same laptop. You write the rule that says when the client connects, when it only warns, and when it refuses. Then the lab makes all six connections with its real handshake and its real known_hosts check.',
    rules:
      'Every game is a new history with six connections. At least two connect, at least one goes on with restrictions and at least one is refused. There are 214 possible lists of answers, and no list comes in more than about 1 game in 100, so guessing almost never wins. You win a game when all 6 words are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'what-does-the-client-do',
      label: 'Follow the known_hosts file',
      description:
        'One laptop connects six times to the same server. The mode of StrictHostKeyChecking can be different each time, and sometimes an attacker is on the network. Between the connections the server can get a new host key, the DNS record can be spoofed, or the user can remove the pinned key. Your program must say what the client does each time.',
      inputHint:
        'Return a list of 6 answers, in the order of the connections: "connected", "restricted" or "refused".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "events", a list of what happened, in order. Each event is a dictionary with "event". The events are "connect", "rotate_host_key", "spoof_dns" and "remove_pin". A "connect" event also has "connection", its name, "mode", which is "yes", "ask", "accept-new" or "no", and "network", which is "clean", "mitm" or "tampered_signature". "restricted" means that the client warns that the host key changed and goes on with restrictions.',
      explanation:
        'The success rate is the percentage of fresh histories for which all six answers were right. It is a result about the host-key check of this lab. "connected" does not mean that the connection is safe: the client may have connected to the attacker. The lab does not log in and does not test real SSH software.',
      card: {
        construction:
          'Every connection is the handshake from section 2. The known_hosts file is empty at the start. "rotate_host_key" gives the server a new host key, and the operator publishes the new fingerprint in the SSHFP record. "spoof_dns" replaces this record with the fingerprint of the attacker, because the record has no DNSSEC. "remove_pin" is ssh-keygen -R. When the mode "ask" leads to a question, the user says yes exactly when the fingerprint is the one in the SSHFP record.',
        game: 'On a "clean" network the server answers. With "mitm" the attacker answers with its own host key, always the same one, and signs correctly with it. With "tampered_signature" the server answers, but the attacker changes the host signature on the way. In this lab the client pins no key when the signature is wrong.',
        budget: 'Reading the events is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that the very first connection reaches the attacker, and the mode is "accept-new". Before you run anything, decide what the client does when the real server answers the next time.',
        notes: [
          'The client compares keys. It does not know who owns a key.',
          'The DNS record is read only when the client asks the user.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC4253', label: 'RFC 4253: the SSH transport protocol, with host keys and the exchange hash' },
          { href: 'https://doi.org/10.1145/2660267.2660286', label: 'Bergsma and others: a security proof for the SSH handshake' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Remember which key is pinned.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program keeps three facts: the current key of the server, the key that the DNS record names, and the key in known_hosts. At each connection it first asks whether the host signature verifies. If not, every mode refuses, and nothing is pinned. If no key is pinned, the mode decides, and in the mode "ask" the DNS record. An accepted key is pinned, whoever owns it. If a key is pinned, the client connects only when it sees the same key again. For another key, the mode "no" goes on with restrictions and every other mode refuses. The old pin stays in both cases. This is why a first contact with the attacker is so harmful. The attacker is pinned, and from then on the real server looks like the attack.',
      createGame: () => createClientDecisionsGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 6 answers, for example <code>return ["connected", "refused", "restricted", "connected", "refused", "refused"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one history and write down after every event which key is in known_hosts.',
        'Write your six answers for that history before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that it always pins the key of the server. Find a connection that it gets wrong and say what the client had really pinned.',
        'Choose one connection to the attacker that was "connected". Say what the user or the operator could have done to prevent it.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
