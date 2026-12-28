/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/what-does-the-client-do.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every history that was worked out by hand, with real handshakes";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by following the pin, and never by trusting every first contact",
    before: "agrees: (prediction, answer) => prediction === answer,",
    after: "agrees: (prediction, answer) => prediction !== answer," },
  // The lab's own outcome.
  { name: "a removed pin stays in known_hosts", owner: byHand,
    before: "else if (one.event === 'remove_pin') removePin(client, HOST);",
    after: "else if (one.event === 'remove_pin') findPin(client, HOST);" },
  { name: "the new key is not published after a rotation", owner: byHand,
    before: "        owners.set(server.fingerprint, 'the host key of the server');\n        publishSshfp(HOST, server.fingerprint, false);",
    after: "        owners.set(server.fingerprint, 'the host key of the server');" },
  { name: "a restricted connection counts as refused", owner: byHand,
    before: "=== 'CHANGED-ALLOWED-RESTRICTED' ? 'restricted'",
    after: "=== 'CHANGED-ALLOWED-RESTRICTED' ? 'refused'" },
];
