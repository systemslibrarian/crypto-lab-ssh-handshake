/**
 * Challenge game: what does the SSH client do at each connection?
 *
 * One laptop connects six times to one server. Between the connections the server key is rotated,
 * the DNS record is spoofed, or the pinned key is removed, and some connections go through an
 * attacker. The student predicts whether the client connects, goes on with restrictions, or refuses.
 * Then the lab's own client does every handshake and applies the selected policy.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { SshClient, SshServer, makeMitm } from '../engine';
import { connectWithPolicy, findPin, removePin } from '../policy';
import { poisonSshfp, publishSshfp, removeSshfp, verifySshfp } from '../sshfp';
import { createScenarioGame, pick, randomBelow, type Outcome, type ScenarioRules } from './scenario-game';

const CONNECTIONS = 6;
const MODES = ['yes', 'ask', 'accept-new', 'no'] as const;
const NETWORKS = ['clean', 'mitm', 'tampered_signature'] as const;
type Mode = (typeof MODES)[number];
type Network = (typeof NETWORKS)[number];
/** The exhibits use another host name. All SSHFP records of the page are in one list. */
const HOST = 'challenge.example.com';

const WORDS = {
  connected: 'that the client connects',
  restricted: 'that the client warns and goes on with restrictions',
  refused: 'that the client refuses',
} as const;
export type Answer = keyof typeof WORDS;
const isAnswer = (item: unknown): item is Answer => typeof item === 'string' && Object.hasOwn(WORDS, item);
const SHAPE = `one of ${Object.keys(WORDS).map((word) => `"${word}"`).join(', ')}.`;

export type Connect = { event: 'connect'; connection: string; mode: Mode; network: Network };
type Change = { event: 'rotate_host_key' } | { event: 'spoof_dns' } | { event: 'remove_pin' };
export type LaptopEvent = Connect | Change;

export const rules: ScenarioRules<Answer> = {
  exercise: 'what-does-the-client-do',
  noun: 'connection',
  shape: SHAPE,
  read(item, place) {
    if (!isAnswer(item)) throw new Error(`Item ${place} of your list is not a known answer. Each item must be ${SHAPE}`);
    return item;
  },
  agrees: (prediction, answer) => prediction === answer,
  say: (prediction) => WORDS[prediction],
  toWire: (value) => value,
};

/* ---------- The answers on paper ---------- */

/** What the laptop, the server and the record hold after some events. Keys have numbers; the attacker has 0. */
interface State { readonly key: number; readonly pin: number | null; readonly record: number }
const START: State = { key: 1, pin: null, record: 1 };
const ATTACKER = 0;

/** One step. With `attackerIsNeverPinned`, this is the careless reader who trusts every first contact. */
function step(state: State, one: LaptopEvent, attackerIsNeverPinned = false): { state: State; answer?: Answer } {
  if (one.event === 'rotate_host_key') return { state: { ...state, key: state.key + 1, record: state.key + 1 } };
  if (one.event === 'spoof_dns') return { state: { ...state, record: ATTACKER } };
  if (one.event === 'remove_pin') return { state: { ...state, pin: null } };
  const { mode, network } = one;
  if (network === 'tampered_signature') return { state, answer: 'refused' };
  const shown = network === 'mitm' ? ATTACKER : state.key;
  if (state.pin === null) {
    if (mode === 'yes' || (mode === 'ask' && shown !== state.record)) return { state, answer: 'refused' };
    return { state: { ...state, pin: attackerIsNeverPinned ? state.key : shown }, answer: 'connected' };
  }
  if (shown === state.pin) return { state, answer: 'connected' };
  return { state, answer: mode === 'no' ? 'restricted' : 'refused' };
}

function follow(events: readonly LaptopEvent[], attackerIsNeverPinned = false): Answer[] {
  let state = START;
  return events.flatMap((one) => {
    const next = step(state, one, attackerIsNeverPinned);
    state = next.state;
    return next.answer ?? [];
  });
}

export interface Reading { readonly right: Answer[]; readonly careless: Readonly<Record<string, Answer[]>> }
/** The right answers, and those of two careless readers. */
export function readEvents(events: readonly LaptopEvent[]): Reading {
  return {
    right: follow(events),
    careless: {
      thePinIsAlwaysTheServer: follow(events, true),
      theNetworkAloneDecides: events.flatMap((one): Answer | [] => {
        if (one.event !== 'connect') return [];
        if (one.network === 'clean') return 'connected';
        return one.network === 'mitm' && one.mode === 'no' ? 'restricted' : 'refused';
      }),
    },
  };
}

/* ---------- Drawing a history ---------- */

/** At least two connections, one refusal, and one restricted connection, which needs a pin before it. */
function possible(answers: readonly Answer[]): boolean {
  const count = (word: Answer) => answers.filter((answer) => answer === word).length;
  return count('connected') >= 2 && count('refused') >= 1 && count('restricted') >= 1 && answers.indexOf('connected') < answers.indexOf('restricted');
}
const allLists = (length: number): Answer[][] =>
  length === 0 ? [[]] : allLists(length - 1).flatMap((list) => (Object.keys(WORDS) as Answer[]).map((word) => [...list, word]));
export const ANSWER_LISTS: readonly Answer[][] = allLists(CONNECTIONS).filter(possible);

/** One history with these answers, or null when the random choices lead nowhere. */
function drawHistory(answers: readonly Answer[]): LaptopEvent[] | null {
  const events: LaptopEvent[] = [];
  let state = START;
  for (const [place, wanted] of answers.entries()) {
    if (randomBelow(5) < 3) {
      // Only events that change something.
      const choices: Change[] = [{ event: 'rotate_host_key' }];
      if (state.record !== ATTACKER) choices.push({ event: 'spoof_dns' });
      if (state.pin !== null) choices.push({ event: 'remove_pin' });
      const event = pick(choices);
      events.push(event);
      state = step(state, event).state;
    }
    const fitting = MODES.flatMap((mode) => NETWORKS.map((network): Connect => ({ event: 'connect', connection: `C${place + 1}`, mode, network })))
      .filter((one) => step(state, one).answer === wanted);
    if (fitting.length === 0) return null;
    // The three networks are not equally often possible, so choose the network first.
    const network = pick([...new Set(fitting.map((one) => one.network))]);
    const connect = pick(fitting.filter((one) => one.network === network));
    events.push(connect);
    state = step(state, connect).state;
  }
  return events;
}

/**
 * Draw the answers first, then a history that has them and that catches the careless readers.
 * A few lists of answers have almost no such history. Then the drawing starts again with a new list.
 */
export function drawEvents(): LaptopEvent[] {
  for (;;) {
    const answers = pick(ANSWER_LISTS);
    for (let tries = 0; tries < 100; tries += 1) {
      const events = drawHistory(answers);
      if (!events) continue;
      if (new Set(events.flatMap((one) => (one.event === 'connect' ? one.mode : []))).size < MODES.length) continue;
      if (Object.values(readEvents(events).careless).every((list) => list.join() !== answers.join())) return events;
    }
  }
}

/* ---------- Running it ---------- */

/** The attacker on the network changes one byte of the host signature. */
function tampered(server: SshServer): Pick<SshServer, 'respond'> {
  return {
    async respond(clientKey) {
      const hello = await server.respond(clientKey);
      const bytes = Uint8Array.from(atob(hello.hostSignatureB64), (char) => char.charCodeAt(0));
      bytes[0] = bytes[0]! ^ 0xff;
      return { ...hello, hostSignatureB64: btoa(String.fromCharCode(...bytes)) };
    },
  };
}

/** Do every handshake with the lab's client, and keep one known_hosts file for the whole history. */
export async function runEvents(events: readonly LaptopEvent[]): Promise<Outcome<Answer>[]> {
  const client = new SshClient();
  const attacker = await makeMitm(HOST);
  let server = await SshServer.create(HOST);
  const owners = new Map([[attacker.identity.fingerprint, 'the host key of the attacker'], [server.fingerprint, 'the host key of the server']]);
  const owner = (fingerprint: string) => owners.get(fingerprint) ?? 'an unknown key';
  const outcomes: Outcome<Answer>[] = [];
  try {
    publishSshfp(HOST, server.fingerprint, false);
    for (const one of events) {
      if (one.event === 'rotate_host_key') {
        owners.set(server.fingerprint, 'the old key of the server');
        server = await SshServer.create(HOST);
        owners.set(server.fingerprint, 'the host key of the server');
        publishSshfp(HOST, server.fingerprint, false);
      } else if (one.event === 'spoof_dns') poisonSshfp(HOST, attacker.identity.fingerprint);
      else if (one.event === 'remove_pin') removePin(client, HOST);
      else outcomes.push(await connect(one));
    }
  } finally {
    removeSshfp(HOST);
  }
  return outcomes;

  async function connect({ connection, mode, network }: Connect): Promise<Outcome<Answer>> {
    const pinned = findPin(client, HOST);
    const responder = network === 'mitm' ? attacker : network === 'clean' ? server : tampered(server);
    const { result, pendingFirstContact, connected } = await connectWithPolicy(client, HOST, responder, mode);
    let answer: Answer = result.hostKeyDecision === 'CHANGED-ALLOWED-RESTRICTED' ? 'restricted' : connected ? 'connected' : 'refused';
    if (pendingFirstContact) {
      // The user says yes exactly when the fingerprint is the one in the SSHFP record.
      const { kind } = verifySshfp(HOST, pendingFirstContact.presentedFingerprint);
      const yes = kind === 'match' || kind === 'match-unsigned';
      if (yes) pendingFirstContact.accept();
      else pendingFirstContact.reject();
      answer = yes ? 'connected' : 'refused';
    }
    const presented = network === 'mitm' ? attacker.identity.fingerprint : server.fingerprint;
    const peer = owner(presented);
    let why: string;
    if (network === 'tampered_signature') why = `At ${connection} the host signature did not verify, so the client refused, in every mode.`;
    else if (pinned === undefined) {
      const how = mode === 'ask' ? 'the user said yes, because the key matched the SSHFP record' : `the mode ${mode} accepts a new host without a question`;
      if (answer === 'connected') why = `At ${connection} known_hosts had no entry, and ${how}. The client pinned ${peer}.`;
      else if (mode === 'ask') why = `At ${connection} the client asked, and the user said no, because ${peer} did not match the SSHFP record.`;
      else why = `At ${connection} known_hosts had no entry, and the mode ${mode} refuses an unknown host.`;
    } else if (answer === 'connected') why = `At ${connection} the client saw ${peer}, and this is the key that it had pinned.`;
    else {
      const then = answer === 'restricted' ? `The mode ${mode} warns, goes on with restrictions and keeps the old pin.` : `The mode ${mode} refuses a changed key.`;
      why = `At ${connection} the client saw ${peer}, but ${owner(pinned)} was pinned. ${then}`;
    }
    return { answer, why, evidence: { decision: result.hostKeyDecision, presented_key: network === 'mitm' ? 'attacker' : 'server' } };
  }
}

/** One fresh game for the browser Challenge. */
export function createClientDecisionsGame(events: readonly LaptopEvent[] = drawEvents()): StudentGame<Answer[]> {
  return createScenarioGame(rules, {
    info: { events: events.map((one) => ({ ...one })) },
    names: events.flatMap((one) => (one.event === 'connect' ? `connection ${one.connection}` : [])),
    run: () => runEvents(events),
  });
}
