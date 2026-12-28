import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/histories.json';
import { verifySshfp } from '../sshfp';
import { ANSWER_LISTS, createClientDecisionsGame, drawEvents, readEvents, runEvents, type Answer, type LaptopEvent } from './what-does-the-client-do';

/** Histories with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as unknown as { why: string; events: LaptopEvent[]; answers: Answer[] }[];

/** A student's program, written again here from the rules of the game. The keys are only names. */
const judge = (events: readonly LaptopEvent[], attackerCanBePinned = true): string[] => {
  let rotations = 0;
  let pinned = '';
  let record = 'server 0';
  const answers: string[] = [];
  for (const one of events) {
    const server = `server ${rotations}`;
    if (one.event === 'rotate_host_key') record = `server ${(rotations += 1)}`;
    else if (one.event === 'spoof_dns') record = 'attacker';
    else if (one.event === 'remove_pin') pinned = '';
    else if (one.network === 'tampered_signature') answers.push('refused');
    else {
      const shown = one.network === 'mitm' ? 'attacker' : server;
      const firstTime = pinned === '';
      if (firstTime && (one.mode === 'accept-new' || one.mode === 'no' || (one.mode === 'ask' && shown === record))) {
        pinned = attackerCanBePinned ? shown : server;
        answers.push('connected');
      } else if (firstTime) answers.push('refused');
      else if (pinned === shown) answers.push('connected');
      else answers.push(one.mode === 'no' ? 'restricted' : 'refused');
    }
  }
  return answers;
};

describe('What does the client do Challenge', () => {
  it('reproduces every history that was worked out by hand, with real handshakes', async () => {
    expect(byHand).toHaveLength(7);
    for (const { why, events, answers } of byHand) {
      expect((await runEvents(events)).map((one) => one.answer), why).toEqual(answers);
      expect(readEvents(events).right, why).toEqual(answers);
    }
    // The game takes its SSHFP record away again.
    expect(verifySshfp('challenge.example.com', 'SHA256:any').kind).toBe('no-record');
  });

  it('gives the program the events and nothing about the outcome, and takes only the three words', async () => {
    const { events } = byHand[0]!;
    const game = createClientDecisionsGame(events);
    expect(await game.oracles.info!(null)).toEqual({ events });
    expect(() => game.parseResult(['connected', 'accepted', 'refused', 'refused', 'refused', 'refused'])).toThrow(
      'Item 1 of your list is not a known answer. Each item must be one of "connected", "restricted", "refused".',
    );
  });

  it('is won in fresh games by following the pin, and never by trusting every first contact', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const events = drawEvents();
      const game = createClientDecisionsGame(events);
      const info = await game.oracles.info!(null) as unknown as { events: LaptopEvent[] };
      expect(await game.finish(game.parseResult(judge(info.events)))).toMatchObject({ won: true, title: 'All 6 predictions are right' });
      const careless = createClientDecisionsGame(events);
      const lost = await careless.finish(careless.parseResult(judge(info.events, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the client .* At C[1-6] the client saw the host key of the (attacker|server), (but|and this)/);
    }
  });

  it('draws every kind of history, and both careless readers fail every time', () => {
    expect(ANSWER_LISTS).toHaveLength(214);
    const lists = new Map<string, number>();
    for (let draw = 0; draw < 2000; draw += 1) {
      const events = drawEvents();
      const { right, careless } = readEvents(events);
      expect(right).toHaveLength(6);
      expect(new Set(events.flatMap((one) => (one.event === 'connect' ? one.mode : []))).size).toBe(4);
      for (const [reader, answers] of Object.entries(careless)) expect(answers, reader).not.toEqual(right);
      lists.set(right.join(), (lists.get(right.join()) ?? 0) + 1);
    }
    // 2,000 draws give each of the 214 lists about 9 times. No list may come near 1 game in 50.
    expect(lists.size).toBeGreaterThan(195);
    expect(Math.max(...lists.values())).toBeLessThan(40);
  }, 30_000);

  it('says which key the client saw and which one was pinned', async () => {
    expect((await runEvents(byHand[2]!.events)).slice(0, 3).map((one) => one.why)).toEqual([
      'At C1 known_hosts had no entry, and the mode accept-new accepts a new host without a question. The client pinned the host key of the attacker.',
      expect.stringMatching(/^At C2 the client saw the host key of the server, but the host key of the attacker was pinned\. The mode [a-z-]+ refuses a changed key\.$/),
      'At C3 the client saw the host key of the server, but the host key of the attacker was pinned. The mode no warns, goes on with restrictions and keeps the old pin.',
    ]);
    const dns = (await runEvents(byHand[3]!.events)).map((one) => one.why).join(' ');
    expect(dns).toMatch(/the client asked, and the user said no, because the host key of the server did not match the SSHFP record\./);
  });
});
