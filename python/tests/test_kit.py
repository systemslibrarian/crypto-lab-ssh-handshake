"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "histories.json").read_text(encoding="utf-8"))["cases"]


class SshHandshakeTests(FrameChecks, unittest.TestCase):
    EXERCISE = "what-does-the-client-do"
    SOLUTION = STARTER = "what_does_the_client_do.py"
    # This program believes that the pinned key always belongs to the real server.
    CONTROL = ("pinned = shown", "pinned = server_key")
    WRONG_ITEMS = (True, 1, None, "accepted", "Connected", ["connected"])

    def wrong(self, answer):
        return "connected" if answer != "connected" else "refused"

    def test_histories_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.run_laptop(one["events"])], one["answers"])
                self.assertEqual(oracle.follow(one["events"]), one["answers"])
                game = oracle.create_game(self.EXERCISE, one["events"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["answers"])

    def test_a_program_that_never_looks_at_the_pin_never_wins(self):
        # Every connection is judged as if known_hosts always held the current key of the server.
        careless = self.program("elif pinned is None:", "elif (pinned := server_key) is None:")
        self.assertFalse(any(run_game.play(careless, self.EXERCISE).won for _ in range(20)))

    def test_every_history_makes_sense_and_no_list_of_answers_is_common(self):
        lists = Counter()
        for _ in range(3000):
            events = oracle.draw_scenario()
            connects = [one for one in events if one["event"] == "connect"]
            self.assertEqual([one["connection"] for one in connects], ["C1", "C2", "C3", "C4", "C5", "C6"])
            self.assertEqual({one["mode"] for one in connects}, set(oracle.MODES))
            self.assertLessEqual({one["network"] for one in connects}, set(oracle.NETWORKS))
            self.assertEqual(events[-1]["event"], "connect")
            answers = oracle.follow(events)
            self.assertNotIn(answers, (oracle.follow(events, mitm_is_never_pinned=True), oracle.network_only(events)))
            lists[tuple(answers)] += 1
        # 214 lists are possible. The most common one was seen in fewer than 1 game in 100.
        self.assertGreater(len(lists), 195)
        self.assertLess(max(lists.values()), 60)

    def test_a_signature_verifies_only_for_its_key_and_its_handshake(self):
        (private, public), (_, other) = oracle.new_key(), oracle.new_key()
        signature = oracle.sign(private, b"handshake")
        self.assertTrue(oracle.verify(public, b"handshake", signature))
        self.assertFalse(oracle.verify(other, b"handshake", signature))
        self.assertFalse(oracle.verify(public, b"Handshake", signature))
        self.assertFalse(oracle.verify(public, b"handshake", (signature[0], signature[1] + 1)))


if __name__ == "__main__":
    unittest.main()
