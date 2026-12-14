#!/usr/bin/env python3
# Copyright (c) 2026 Foley IT. AGPL-3.0, see LICENSE.
"""Tests for entrypoint.py: the Dunree layout is used when it is there, the older one otherwise.
    python3 docker/test_entrypoint.py"""
import importlib.util
import os
import unittest

spec = importlib.util.spec_from_file_location("entrypoint", os.path.join(os.path.dirname(os.path.abspath(__file__)), "entrypoint.py"))
ep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ep)


class Layout(unittest.TestCase):
    def test_dunree_image(self):
        self.assertEqual(ep.base_dir(lambda p: p == "/opt/dunree"), "/opt/dunree")
        self.assertEqual(ep.program(lambda n: "/usr/local/bin/dunree" if n == "dunree" else None), "dunree")

    def test_image_built_from_an_older_dockerfile(self):  # legacy-compat
        self.assertEqual(ep.base_dir(lambda p: False), "/opt/zoraxy")
        self.assertEqual(ep.program(lambda n: None), "zoraxy")


class Pw:
    pw_uid, pw_gid, pw_dir = 10001, 10001, "/opt/dunree"


class RunAs(unittest.TestCase):
    def test_default_drops_to_dunree(self):
        self.assertEqual(ep.run_as({}, 0, lambda n: Pw if n == "dunree" else (_ for _ in ()).throw(KeyError(n))), (10001, 10001, "/opt/dunree"))

    def test_root_is_kept_on_request(self):
        for v in ("root", "0"):
            self.assertIsNone(ep.run_as({"RUN_AS": v}, 0, lambda n: Pw))

    def test_zerotier_keeps_root(self):
        self.assertIsNone(ep.run_as({"ZEROTIER": "true"}, 0, lambda n: Pw))

    def test_already_unprivileged_is_left_alone(self):
        self.assertIsNone(ep.run_as({}, 1000, lambda n: Pw))

    def test_missing_user_stays_root_instead_of_failing(self):
        def nope(n):
            raise KeyError(n)
        self.assertIsNone(ep.run_as({}, 0, nope))


class TakeOver(unittest.TestCase):
    class St:
        def __init__(self, uid, gid):
            self.st_uid, self.st_gid = uid, gid

    def test_owned_folder_is_not_walked(self):
        calls = []
        ep.take_over("/v", 10001, 10001, chown=lambda *a, **k: calls.append(a), walk=lambda p: calls.append("walk") or [], stat=lambda p: self.St(10001, 10001))
        self.assertEqual(calls, [])

    def test_root_folder_is_taken_over_with_its_files(self):
        calls = []
        ep.take_over("/v", 10001, 10001, chown=lambda p, u, g, **k: calls.append(p), walk=lambda p: [("/v", ["conf"], ["sys.db"])], stat=lambda p: self.St(0, 0))
        self.assertEqual(calls, ["/v", "/v/conf", "/v/sys.db"])

    def test_missing_folder_and_failed_chown_do_not_stop_the_start(self):
        def gone(p):
            raise FileNotFoundError(p)
        ep.take_over("/v", 1, 1, stat=gone)
        def denied(*a, **k):
            raise PermissionError("read-only volume")
        ep.take_over("/v", 1, 1, chown=denied, stat=lambda p: self.St(0, 0))


class CrowdSecNotice(unittest.TestCase):
    def test_nothing_without_a_key(self):
        self.assertEqual(ep.crowdsec_notice({}), [])

    def test_lapi_without_key_is_called_out(self):
        self.assertIn("not connected", ep.crowdsec_notice({"DUNREE_CROWDSEC_LAPI": "http://crowdsec:8080"})[0])

    def test_default_is_watching_only_and_the_key_is_never_printed(self):
        out = ep.crowdsec_notice({"DUNREE_CROWDSEC_KEY": "s3cret-key", "DUNREE_CROWDSEC_LAPI": "http://crowdsec:8080"})
        self.assertIn("watching only", out[0])
        self.assertIn("http://crowdsec:8080", out[0])
        self.assertNotIn("s3cret", " ".join(out))

    def test_enforce(self):
        self.assertIn("blocking bad addresses", ep.crowdsec_notice({"DUNREE_CROWDSEC_KEY": "k", "DUNREE_CROWDSEC_MODE": "Enforce"})[0])

    def test_bad_mode_is_called_out(self):
        self.assertIn("not log or enforce", ep.crowdsec_notice({"DUNREE_CROWDSEC_KEY": "k", "DUNREE_CROWDSEC_MODE": "kill"})[0])


if __name__ == "__main__":
    unittest.main()
