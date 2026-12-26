"""An ended ACS session stays ended across Guardian URLs (issue #877).

A resumed host session after a Guardian restart onto a new URL must open a new ACS session, as it does on the
same URL, instead of reusing the id of the session that ended.
"""
from __future__ import annotations
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock
from acs.client import _handshake
from acs.client import current_session_id, mark_session_ended


URL_A = "http://127.0.0.1:8100"
URL_B = "http://127.0.0.1:8200"


class EndedSessionAcrossUrls(unittest.TestCase):

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patch = mock.patch.object(_handshake, "_HANDSHAKE_CACHE_DIR", Path(tmp.name))
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_session_keeps_its_id_until_it_ends(self) -> None:
        self.assertEqual(current_session_id("host-1", URL_A), "host-1")
        self.assertEqual(current_session_id("host-1", URL_B), "host-1")

    def test_a_resume_on_the_same_url_opens_a_new_session(self) -> None:
        self.assertTrue(mark_session_ended("host-1", URL_A))
        self.assertNotEqual(current_session_id("host-1", URL_A), "host-1")

    def test_a_resume_on_a_different_url_opens_a_new_session(self) -> None:
        self.assertTrue(mark_session_ended("host-1", URL_A))
        resumed = current_session_id("host-1", URL_B)
        self.assertNotEqual(resumed, "host-1")
        self.assertEqual(resumed, current_session_id("host-1", URL_A))

    def test_each_end_moves_to_a_new_id_on_any_url(self) -> None:
        first = current_session_id("host-1", URL_A)
        mark_session_ended(first, URL_A)
        second = current_session_id("host-1", URL_B)
        mark_session_ended(second, URL_B)
        third = current_session_id("host-1", URL_A)
        self.assertEqual(len({first, second, third}), 3)

    def test_a_marker_written_under_the_old_key_still_counts_on_its_own_url(self) -> None:
        Path(f"{_handshake._handshake_cache_path('host-1', URL_A)}.ended").touch()
        self.assertNotEqual(current_session_id("host-1", URL_A), "host-1")

    def test_a_marker_written_under_the_old_key_is_not_found_from_another_url(self) -> None:
        # The old file name hashes the URL, so a session that ended before the upgrade and first resumes on another URL
        # continues once under the ended id. Its next end writes the new marker, and every later resume gets a new id.
        Path(f"{_handshake._handshake_cache_path('host-1', URL_A)}.ended").touch()
        self.assertEqual(current_session_id("host-1", URL_B), "host-1")
        self.assertTrue(mark_session_ended("host-1", URL_B))
        self.assertNotEqual(current_session_id("host-1", URL_A), "host-1")
        self.assertNotEqual(current_session_id("host-1", URL_B), "host-1")

    def test_old_markers_are_found_from_another_url_once_for_each_generation_that_ended_under_them(self) -> None:
        first = "host-3"
        second = str(uuid.uuid5(uuid.NAMESPACE_URL, "acs-session:host-3:1"))
        for ended in (first, second):
            Path(f"{_handshake._handshake_cache_path(ended, URL_A)}.ended").touch()
        for expected in (first, second):
            self.assertEqual(current_session_id("host-3", URL_B), expected)
            self.assertTrue(mark_session_ended(expected, URL_B))
        self.assertNotIn(current_session_id("host-3", URL_B), (first, second))

    def test_another_host_session_is_not_affected(self) -> None:
        mark_session_ended("host-1", URL_A)
        self.assertEqual(current_session_id("host-2", URL_B), "host-2")


if __name__ == "__main__":
    unittest.main()
