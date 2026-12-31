
import base64
import hashlib
import hmac
import json
import sys
import unittest
import os
import tempfile
from unittest import mock

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import jwt_crack


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def create_test_jwt(algorithm, secret):
    """Generate a JWT using a known HMAC secret."""

    header = {
        "alg": algorithm,
        "typ": "JWT"
    }

    payload = {
        "sub": "auditor-test-user",
        "role": "tester",
        "purpose": "automated regression testing"
    }

    header_part = b64url(
        json.dumps(header, separators=(",", ":")).encode()
    )

    payload_part = b64url(
        json.dumps(payload, separators=(",", ":")).encode()
    )

    signing_input = f"{header_part}.{payload_part}"

    signature = hmac.new(
        secret.encode(),
        signing_input.encode(),
        getattr(hashlib, algorithm.lower().replace("hs", "sha"))
    ).digest()

    return f"{signing_input}.{b64url(signature)}"


class TestJWTAlgorithms(unittest.TestCase):

    def test_hs256(self):
        self.verify_algorithm("HS256")

    def test_hs384(self):
        self.verify_algorithm("HS384")

    def test_hs512(self):
        self.verify_algorithm("HS512")

    def verify_algorithm(self, algorithm):

        secret = f"test-secret-{algorithm}"

        token = create_test_jwt(algorithm, secret)

        detected, signing_input, signature, payload = (
            jwt_crack.parse_token(token)
        )

        self.assertEqual(detected, algorithm)

        result = jwt_crack.verify_candidate((
            signing_input,
            signature,
            secret,
            jwt_crack.ALGORITHMS[algorithm]
        ))

        self.assertEqual(result, secret)


class TestJWTValidation(unittest.TestCase):

    def test_wrong_secret(self):

        token = create_test_jwt("HS256", "correct-secret")

        algorithm, signing_input, signature, _ = (
            jwt_crack.parse_token(token)
        )

        result = jwt_crack.verify_candidate((
            signing_input,
            signature,
            "wrong-secret",
            jwt_crack.ALGORITHMS[algorithm]
        ))

        self.assertIsNone(result)

    def test_invalid_jwt_format(self):

        with self.assertRaises(ValueError):
            jwt_crack.parse_token("invalid.jwt")

    def test_unsupported_algorithm(self):

        header = b64url(
            json.dumps({"alg": "RS256"}).encode()
        )

        token = f"{header}.e30.AAAA"

        with self.assertRaises(ValueError):
            jwt_crack.parse_token(token)

    def test_invalid_signature_length(self):

        token = create_test_jwt("HS256", "test-secret")

        parts = token.split(".")

        invalid_token = f"{parts[0]}.{parts[1]}.{b64url(b'bad')}"

        with self.assertRaises(ValueError):
            jwt_crack.parse_token(invalid_token)

    def test_payload_decoding(self):

        token = create_test_jwt("HS256", "test-secret")

        _, _, _, payload_segment = jwt_crack.parse_token(token)

        payload = json.loads(
            jwt_crack.decode_payload(payload_segment)
        )

        self.assertEqual(payload["sub"], "auditor-test-user")
        self.assertEqual(payload["role"], "tester")


class TestCheckpointValidation(unittest.TestCase):

    def setUp(self):

        self.expected = {
            "version": jwt_crack.VERSION,
            "token_fingerprint": "test-token-fingerprint",
            "wordlist_fingerprint": "test-wordlist-fingerprint",
            "algorithm": "HS256"
        }

        self.saved = {
            **self.expected,
            "next_index": 100
        }

    def test_valid_checkpoint(self):

        result = jwt_crack.validate_checkpoint(
            self.saved,
            self.expected,
            1000
        )

        self.assertEqual(result, 100)

    def test_prepare_checkpoint_rejects_unrelated_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "sentinel.json"
            original = "DO NOT DELETE - SENTINEL TEST\n"
            checkpoint.write_text(original, encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "already exists"):
                jwt_crack.prepare_checkpoint(
                    str(checkpoint), self.expected, 1000
                )

            self.assertEqual(checkpoint.read_text(encoding="utf-8"), original)

    def test_prepare_checkpoint_rejects_malformed_file_on_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "sentinel.json"
            original = "{ malformed json"
            checkpoint.write_text(original, encoding="utf-8")

            with self.assertRaises(json.JSONDecodeError):
                jwt_crack.prepare_checkpoint(
                    str(checkpoint), self.expected, 1000, restart=True
                )

            self.assertEqual(checkpoint.read_text(encoding="utf-8"), original)

    def test_prepare_checkpoint_restart_validates_and_resets_index(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            checkpoint.write_text(json.dumps(self.saved), encoding="utf-8")

            start, owned = jwt_crack.prepare_checkpoint(
                str(checkpoint), self.expected, 1000, restart=True
            )

            self.assertEqual(start, 0)
            self.assertTrue(owned)
            self.assertTrue(checkpoint.exists())

    def test_prepare_checkpoint_resume_uses_saved_index(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            checkpoint.write_text(json.dumps(self.saved), encoding="utf-8")

            start, owned = jwt_crack.prepare_checkpoint(
                str(checkpoint), self.expected, 1000, resume=True
            )

            self.assertEqual(start, 100)
            self.assertTrue(owned)

    def test_prepare_checkpoint_preserves_existing_temporary_sentinel(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            temporary = Path(str(checkpoint) + ".tmp")
            original = "DO NOT DELETE TEMPORARY FILE\n"
            temporary.write_text(original, encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "temporary file already exists"):
                jwt_crack.prepare_checkpoint(
                    str(checkpoint), self.expected, 1000, restart=True
                )

            self.assertEqual(temporary.read_text(encoding="utf-8"), original)

    def test_prepare_checkpoint_rejects_checkpoint_symlink(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.json"
            link = Path(directory) / "scan.json"
            target.write_text(json.dumps(self.saved), encoding="utf-8")
            try:
                link.symlink_to(target)
            except OSError as error:
                self.skipTest(f"symlink creation unavailable: {error}")

            with self.assertRaisesRegex(ValueError, "symbolic link"):
                jwt_crack.prepare_checkpoint(
                    str(link), self.expected, 1000, restart=True
                )

            self.assertTrue(link.is_symlink())
            self.assertTrue(target.exists())

    def test_token_fingerprint_mismatch(self):

        saved = self.saved.copy()
        saved["token_fingerprint"] = "different-token"

        with self.assertRaises(ValueError):
            jwt_crack.validate_checkpoint(
                saved, self.expected, 1000
            )

    def test_wordlist_fingerprint_mismatch(self):

        saved = self.saved.copy()
        saved["wordlist_fingerprint"] = "different-wordlist"

        with self.assertRaises(ValueError):
            jwt_crack.validate_checkpoint(
                saved, self.expected, 1000
            )

    def test_version_mismatch(self):

        saved = self.saved.copy()
        saved["version"] = "0.1"

        with self.assertRaises(ValueError):
            jwt_crack.validate_checkpoint(
                saved, self.expected, 1000
            )

    def test_invalid_checkpoint_index(self):

        saved = self.saved.copy()
        saved["next_index"] = 2000

        with self.assertRaises(ValueError):
            jwt_crack.validate_checkpoint(
                saved, self.expected, 1000
            )

    def test_missing_checkpoint_field(self):

        saved = self.saved.copy()
        del saved["algorithm"]

        with self.assertRaises(ValueError):
            jwt_crack.validate_checkpoint(
                saved, self.expected, 1000
            )


class TestWordlistUsability(unittest.TestCase):

    def test_bundled_wordlist_exists(self):
        self.assertTrue(jwt_crack.DEFAULT_WORDLIST.is_file())

    def test_wordlist_metadata_ignores_blank_lines(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidates.txt"
            path.write_text("alpha\n\n  \nbeta\n", encoding="utf-8")
            fingerprint, count = jwt_crack.get_wordlist_metadata(str(path))
            self.assertEqual(count, 2)
            self.assertEqual(len(fingerprint), 64)

    def test_wordlist_iterator_ignores_blank_lines(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidates.txt"
            path.write_text("alpha\n\nbeta\n", encoding="utf-8")
            self.assertEqual(list(jwt_crack.iter_wordlist(str(path))), ["alpha", "beta"])

    def test_empty_wordlist_has_zero_candidates(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.txt"
            path.write_text("\n  \n", encoding="utf-8")
            _, count = jwt_crack.get_wordlist_metadata(str(path))
            self.assertEqual(count, 0)



class TestFileSafety(unittest.TestCase):

    def test_checkpoint_temporary_file_removed_after_replace_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            with mock.patch.object(jwt_crack.os, "link", side_effect=OSError("link failed")):
                with self.assertRaises(OSError):
                    jwt_crack.save_checkpoint(str(checkpoint), {"next_index": 1})
            self.assertFalse(Path(str(checkpoint) + ".tmp").exists())

    def test_checkpoint_saved_without_temporary_file(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            jwt_crack.save_checkpoint(str(checkpoint), {"next_index": 7})
            self.assertEqual(json.loads(checkpoint.read_text()), {"next_index": 7})
            self.assertFalse(Path(str(checkpoint) + ".tmp").exists())

    def test_report_overwrites_existing_file_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text("old content", encoding="utf-8")
            result = {
                "status": "no_match", "signature_verified": False,
                "algorithm": "HS256", "wordlist": "test.txt",
                "total_candidates": 2, "candidates_processed": 2,
                "resumed_from": 0, "elapsed_seconds": 0.1,
                "average_speed": 20.0, "matched_secret": None,
            }
            jwt_crack.write_json_report(str(report), result)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "no_match")
            self.assertFalse(Path(str(report) + ".tmp").exists())
            if os.name == "posix":
                self.assertEqual(report.stat().st_mode & 0o777, 0o600)

    def test_report_preserves_preexisting_temporary_file(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            temporary = Path(str(report) + ".tmp")
            original = "DO NOT MODIFY REPORT TEMPORARY FILE\n"
            temporary.write_text(original, encoding="utf-8")
            result = {
                "status": "no_match", "signature_verified": False,
                "algorithm": "HS256", "wordlist": "test.txt",
                "total_candidates": 2, "candidates_processed": 2,
                "resumed_from": 0, "elapsed_seconds": 0.1,
                "average_speed": 20.0, "matched_secret": None,
            }

            with self.assertRaisesRegex(ValueError, "temporary file already exists"):
                jwt_crack.write_json_report(str(report), result)

            self.assertEqual(temporary.read_text(encoding="utf-8"), original)
            self.assertFalse(report.exists())

    def test_report_preserves_preexisting_temporary_symlink(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            temporary = Path(str(report) + ".tmp")
            target = Path(directory) / "important.txt"
            original = "PROTECTED REPORT TARGET\n"
            target.write_text(original, encoding="utf-8")
            try:
                temporary.symlink_to(target)
            except OSError as error:
                self.skipTest(f"symlink creation unavailable: {error}")
            result = {
                "status": "no_match", "signature_verified": False,
                "algorithm": "HS256", "wordlist": "test.txt",
                "total_candidates": 2, "candidates_processed": 2,
                "resumed_from": 0, "elapsed_seconds": 0.1,
                "average_speed": 20.0, "matched_secret": None,
            }

            with self.assertRaisesRegex(ValueError, "temporary file already exists"):
                jwt_crack.write_json_report(str(report), result)

            self.assertTrue(temporary.is_symlink())
            self.assertEqual(target.read_text(encoding="utf-8"), original)
            self.assertFalse(report.exists())

    def test_save_checkpoint_preserves_preexisting_temporary_file(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            temporary = Path(str(checkpoint) + ".tmp")
            original = "DO NOT DELETE TEMPORARY FILE\n"
            temporary.write_text(original, encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "temporary file already exists"):
                jwt_crack.save_checkpoint(str(checkpoint), {"next_index": 1})

            self.assertEqual(temporary.read_text(encoding="utf-8"), original)
            self.assertFalse(checkpoint.exists())

    def test_save_checkpoint_preserves_preexisting_temporary_symlink(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            target = Path(directory) / "important.txt"
            temporary = Path(str(checkpoint) + ".tmp")
            original = "PROTECTED TARGET\n"
            target.write_text(original, encoding="utf-8")
            try:
                temporary.symlink_to(target)
            except OSError as error:
                self.skipTest(f"symlink creation unavailable: {error}")

            with self.assertRaisesRegex(ValueError, "temporary file already exists"):
                jwt_crack.save_checkpoint(str(checkpoint), {"next_index": 1})

            self.assertTrue(temporary.is_symlink())
            self.assertEqual(target.read_text(encoding="utf-8"), original)

    def test_save_checkpoint_does_not_overwrite_unvalidated_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            original = "UNRELATED CONTENT\n"
            checkpoint.write_text(original, encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "was not validated"):
                jwt_crack.save_checkpoint(str(checkpoint), {"next_index": 1})

            self.assertEqual(checkpoint.read_text(encoding="utf-8"), original)

    def test_save_checkpoint_replaces_validated_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            checkpoint.write_text(json.dumps({"next_index": 1}), encoding="utf-8")

            jwt_crack.save_checkpoint(
                str(checkpoint), {"next_index": 2}, allow_replace=True
            )

            self.assertEqual(json.loads(checkpoint.read_text()), {"next_index": 2})
            self.assertFalse(Path(str(checkpoint) + ".tmp").exists())

    def test_cleanup_checkpoint_does_not_delete_temporary_sentinel(self):
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "scan.json"
            temporary = Path(str(checkpoint) + ".tmp")
            checkpoint.write_text("{}", encoding="utf-8")
            original = "PRESERVE ME\n"
            temporary.write_text(original, encoding="utf-8")

            jwt_crack.cleanup_checkpoint(str(checkpoint))

            self.assertFalse(checkpoint.exists())
            self.assertEqual(temporary.read_text(encoding="utf-8"), original)

    def test_same_file_detection_handles_relative_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "input.txt"
            target.write_text("data", encoding="utf-8")
            alias = target.parent / "subdir" / ".." / "input.txt"
            self.assertTrue(jwt_crack.paths_refer_to_same_file(str(target), str(alias)))

    def test_same_file_detection_handles_symlink(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "input.txt"
            link = Path(directory) / "alias.txt"
            target.write_text("data", encoding="utf-8")
            try:
                link.symlink_to(target)
            except OSError as error:
                self.skipTest(f"symlink creation unavailable: {error}")
            self.assertTrue(jwt_crack.paths_refer_to_same_file(str(target), str(link)))


if __name__ == "__main__":
    unittest.main(verbosity=2)

