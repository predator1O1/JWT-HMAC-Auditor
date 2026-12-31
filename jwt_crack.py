#!/usr/bin/env python3
"""
JWT-HMAC-Auditor v1.4.0

Dependency-free offline JWT HMAC signature verification tool.
Supports HS256, HS384 and HS512.

Features:
    - JWT supplied directly or loaded from a file
    - Header and payload decoding before signature verification
    - Decoded JWT data explicitly labeled UNVERIFIED
    - Multithreaded candidate verification
    - Progress, speed, ETA, checkpoint and resume support

Platform:
    Cross-platform Python implementation.
    Primary development/testing environment: Kali Linux.

For authorized security assessments only.
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import time
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

VERSION = "1.4.0-dev3"

ALGORITHMS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

DEFAULT_THREADS = 10
DEFAULT_BATCH_SIZE = 1000
DEFAULT_CHECKPOINT = ".jwt_hmac_auditor.checkpoint.json"
DEFAULT_WORDLIST = Path(__file__).resolve().parent / "wordlists" / "jwt-hmac-common.txt"


# JWT INPUT AND PROCESSING

def read_token(token_argument=None, token_file=None):
    """Read one JWT from an argument or a text file."""
    if token_argument is not None:
        token = token_argument.strip()
    elif token_file is not None:
        with open(token_file, "r", encoding="utf-8") as file:
            token = file.read().strip()
    else:
        raise ValueError("A JWT token or token file must be provided.")

    if not token:
        raise ValueError("JWT token is empty.")
    if any(character.isspace() for character in token):
        raise ValueError("JWT input must contain one token without internal whitespace.")
    return token


def decode_b64url(value):
    """Decode Base64URL encoded data."""
    if not isinstance(value, str) or not value:
        raise ValueError("JWT segment is empty.")
    padding = "=" * (-len(value) % 4)
    return base64.b64decode(value + padding, altchars=b"-_", validate=True)


def decode_json_segment(segment):
    """Decode a Base64URL JWT segment containing JSON."""
    return json.loads(decode_b64url(segment))


def decode_payload(payload_segment):
    """Decode payload JSON; this does not verify the JWT signature."""
    try:
        payload = decode_json_segment(payload_segment)
        return json.dumps(payload, indent=4, ensure_ascii=False)
    except (ValueError, TypeError, binascii.Error, UnicodeError):
        return None


def parse_token(token):
    """Parse JWT and detect its supported HMAC algorithm."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT: expected three segments.")

    try:
        header = decode_json_segment(parts[0])
        if not isinstance(header, dict):
            raise ValueError("JWT header must be a JSON object.")

        algorithm = header.get("alg")
        if algorithm not in ALGORITHMS:
            raise ValueError(
                f"Unsupported algorithm: {algorithm!r}. "
                "Supported: HS256, HS384, HS512."
            )

        signature = decode_b64url(parts[2])
        hash_function = ALGORITHMS[algorithm]
        if len(signature) != hash_function().digest_size:
            raise ValueError("JWT signature length does not match algorithm.")

        signing_input = (parts[0] + "." + parts[1]).encode("ascii")
        return algorithm, signing_input, signature, parts[1]

    except (ValueError, binascii.Error, UnicodeError, TypeError) as error:
        raise ValueError(f"JWT parsing failed: {error}") from error


def display_unverified_token_data(token, payload_segment):
    """Display decoded JWT header and payload as unverified data."""
    header_segment = token.split(".")[0]
    print("\n[!] Decoded JWT contents are UNVERIFIED.")
    print("[!] Decoding does not establish signature authenticity.\n")

    try:
        header = decode_json_segment(header_segment)
        print("[+] JWT Header (UNVERIFIED):")
        print(json.dumps(header, indent=4, ensure_ascii=False))
    except (ValueError, TypeError, binascii.Error, UnicodeError) as error:
        print(f"[!] JWT header could not be decoded: {error}")

    payload = decode_payload(payload_segment)
    if payload is not None:
        print("\n[+] JWT Payload (UNVERIFIED):")
        print(payload)
    else:
        print("\n[!] JWT payload is not valid Base64URL-encoded JSON.")
    print()
    return header is not None if 'header' in locals() else False, payload is not None


# SIGNATURE VERIFICATION

def verify_candidate(task):
    """Verify one candidate secret against the JWT signature."""
    signing_input, signature, secret, hash_function = task
    try:
        expected_signature = hmac.new(
            secret.encode("utf-8"), signing_input, hash_function
        ).digest()
        if hmac.compare_digest(expected_signature, signature):
            return secret
    except (ValueError, UnicodeError):
        pass
    return None


# WORDLIST PROCESSING

def get_wordlist_metadata(path):
    """Return the file fingerprint and count of non-empty candidates."""
    digest = hashlib.sha256()
    candidate_count = 0
    with open(path, "rb") as file:
        for line in file:
            digest.update(line)
            if line.strip():
                candidate_count += 1
    return digest.hexdigest(), candidate_count


def iter_wordlist(path):
    """Yield non-empty candidate lines, preserving intentional spaces."""
    with open(path, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            candidate = line.rstrip("\r\n")
            if candidate.strip():
                yield candidate


def list_wordlists():
    """Display bundled wordlists available to the user."""
    print("\nBundled wordlists:")
    print(f"  jwt-hmac-common  ({DEFAULT_WORDLIST})")
    print("  Use -w / --wordlist to provide a custom wordlist.\n")


def get_token_fingerprint(token):
    """Generate a token fingerprint without storing the token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# CHECKPOINT MANAGEMENT

def save_checkpoint(path, data, allow_replace=False):
    """Save a checkpoint atomically without clobbering an existing temp file.

    Existing checkpoint destinations may only be replaced after the caller has
    validated that they belong to this scan. The temporary path is always
    created exclusively so an existing file or symlink is never truncated.
    """
    temporary = path + ".tmp"
    if os.path.lexists(temporary):
        raise ValueError(
            "Checkpoint temporary file already exists; preserve it and inspect "
            "it before retrying."
        )
    if os.path.lexists(path) and not allow_replace:
        raise ValueError(
            "Checkpoint destination already exists and was not validated; "
            "use --resume or --restart with a matching checkpoint."
        )

    created_temporary = False
    try:
        with open(temporary, "x", encoding="utf-8") as file:
            created_temporary = True
            json.dump(data, file, indent=4)
            file.flush()
            os.fsync(file.fileno())
        if allow_replace:
            os.replace(temporary, path)
        else:
            # Atomic no-clobber creation: fail if another file appeared at
            # the destination after the preflight check.
            os.link(temporary, path)
            os.remove(temporary)
        created_temporary = False
    finally:
        if created_temporary and os.path.lexists(temporary):
            os.remove(temporary)


def load_checkpoint(path):
    """Load checkpoint JSON."""
    with open(path, "r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict):
        raise ValueError("Invalid checkpoint structure.")
    return data


def validate_checkpoint(saved, expected, total):
    """Validate checkpoint version, fingerprints and index."""
    required_fields = (
        "version", "token_fingerprint", "wordlist_fingerprint",
        "algorithm", "next_index"
    )
    for field in required_fields:
        if field not in saved:
            raise ValueError(f"Checkpoint missing field: {field}")

    for field in (
        "version", "token_fingerprint", "wordlist_fingerprint", "algorithm"
    ):
        if saved[field] != expected[field]:
            raise ValueError(
                f"Checkpoint mismatch: {field}. Use --restart for a fresh scan."
            )

    index = saved["next_index"]
    if (
        not isinstance(index, int)
        or isinstance(index, bool)
        or not 0 <= index <= total
    ):
        raise ValueError("Invalid checkpoint index.")
    return index


def cleanup_checkpoint(path):
    """Remove a checkpoint already validated or created by this process.

    Temporary files are deliberately not removed here: save_checkpoint owns
    cleanup of the temporary file it creates. A stale .tmp file is preserved
    for inspection rather than being silently deleted.
    """
    if os.path.lexists(path):
        os.remove(path)


def prepare_checkpoint(path, expected, total, resume=False, restart=False):
    """Validate existing checkpoint state before a scan may replace it."""
    temporary = path + ".tmp"
    if os.path.lexists(temporary):
        raise ValueError(
            "Checkpoint temporary file already exists; inspect or move it "
            "before starting the scan. It was not modified."
        )

    exists = os.path.lexists(path)
    if not exists:
        if resume:
            raise ValueError("Checkpoint file not found.")
        return 0, False

    if not (resume or restart):
        raise ValueError(
            "Checkpoint destination already exists. Use --resume to continue "
            "or --restart to validate it and start a fresh scan."
        )

    if os.path.islink(path):
        raise ValueError("Checkpoint path must not be a symbolic link.")

    saved = load_checkpoint(path)
    saved_index = validate_checkpoint(saved, expected, total)
    return (0 if restart else saved_index), True


# DISPLAY AND PROGRESS

def format_time(seconds):
    """Format seconds into HH:MM:SS."""
    seconds = max(0, int(seconds))
    hours, remainder = divmod(seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def show_banner(algorithm, threads, batch_size, total, start_index):
    print("\n" + "=" * 48)
    print(f"          JWT-HMAC-Auditor v{VERSION}")
    print("=" * 48)
    print(f"Algorithm       : {algorithm}")
    print(f"Threads         : {threads}")
    print(f"Batch size      : {batch_size}")
    print(f"Total candidates: {total:,}")
    print(f"Resume index    : {start_index:,}")
    print("Dependencies    : None")
    print("Platform        : Cross-platform Python")
    print("=" * 48 + "\n")


def show_progress(tested, total, speed, elapsed):
    percentage = tested / total * 100 if total else 100
    remaining = max(0, total - tested)
    eta = remaining / speed if speed > 0 else 0
    bar_width = 25
    filled = int(bar_width * percentage / 100)
    bar = "#" * filled + "-" * (bar_width - filled)

    print(
        f"\r[{bar}] {percentage:6.2f}% | "
        f"{tested:,}/{total:,} | {speed:,.0f} candidates/sec | "
        f"ETA {format_time(eta)} | Elapsed {format_time(elapsed)}",
        end="",
        flush=True
    )


def display_result_summary(result, header_decoded, payload_decoded):
    """Display a consistent, evidence-based final assessment summary."""
    print("\n\n" + "=" * 52)
    print("             JWT-HMAC-Auditor | RESULTS")
    print("=" * 52)
    print(f"[+] JWT structure : {'Valid' if result['jwt_parsed'] else 'Invalid'}")
    print(f"[+] Algorithm     : {result['algorithm']}")
    print(f"[+] Header        : {'Decoded' if header_decoded else 'Not decoded'}")
    print(f"[+] Payload       : {'Decoded' if payload_decoded else 'Not decoded'}")


    if result["signature_verified"]:
        print("[+] Signature status: VERIFIED")
        print("[+] Result: MATCH FOUND")
        print(f"[+] Secret: {result['matched_secret']}")
        print("\nNote:")
        print("JWT signature verification succeeded for this candidate.")
    elif result["status"] == "no_match":
        print("[!] Signature status: UNVERIFIED")
        print("[-] Result: No matching secret found.")
        print("\nPossible reasons:")
        print("- Secret is strong or randomly generated.")
        print("- Secret is absent from the selected wordlist.")
        print("- JWT token or signature is invalid.")
        print("\nThis result does not prove that the secret is secure.")
    else:
        print("[!] Signature status: UNVERIFIED")
        print("[!] Result: Scan incomplete; no conclusion can be drawn.")

    print("\nAssessment details:")
    print(f"[*] Candidates tested: {result['candidates_processed']:,}")
    print(f"[*] Wordlist: {result['wordlist']}")
    print(f"[*] Algorithm: {result['algorithm']}")
    print("[*] Claims validation: Not performed")
    print("=" * 52)


def write_json_report(path, result, include_secret=False):
    """Write a privacy-conscious JSON report atomically."""
    report = {
        "schema_version": 1,
        "tool": "JWT-HMAC-Auditor",
        "tool_version": VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": result["status"],
        "signature_verified": result["signature_verified"],
        "algorithm": result["algorithm"],
        "wordlist": result["wordlist"],
        "total_candidates": result["total_candidates"],
        "candidates_processed": result["candidates_processed"],
        "resumed_from": result["resumed_from"],
        "elapsed_seconds": round(result["elapsed_seconds"], 3),
        "average_candidates_per_second": round(result["average_speed"], 2),
    }
    if include_secret and result.get("matched_secret") is not None:
        report["matched_secret"] = result["matched_secret"]

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    created_temporary = False
    try:
        # O_EXCL makes creation fail if the temporary path already exists,
        # including when it is a symlink (also a dangling symlink). Never open
        # a pre-existing path in write mode: that could truncate its target.
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        flags |= getattr(os, "O_BINARY", 0)
        try:
            descriptor = os.open(str(temporary), flags, 0o600)
        except FileExistsError as error:
            raise ValueError(
                "Report temporary file already exists; inspect or move it "
                "before writing the report. It was not modified."
            ) from error
        created_temporary = True

        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as file:
            json.dump(report, file, indent=4, ensure_ascii=False)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        # Reports can contain sensitive assessment data. Restrict access on
        # POSIX systems before the atomic replacement makes the file visible.
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            # Some platforms/filesystems do not implement POSIX mode bits.
            pass
        os.replace(temporary, destination)
        created_temporary = False
    finally:
        # Remove only the temporary file this invocation created. lexists()
        # also detects a dangling symlink if the path was unexpectedly swapped.
        if created_temporary and os.path.lexists(temporary):
            os.unlink(temporary)


# MAIN SCAN ENGINE

def run_scan(args):
    token = read_token(args.token, args.token_file)
    algorithm, signing_input, signature, payload_segment = parse_token(token)

    # Payload display is independent of whether a candidate secret matches.
    header_decoded, payload_decoded = display_unverified_token_data(
        token, payload_segment
    )

    wordlist_hash, total = get_wordlist_metadata(args.wordlist)
    if total == 0:
        raise ValueError("Wordlist contains no usable candidates (empty file or blank lines only).")
    token_hash = get_token_fingerprint(token)
    checkpoint_data = {
        "version": VERSION,
        "token_fingerprint": token_hash,
        "wordlist_fingerprint": wordlist_hash,
        "algorithm": algorithm,
        "next_index": 0
    }

    start_index, checkpoint_owned = prepare_checkpoint(
        args.checkpoint,
        checkpoint_data,
        total,
        resume=args.resume,
        restart=args.restart,
    )

    show_banner(algorithm, args.threads, args.batch_size, total, start_index)

    if start_index == total:
        raise ValueError(
            "Checkpoint indicates all candidates were already processed. "
            "Use --restart for a fresh scan."
        )

    tested = start_index
    batch_start = start_index
    started = time.monotonic()
    found_secret = None
    hash_function = ALGORITHMS[algorithm]

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            candidates = iter_wordlist(args.wordlist)
            for _ in range(start_index):
                next(candidates, None)

            while tested < total:
                batch_start = tested
                batch = []
                batch_limit = min(args.batch_size, total - tested)

                for _ in range(batch_limit):
                    candidate = next(candidates, None)
                    if candidate is None:
                        break
                    batch.append(candidate)

                if not batch:
                    break

                # Interrupted batches are repeated when resumed.
                checkpoint_data["next_index"] = batch_start
                save_checkpoint(
                    args.checkpoint, checkpoint_data,
                    allow_replace=checkpoint_owned,
                )
                checkpoint_owned = True

                tasks = [
                    (signing_input, signature, secret, hash_function)
                    for secret in batch
                ]
                futures = [pool.submit(verify_candidate, task) for task in tasks]

                for future in as_completed(futures):
                    result = future.result()
                    tested += 1
                    elapsed = time.monotonic() - started
                    speed = (
                        (tested - start_index) / elapsed
                        if elapsed > 0 else 0
                    )
                    show_progress(tested, total, speed, elapsed)

                    if result is not None:
                        found_secret = result
                        for pending in futures:
                            pending.cancel()
                        break

                if found_secret is not None:
                    break

                # Commit only after the full batch has completed.
                checkpoint_data["next_index"] = batch_start + len(batch)
                save_checkpoint(
                    args.checkpoint, checkpoint_data,
                    allow_replace=checkpoint_owned,
                )
                checkpoint_owned = True

    except KeyboardInterrupt:
        checkpoint_data["next_index"] = batch_start
        save_checkpoint(
            args.checkpoint, checkpoint_data,
            allow_replace=checkpoint_owned,
        )
        print("\n\n[!] Scan interrupted.")
        print(f"[*] Resume index: {batch_start}")
        print(f"[*] Checkpoint: {args.checkpoint}")
        print("[*] Use --resume to continue.")
        raise

    # Detect a wordlist changed while the scan was running. A changed file
    # invalidates the original count/fingerprint and must not be reported as
    # a complete assessment against the original input.
    final_wordlist_hash, final_total = get_wordlist_metadata(args.wordlist)
    if final_wordlist_hash != wordlist_hash or final_total != total:
        raise ValueError("Wordlist changed during the scan; results are invalid. Run again with an unchanged wordlist.")

    elapsed = time.monotonic() - started
    processed = tested - start_index
    speed = processed / elapsed if elapsed > 0 else 0
    status = "match_found" if found_secret is not None else (
        "no_match" if tested >= total else "incomplete"
    )

    if (found_secret is not None or tested >= total) and checkpoint_owned:
        cleanup_checkpoint(args.checkpoint)

    result = {
        "status": status,
        "jwt_parsed": True,
        "signature_verified": found_secret is not None,
        "algorithm": algorithm,
        "wordlist": Path(args.wordlist).name,
        "total_candidates": total,
        "candidates_processed": processed,
        "resumed_from": start_index,
        "elapsed_seconds": elapsed,
        "average_speed": speed,
        "matched_secret": found_secret,
    }
    display_result_summary(result, header_decoded, payload_decoded)
    print(f"[*] Average speed: {speed:,.0f} candidates/sec | Elapsed: {format_time(elapsed)}")
    if args.output:
        write_json_report(args.output, result, args.include_secret_in_report)
        print(f"[+] JSON report saved: {args.output}")
    return result


# ARGUMENT PARSER

def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            f"JWT-HMAC-Auditor v{VERSION} - "
            "Dependency-free JWT HMAC verification"
        ),
        epilog=(
            "Decoded JWT header and payload are unverified until "
            "signature verification succeeds."
        )
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}"
    )

    token_group = parser.add_mutually_exclusive_group(required=False)
    token_group.add_argument(
        "-t", "--token", help="JWT token supplied directly"
    )
    token_group.add_argument(
        "-T", "--token-file",
        help="Path to a text file containing one JWT token"
    )

    parser.add_argument(
        "-w", "--wordlist", help="Custom candidate wordlist (default: bundled list)"
    )
    parser.add_argument(
        "--list-wordlists", action="store_true",
        help="Show bundled wordlists and exit"
    )
    parser.add_argument(
        "--output", metavar="FILE",
        help="Write a JSON scan report to FILE (does not include the JWT or payload)"
    )
    parser.add_argument(
        "--include-secret-in-report", action="store_true",
        help="Include a matched secret in the JSON report (sensitive; use with care)"
    )
    parser.add_argument(
        "-c", "--threads", type=int, default=DEFAULT_THREADS,
        help=f"Worker threads (default: {DEFAULT_THREADS})"
    )
    parser.add_argument(
        "--batch-size", type=int, default=DEFAULT_BATCH_SIZE,
        help=f"Candidates per batch (default: {DEFAULT_BATCH_SIZE})"
    )
    parser.add_argument(
        "--checkpoint", default=DEFAULT_CHECKPOINT,
        help="Checkpoint file path"
    )
    parser.add_argument(
        "--resume", action="store_true", help="Resume interrupted scan"
    )
    parser.add_argument(
        "--restart", action="store_true", help="Start a fresh scan"
    )
    return parser


# ENTRY POINT

def paths_refer_to_same_file(first, second):
    """Return whether two paths resolve to the same file, including aliases."""
    first_path = os.path.abspath(os.path.realpath(first))
    second_path = os.path.abspath(os.path.realpath(second))
    if os.path.normcase(first_path) == os.path.normcase(second_path):
        return True
    try:
        return os.path.samefile(first, second)
    except (FileNotFoundError, OSError):
        return False


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.list_wordlists:
        list_wordlists()
        return
    if not args.token and not args.token_file:
        parser.error("Provide a JWT using -t/--token or -T/--token-file.")

    if args.wordlist is None:
        args.wordlist = str(DEFAULT_WORDLIST)

    if args.threads < 1:
        parser.error("Threads must be at least 1.")
    if args.batch_size < 1:
        parser.error("Batch size must be at least 1.")
    if args.resume and args.restart:
        parser.error("--resume and --restart cannot be combined.")
    if not os.path.isfile(args.wordlist):
        parser.error("Wordlist file does not exist.")
    protected_paths = [args.wordlist, args.checkpoint, args.checkpoint + ".tmp"]
    if args.token_file:
        protected_paths.append(args.token_file)
    if args.output:
        report_temporary = args.output + ".tmp"
        if any(
            paths_refer_to_same_file(candidate, protected)
            for candidate in (args.output, report_temporary)
            for protected in protected_paths
        ):
            parser.error(
                "Report output and its temporary file must be separate from "
                "token, wordlist and checkpoint files."
            )
    if args.token_file and paths_refer_to_same_file(args.token_file, args.wordlist):
        parser.error("Token file must be separate from wordlist/checkpoint.")
    if args.token_file and any(
        paths_refer_to_same_file(args.token_file, path)
        for path in (args.checkpoint, args.checkpoint + ".tmp")
    ):
        parser.error("Token file must be separate from wordlist/checkpoint files.")
    if any(
        paths_refer_to_same_file(args.wordlist, path)
        for path in (args.checkpoint, args.checkpoint + ".tmp")
    ):
        parser.error("Checkpoint files must be separate from the wordlist.")
    if args.include_secret_in_report and not args.output:
        parser.error("--include-secret-in-report requires --output.")

    if args.token_file:
        if not os.path.isfile(args.token_file):
            parser.error("Token file does not exist.")
        token_path = os.path.abspath(args.token_file)
        if token_path in (
            os.path.abspath(args.wordlist),
            os.path.abspath(args.checkpoint)
        ):
            parser.error("Token file must be separate from wordlist/checkpoint.")

    try:
        result = run_scan(args)
        sys.exit(0 if result["signature_verified"] else 3)
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, OSError, binascii.Error) as error:
        print(f"\n[!] Error: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
