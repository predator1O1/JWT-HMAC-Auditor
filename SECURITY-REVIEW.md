# Checkpoint Safety Review — v1.4.0-dev3 review candidate

This is a focused safety patch on top of the supplied `v1.4.0-dev3-fixed-review` package. The project version has intentionally not been bumped; this is not a release declaration.

## Changes

- Removed unconditional checkpoint deletion from the CLI `--restart` path.
- Existing checkpoint files are only accepted for `--resume` or `--restart` after validating their structure, tool version, token fingerprint, wordlist fingerprint, algorithm, and candidate index.
- An unrelated or malformed checkpoint destination is rejected and preserved.
- Existing `.tmp` files (including symlinks) are rejected and preserved for inspection.
- Temporary checkpoint creation is exclusive (`open(..., "x")`), preventing truncation of a pre-existing temporary file.
- First-time checkpoint creation uses an atomic no-clobber hard-link operation; subsequent replacement is allowed only after the checkpoint has been validated or created by this scan.
- Completion cleanup removes only the checkpoint file. It no longer blindly removes a `.tmp` path.
- CLI path-collision checks now include the checkpoint `.tmp` path.
- README documents the new behavior.

## Verification performed in the build environment

- `python3 -m unittest discover -s tests -v`: 34 tests passed.
- `python3 -m compileall -q jwt_crack.py tests/test_jwt_crack.py`: passed.
- CLI sentinel test: `--restart` against an unrelated existing file exited with an error and preserved the sentinel contents.
- Normal no-match CLI scan: returned the expected no-match exit code (3) and removed its own completed checkpoint.
- Valid checkpoint `--restart`: began at index 0, completed, and cleaned up its checkpoint.
- Valid checkpoint `--resume`: resumed at the saved index (1), completed, and cleaned up its checkpoint.

## Review note

The patch prevents ordinary accidental clobbering and rejects pre-existing temporary paths. As with most path-based file operations, a hostile concurrent process with write access to the same directory could still race a path between validation and later operations. The tool does not claim protection against a malicious same-user process actively swapping filesystem entries during a scan.

## Next validation

Run the same unit and CLI regression checks in the user's Kali/Docker environment before merging or releasing. No commit or push is included in this package.
