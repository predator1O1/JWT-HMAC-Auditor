# JWT-HMAC-Auditor

A lightweight, dependency-free Python utility for offline auditing of
JWT HMAC signing secrets through dictionary-based candidate
verification.

JWT-HMAC-Auditor supports HS256, HS384, and HS512. It automatically
detects the JWT algorithm, verifies candidate secrets against the
signature, and supports checkpoint/resume for interrupted scans.

## Features

-   Supports HS256, HS384, and HS512.
-   Automatically detects the algorithm from the JWT header.
-   Includes a bundled default candidate wordlist.
-   Allows custom wordlists with `-w` / `--wordlist`.
-   Accepts a JWT directly or from a text file.
-   Decodes the JWT header and payload before signature verification and
    labels both as `UNVERIFIED`.
-   Performs offline candidate-secret verification.
-   Uses Python's standard library; no third-party packages are
    required.
-   Supports multithreaded candidate verification.
-   Displays progress, elapsed time, speed, and estimated remaining
    time.
-   Saves scan checkpoints and supports resuming interrupted scans.
-   Validates checkpoint metadata before resuming.
-   Uses `hmac.compare_digest` for signature comparison.
-   Exports optional JSON assessment reports.
-   Excludes the recovered secret from reports by default.
-   Includes unit tests.

## Requirements

-   Python 3.10 or later recommended.
-   A JWT signed using HS256, HS384, or HS512.
-   Windows, Linux, or macOS.

No third-party Python packages are required.

## Installation

Clone the repository:

``` bash
git clone https://github.com/predator1O1/JWT-HMAC-Auditor.git
cd JWT-HMAC-Auditor
```

### Run on Windows

Use `python`:

``` cmd
python jwt_crack.py --help
```

Alternatively, if the Python Launcher is installed:

``` cmd
py jwt_crack.py --help
```

A convenience launcher is also included:

``` cmd
run.bat --help
```

`run.bat` tries `python` first and then the Windows Python Launcher
(`py`). Python must be installed and available through PATH or the
Python Launcher.

### Run on Linux / Kali Linux

``` bash
python3 jwt_crack.py --help
```

## Usage

### Basic scan using the bundled default wordlist

Windows:

``` cmd
python jwt_crack.py -t "JWT_TOKEN"
```

Linux / Kali:

``` bash
python3 jwt_crack.py -t "JWT_TOKEN"
```

The bundled `jwt-hmac-common` wordlist is selected automatically when
`-w` is omitted.

### Read a JWT from a file

``` bash
python3 jwt_crack.py -T token.txt
```

Windows users can replace `python3` with `python` or use `run.bat`.

### List bundled wordlists

``` bash
python3 jwt_crack.py --list-wordlists
```

### Use a custom wordlist

``` bash
python3 jwt_crack.py -t "JWT_TOKEN" -w custom-wordlist.txt
```

### Specify the number of worker threads

``` bash
python3 jwt_crack.py -t "JWT_TOKEN" -c 10
```

### Save a JSON assessment report

``` bash
python3 jwt_crack.py -T token.txt --output report.json
```

The report contains scan metadata and verification status. It does not
contain the JWT or decoded payload. A matched secret is excluded by
default.

**Security warning:** The default report omits the matched secret. The
`--include-secret-in-report` option writes the matched secret in plaintext
inside the JSON report. Use this option only when there is a clear need and
you can protect the resulting file.

To explicitly include a matched secret in the report:

``` bash
python3 jwt_crack.py -T token.txt --output reports/assessment.json --include-secret-in-report
```

Reports are written with restrictive `0600` permissions on POSIX systems
(owner read/write only). Windows and some filesystems may apply different
permission semantics, so protect report files with the platform's access
controls as well.

Treat any report created with `--include-secret-in-report` as a sensitive
credential-bearing file:

- **Do not commit or upload it** to GitHub, public repositories, source-code
  hosting services, issue trackers, or public/shared folders.
- Store it only in a private location with access controls; restrict who can
  read it and protect backups and transfers.
- Before committing or sharing project files, inspect `git status` and the
  staged changes (`git diff --cached`) to confirm that no assessment reports
  or secrets are included.
- The repository `.gitignore` excludes the conventional `reports/` directory
  and common report filenames, but `.gitignore` is only a safeguard. It does
  not protect files stored elsewhere, files already tracked, or files added
  with `git add -f`.
- If a secret-containing report is accidentally uploaded, remove public
  access immediately and rotate the exposed JWT signing secret. Deleting the
  file or repository commit alone does not make an exposed secret safe.

Prefer the default report mode whenever the plaintext secret is not
specifically required.

### Checkpoint and resume

Specify a checkpoint file:

``` bash
python3 jwt_crack.py -t "JWT_TOKEN" --checkpoint scan.checkpoint.json
```

Resume an interrupted scan:

``` bash
python3 jwt_crack.py -t "JWT_TOKEN" --checkpoint scan.checkpoint.json --resume
```

Restart a scan from the beginning:

``` bash
python3 jwt_crack.py -t "JWT_TOKEN" --checkpoint scan.checkpoint.json --restart
```

For safety, an existing checkpoint must be valid and match the current JWT,
wordlist, algorithm, and tool version before `--restart` can replace it.
An unrelated or malformed file at the checkpoint path is preserved and causes
an error. Existing `.tmp` files are also preserved and must be inspected or
moved before retrying. If a checkpoint already exists, use `--resume` or
`--restart` explicitly; a fresh scan will not silently overwrite it.

Run `python jwt_crack.py --help` on Windows or
`python3 jwt_crack.py --help` on Linux to view all available options.

## Understanding the Results

-   **Match found:** A candidate produced a signature matching the JWT
    signature. The HMAC signature is verified for that candidate.
-   **No matching secret found:** None of the candidates in the selected
    wordlist matched. This does not prove that the secret is strong or
    secure.
-   **UNVERIFIED header/payload:** JWT segments can be decoded without
    verifying the signature. Treat decoded claims as untrusted until
    signature verification succeeds.

The tool does not perform issuer, audience, expiration, or application
authorization-policy validation.

## Exit Codes

| Exit code | Meaning |
| ---: | --- |
| `0` | Signature verified; matching candidate found |
| `1` | Runtime, input, or scanning error |
| `2` | Invalid command-line arguments |
| `3` | Scan completed without a matching candidate |
| `130` | Scan interrupted by the user |

## Testing

Run the unit test suite:

Windows:

``` cmd
python -m unittest discover -s tests -v
```

Linux / Kali:

``` bash
python3 -m unittest discover -s tests -v
```

The test suite covers core HMAC verification, JWT parsing, wordlist
handling, checkpoint validation and file-preservation safeguards, atomic
checkpoint writes, report replacement and permissions, report temporary-file
and symlink preservation, and file-path alias detection. CLI regression checks
should also be performed with synthetic test tokens and fixtures.

## How It Works

1.  Parses the JWT header, payload, and signature.
2.  Identifies the supported HMAC algorithm.
3.  Loads candidates from the bundled default wordlist or a
    user-supplied wordlist.
4.  Calculates an HMAC signature for each candidate.
5.  Compares the calculated signature with the JWT signature.
6.  Reports a matching candidate if one is found.
7.  Saves checkpoint information to support resuming an interrupted
    scan.
8.  Optionally writes a JSON report.

## Important Limitations

-   This is a dictionary-based auditing tool, not a universal JWT secret
    recovery solution.
-   A candidate must be present in the selected wordlist to be
    recovered.
-   Strong, randomly generated secrets are generally impractical to
    recover through dictionary-based candidate verification.
-   A no-match result does not establish that a secret is secure.
-   The tool performs offline signature verification; it does not test
    an application's complete JWT authentication or authorization
    implementation.
-   It does not validate application-level claims such as issuer,
    audience, expiration, or authorization rules.

## Security and Authorized Use

This tool is intended for authorized security testing, controlled lab
environments, and defensive auditing of JWT implementations.

Only use it with tokens and systems for which you have explicit
permission.

The author is not responsible for misuse or unauthorized activity.

## License

This project is licensed under the MIT License. See the `LICENSE` file
for details.

## Contributions

Contributions, bug reports, and suggestions are welcome.
