# HashGuard — File Integrity Verification & Monitoring

![Python](https://img.shields.io/badge/Python-3.10%2B-black?logo=python&logoColor=white)
![HTML](https://img.shields.io/badge/HTML5-black?logo=html5&logoColor=white)
![CSS](https://img.shields.io/badge/CSS-black?logo=css&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-black?logo=javascript&logoColor=white)

HashGuard is a local file integrity tool for cybersecurity and networking practice. It calculates cryptographic digests, compares files with trusted checksums, and identifies content and presence changes against a SHA-256 folder baseline. It includes a black-and-white web dashboard, a command-line interface and automated tests.

## Features

- SHA-256, SHA-1 and MD5 file hashing in chunks
- Verify a file against an expected hexadecimal digest
- SHA-256 folder snapshot and reusable JSON baseline
- Identify added, modified, deleted and unchanged files by relative path
- Search and filter comparison results
- Download baseline and JSON integrity reports
- Built-in sample file and sample directory comparison
- Local HTTP server with no third-party Python dependencies
- Command-line operations and automated tests

## Getting started (Windows / VS Code)

Python 3.10 or newer is required. A recent desktop browser such as Edge, Brave, Chrome or Firefox is recommended; folder selection depends on browser support.

1. Extract the ZIP archive.
2. Open the extracted **HashGuard** folder in VS Code (the folder containing `main.py`).
3. Open **Terminal > New Terminal**.
4. Run:

```powershell
py main.py
```

Alternatively use `python main.py` if that command is configured. Open the local application at:

```text
http://127.0.0.1:8766
```

Press Ctrl+C in the terminal to stop the server. If port 8766 is occupied, run `py main.py --port 8767` and open the corresponding address.

### Try the hash verifier

Click **Try sample file**. The sample contains exactly three ASCII bytes (`abc`), with no newline. The known reference SHA-256 digest is prefilled; click **Verify integrity** to demonstrate a match.

| Algorithm | Expected digest |
| --- | --- |
| SHA-256 | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| SHA-1 | `a9993e364706816aba3e25717850c26c9cd0d89d` |
| MD5 | `900150983cd24fb0d6963f7d28e17f72` |

To demonstrate a mismatch, change one hexadecimal character of the SHA-256 reference and verify again.

### Try the integrity monitor

Choose **Integrity monitor** and click **Try sample comparison**. The application hashes the generated sample files and compares their snapshots. The expected output is one added, one modified, one deleted, and one unchanged file.

For a real folder, select the original folder, create a baseline, and download it. Keep the baseline outside the monitored directory. After making changes to that directory, load the trusted baseline if necessary, select the current folder and compare. Export the report to retain the evidence.

## Command-line mode

```powershell
py main.py hash samples/sample.txt
py main.py hash samples/sample.txt --expected ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
py main.py baseline samples baseline.json
py main.py compare baseline.json samples --output report.json
```

CLI output files are created only if they do not already exist. Keep baseline and report files outside the monitored folder. The hash command returns exit code 1 for a mismatch, and compare returns 1 for differences; invalid arguments and errors return 2.

## Automated tests

```powershell
py -m unittest discover -s tests -v
```

The test suite covers known digests, empty files, verification errors, manifest validation, comparisons, CLI-style filesystem snapshots and local HTTP endpoints.

## Project structure

```text
HashGuard/
├── main.py             Local HTTP server and CLI
├── hashguard.py        Hashing and integrity engine
├── static/
│   ├── index.html      Dashboard
│   ├── style.css       Responsive grayscale theme
│   └── app.js          Browser interactions
├── tests/              Automated tests
├── samples/            Sample file with known digests
├── screenshots/        Project screenshot instructions
├── README.md
└── .gitignore
```

## Security and limitations

- HashGuard binds to loopback (127.0.0.1), restricts application requests to its local origin and does not write uploaded file bytes to disk.
- File hashes are fingerprints, not encryption. A matching digest verifies consistency with a **trusted** reference; it does not prove a file is safe, authentic or malware-free.
- SHA-256 is the baseline algorithm. MD5 and SHA-1 are included for legacy comparison only because of known collision weaknesses.
- A baseline is not signed or tamper-proof. Store it securely outside the monitored directory. The application does not authenticate the baseline's origin.
- This is on-demand snapshot comparison, not continuous background monitoring. It identifies content and presence changes, not metadata-only changes, empty folders, or malware.
- Limits: 128 MiB per file, 1,000 files per snapshot, 4 MiB per imported baseline. Files must remain stable during scanning; stop other processes that modify them. Browser folder selection may omit files/directories the browser cannot access; the CLI rejects symbolic links rather than following them.
- Baselines and reports include file names, sizes and digests. Do not upload sensitive reports to a public GitHub repository.
- A completely empty folder can be compared using the CLI; browser folder pickers generally cannot expose empty folders.
- Browser state is temporary until a baseline or report is downloaded.

## Portfolio

This project demonstrates cryptographic hashing, file integrity monitoring, Python programming, defensive security, input validation, client/server development, unit testing and technical documentation.

Take your own application screenshots using the sample workflows and add them to the screenshots directory. To showcase the main screenshot, insert this line into the README after you have saved the file:

```markdown
![HashGuard dashboard](screenshots/hashguard-preview.png)
```

