# HashGuard — File Integrity Verification & Monitoring Tool

![Python](https://img.shields.io/badge/Python-3.10%2B-black?logo=python&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-black?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-black?logo=css&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-black?logo=javascript&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Cross--Platform-black)

## Project Overview

HashGuard is a local file integrity verification and monitoring tool built using Python, HTML, CSS, and JavaScript.

The application uses cryptographic hashing to verify file integrity, detect changes, and compare directory snapshots against trusted SHA-256 baselines through a modern black-and-white dark interface.

This project demonstrates practical defensive cybersecurity concepts, including file integrity monitoring, checksum verification, cryptographic hashing, and automated software testing.

## Application Preview

![HashGuard Dashboard](screenshots/hashguard-dashboard.png)

## Features

- SHA-256, SHA-1, and MD5 hash generation
- Cryptographic checksum verification
- File integrity validation
- SHA-256 directory snapshots
- Baseline creation and import
- Detection of added files
- Detection of modified files
- Detection of deleted files
- Identification of unchanged files
- Searchable and filterable integrity reports
- Exportable JSON baselines and reports
- Command-line interface
- Built-in demonstration files
- Automated unit testing
- Responsive black-and-white dark interface
- Local processing without external APIs

## Technologies Used

| Technology | Purpose |
| --- | --- |
| Python | Backend and file integrity engine |
| HTML5 | Application structure |
| CSS3 | Responsive dark interface |
| JavaScript | Interactive functionality |
| Python hashlib | Cryptographic hashing |
| JSON | Baseline and report storage |
| HTTP Server | Local application hosting |
| Unittest | Automated software testing |
| VS Code | Development environment |
| Git and GitHub | Version control and documentation |

## Installation and Setup

### Requirements

- Python 3.10 or newer
- Visual Studio Code
- Modern web browser

No additional Python packages are required.

### Clone the Repository

```powershell
git clone https://github.com/subhantariq7890/HashGuard.git
cd HashGuard
```

Alternatively, download and extract the ZIP file.

### Run the Application

Open the project folder containing `main.py` in VS Code.

Open a new terminal and execute:

```powershell
py main.py
```

Alternatively:

```powershell
python main.py
```

Manually enter the following address in your browser:

```text
http://127.0.0.1:8766/
```

Press `Ctrl+C` in the terminal to stop the application.

If port 8766 is occupied:

```powershell
py main.py --port 8767
```

## Cryptographic Hash Calculation

HashGuard generates three cryptographic digests from the exact bytes of a selected file.

![Hash Calculation](screenshots/hashguard-hash-calculation.png)

### Supported Algorithms

| Algorithm | Digest Length | Usage |
| --- | --- | --- |
| SHA-256 | 256 bits | Recommended integrity verification |
| SHA-1 | 160 bits | Legacy checksum comparison |
| MD5 | 128 bits | Legacy checksum comparison |

SHA-256 is the primary algorithm used for file integrity monitoring.

MD5 and SHA-1 are included for legacy comparison because they have known collision weaknesses.

## Successful Integrity Verification

The application compares the calculated file hash against an expected trusted hash.

![Successful Verification](screenshots/hashguard-successful-verification.png)

### Demonstration Input

```text
Filename: sample.txt
Content: abc
File size: 3 bytes
```

### Expected Hashes

| Algorithm | Hash |
| --- | --- |
| SHA-256 | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| SHA-1 | `a9993e364706816aba3e25717850c26c9cd0d89d` |
| MD5 | `900150983cd24fb0d6963f7d28e17f72` |

Select **Try sample file**, followed by **Verify integrity**, to reproduce the successful verification.

## Hash Mismatch Detection

HashGuard identifies differences between calculated and expected cryptographic hashes.

![Hash Mismatch Detection](screenshots/hashguard-mismatch.png)

A mismatch indicates that the selected file does not match the supplied reference digest.

This may indicate:

- File modification
- File corruption
- Incorrect reference checksum
- Unauthorized changes
- Incomplete or altered downloads

A mismatch alone does not establish malicious activity.

## File Integrity Monitoring

HashGuard compares directory snapshots against a previously generated SHA-256 baseline.

![Integrity Monitor](screenshots/hashguard-integrity-monitor.png)

### Demonstration Results

| File | Status |
| --- | --- |
| config/settings.ini | Modified |
| docs/readme.txt | Unchanged |
| logs/current.log | Added |
| logs/previous.log | Deleted |

### Summary

| Classification | Count |
| --- | ---: |
| Added | 1 |
| Modified | 1 |
| Deleted | 1 |
| Unchanged | 1 |
| Total Differences | 3 |

### Monitoring Workflow

1. Select the original directory.
2. Generate a SHA-256 baseline.
3. Download and securely store the baseline outside the monitored directory.
4. Make or observe changes to the directory.
5. Select the current directory.
6. Compare the current snapshot against the trusted baseline.
7. Review the detected changes.
8. Export the integrity report.

## Command-Line Interface

HashGuard supports terminal-based operations without opening the graphical interface.

### Generate File Hashes

```powershell
py main.py hash samples/sample.txt
```

### Verify SHA-256 Integrity

```powershell
py main.py hash samples/sample.txt --expected ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

### Create a Directory Baseline

```powershell
py main.py baseline samples baseline.json
```

### Compare Against a Baseline

```powershell
py main.py compare baseline.json samples --output report.json
```

Output files are created only if they do not already exist.

## Automated Testing

HashGuard includes 22 automated tests covering the hashing engine, integrity monitoring, input validation, and local HTTP server functionality.

![Automated Unit Testing](screenshots/hashguard-unit-tests.png)

### Run Tests

```powershell
py -m unittest discover -s tests -v
```

### Windows Test Results

| Result | Count |
| --- | ---: |
| Total Tests | 22 |
| Passed | 21 |
| Skipped | 1 |
| Failed | 0 |

The symbolic link test was skipped because symbolic links were unavailable in the Windows testing environment.

### Test Coverage

- SHA-256, SHA-1, and MD5 calculations
- Empty file handling
- Known digest verification
- Successful and failed digest comparisons
- Invalid input validation
- File size limitations
- Directory snapshot creation
- Baseline validation
- Added, modified, and deleted file detection
- Symbolic link handling
- Invalid JSON handling
- Local HTTP API functionality
- Path traversal protection
- Origin and host restrictions
- Static file delivery

## Project Structure

```text
HashGuard/
├── main.py
├── hashguard.py
├── static/
│   ├── index.html
│   ├── style.css
│   └── app.js
├── tests/
│   ├── test_hashguard.py
│   └── test_server.py
├── samples/
│   └── sample.txt
├── screenshots/
│   ├── hashguard-dashboard.png
│   ├── hashguard-hash-calculation.png
│   ├── hashguard-successful-verification.png
│   ├── hashguard-integrity-monitor.png
│   ├── hashguard-mismatch.png
│   └── hashguard-unit-tests.png
├── README.md
└── .gitignore
```

## Security and Privacy

HashGuard is designed as a local defensive cybersecurity application.

- The application runs on the loopback address, `127.0.0.1`.
- File processing takes place locally.
- Uploaded file contents are not stored by the server.
- No external APIs are required.
- Directory baselines use SHA-256.
- Local HTTP requests include origin and host validation.
- Static file access is restricted to predefined application resources.

## Application Limitations

- Maximum file size: 128 MiB
- Maximum files per snapshot: 1,000
- Maximum imported baseline size: 4 MiB
- Baselines are not digitally signed or tamper-proof.
- Monitoring uses on-demand snapshots rather than continuous background monitoring.
- Metadata-only changes and empty directories are not monitored.
- Browser folder access depends on browser permissions and support.
- A matching hash does not prove that a file is authentic or malware-free.
- Baselines and reports may contain sensitive file names and hashes.

## Cybersecurity Applications

HashGuard demonstrates concepts relevant to:

- File Integrity Monitoring (FIM)
- Security Operations Centers (SOC)
- Digital forensics
- Incident investigation
- Software download verification
- Configuration change detection
- Endpoint security
- Data integrity validation

## Skills Demonstrated

- Cybersecurity
- Cryptographic Hashing
- SHA-256
- File Integrity Monitoring
- Python Programming
- Defensive Security
- Input Validation
- API Development
- Frontend Development
- Backend Development
- Automated Software Testing
- Technical Documentation
- Git and GitHub

## Future Improvements

- Real-time file integrity monitoring
- Scheduled directory scans
- Digitally signed baselines
- CSV and PDF report exports
- Historical integrity reports
- Security alert notifications
- Email notifications
- File change visualization
- Additional cryptographic hash algorithms

## Related Projects

[SubnetIQ — IPv4 Subnet Calculator](https://github.com/subhantariq7890/SubnetIQ)

## Author

**Subhan Tariq**

Computer Systems Technology  
Concentration: Networking and Security  
New York City College of Technology — CUNY

Interests: Cybersecurity, Network Engineering, Information Technology, and Software Development.

**GitHub:** [subhantariq7890](https://github.com/subhantariq7890)