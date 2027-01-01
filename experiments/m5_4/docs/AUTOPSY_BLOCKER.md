# Autopsy Installation Blocker — M5-4 (§16.4)

## Requirement

PROJECT.md §16.4 calls for a PhotoRec vs Autopsy comparison on the same C2
image. Autopsy is required for a complete comparison.

## Installation Attempts (exhaustive, in order attempted)

### 1. Homebrew

**Result**: Homebrew is not installed. The `brew` command is not on PATH, and
no Homebrew prefix exists at `/opt/homebrew` or `/usr/local/Homebrew`. Installing
Homebrew requires Xcode Command Line Tools and a git checkout — significant
system modification outside the scope of this experiment.

### 2. MacPorts

**Result**: MacPorts IS installed (`/opt/local/bin/port`, Java 21 available via
MacPorts JDK at `/Library/Java/JavaVirtualMachines/jdk-21-macports.jdk/`).
However, `sudo port install autopsy` fails: `sudo: a password is required`.
The user (uid 501, izumi) is not root and has no passwordless sudo. Confirmed
by PhotoRec's own log: "User is not root!"

### 3. Direct download from GitHub releases

**Result**: Found `https://github.com/sleuthkit/autopsy/releases/download/autopsy-4.23.1/autopsy-4.23.1.zip` via the Autopsy download page. Downloaded successfully (485 MB). However, extraction failed:

```
ditto: /private/tmp/autopsy_app2//autopsy-4.23.1/autopsy/gstreamer/1.0/x86_64/bin/libx264-157.dll: No space left on device
```

Disk was at 99% full (125 MiB remaining). The 485 MB zip cannot be extracted,
let alone Autopsy's runtime requirements (Java runtime, working directory,
case database).

### 4. Docker/container

**Result**: Not installed. Disk space (125 MiB remaining) is insufficient for
container runtime and images.

## Disk Space Summary

| Metric | Value |
|--------|-------|
| Total | 119 GiB |
| Used | 12 GiB |
| Available | 125 MiB |
| Usage | 99% |

## Conclusion

Autopsy cannot be installed on this machine due to:
- No Homebrew available; installing it requires Xcode/tools outside experiment scope
- MacPorts installed but requires root/sudo password (not available)
- Direct download succeeded (485 MB zip) but cannot extract — disk at 99%
- Insufficient disk space for Docker or any container approach

Per PROJECT.md constraints: "record blocker and complete verifiable portions only (PhotoRec works)." M5-4 remains incomplete with respect to the Autopsy comparison until Autopsy is available on a machine with appropriate privileges and disk space.

## Evidence

- PhotoRec log confirms: "User is not root!"
- `sudo port install autopsy` → `sudo: a password is required`
- GitHub release download: 485 MB, HTTP 200, valid zip signature (PK)
- Extraction failure: "No space left on device"
- Disk: 125 MiB free of 119 GiB (99% full)
