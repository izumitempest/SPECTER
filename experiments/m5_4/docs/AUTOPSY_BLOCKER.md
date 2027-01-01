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
The user (uid 501, izumi) is not root and has no passwordless sudo.
Evidence: `sudo port install autopsy` → `sudo: a password is required`.

(Note: PhotoRec's own log line "User is not root!" is a generic advisory
about filesystem access, not evidence about MacPorts privileges.)

### 3. Direct download

**Result**: Two direct-download sources were tried:

- **autopsy.com** (`https://www.autopsy.com/download/`): HTTP 200 page, but
  no direct binary link could be resolved without browser automation; the
  download path returned HTTP 404 when probed directly.
- **GitHub releases**
  (`https://github.com/sleuthkit/autopsy/releases/download/autopsy-4.23.1/autopsy-4.23.1.zip`):
  HTTP 200, downloaded successfully (485 MB, valid zip signature PK).
  Extraction failed:

  ```
  ditto: /private/tmp/autopsy_app2//autopsy-4.23.1/autopsy/gstreamer/1.0/x86_64/bin/libx264-157.dll: No space left on device
  ```

Disk was at 99% full (~125 MiB remaining) after the download. The 485 MB zip
cannot be extracted, let alone Autopsy's runtime requirements (Java runtime,
working directory, case database).

### 4. Docker/container

**Result**: Not installed. Disk space (~125 MiB remaining) is insufficient for
container runtime and images.

## Disk Space Summary

Measurements were taken at different points in the experiment, before and
after the 485 MB Autopsy download:

| Time | Disk usage | Free space |
|------|-----------|------------|
| Before download | ~92% | ~1.1 GiB |
| After download (extraction attempt) | ~99% | ~125 MiB |

Filesystem: `/dev/disk1s4s1`, total 119 GiB. Arithmetic note: at 99% usage
of 119 GiB, used is ~117.8 GiB and free is ~1.2 GiB; after the 485 MB
download, free dropped to ~125 MiB. The "12 GiB used" figure sometimes
cited reflects an earlier measurement and is superseded by the table above.

## Conclusion

Autopsy cannot be installed on this machine due to:
- No Homebrew available; installing it requires Xcode/tools outside experiment scope
- MacPorts installed but requires root/sudo password (not available)
- autopsy.com direct download returned 404; GitHub release download
  (485 MB) succeeded but cannot extract — disk at 99% full (~125 MiB remaining)
- Insufficient disk space for Docker or any container approach

Per PROJECT.md constraints: "record blocker and complete verifiable portions only (PhotoRec works)." M5-4 remains incomplete with respect to the Autopsy comparison until Autopsy is available on a machine with appropriate privileges and disk space.

## Evidence

- `sudo port install autopsy` → `sudo: a password is required` (MacPorts blocker)
- autopsy.com download path → HTTP 404
- GitHub release download: 485 MB, HTTP 200, valid zip signature (PK)
- Extraction failure: "No space left on device"
- Disk: ~125 MiB free of 119 GiB at extraction time (~99% full); ~1.1 GiB free before download (~92% full)
