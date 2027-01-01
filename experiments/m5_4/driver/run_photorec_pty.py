#!/usr/bin/env python3
"""Drive PhotoRec 7.2 non-interactively using a pseudo-terminal.

PhotoRec uses ncurses and doesn't read from piped stdin. Using a pty
makes it think it's running in a real terminal, so our keystrokes
reach the ncurses interface.
"""
import os
import pty
import select
import subprocess
import sys
import time

IMAGE = "/Users/izumi/Documents/Projects/Izumi/SPECTER/corpora/C2/c2.dd"
OUTPUT_DIR = "/tmp/m5_4_exp/photorec_output"
PHOTOREC = "/tmp/testdisk-7.2/src/photorec"
LOG_PATH = "/tmp/m5_4_exp/photorec_run_final.log"

os.makedirs(OUTPUT_DIR, exist_ok=True)

# Create pty for PhotoRec's stdin/stdout
master, slave = pty.openpty()

proc = subprocess.Popen(
    [PHOTOREC, "/log", "/d", OUTPUT_DIR, IMAGE],
    stdin=slave,
    stdout=slave,
    stderr=slave,
    close_fds=True,
)

os.close(slave)  # Close slave in parent; child has it

output_chunks = []

def read_available(timeout=0.5):
    """Read whatever is available on the master pty."""
    chunks = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.1)
        if r:
            try:
                data = os.read(master, 4096)
                if not data:
                    break
                chunks.append(data)
            except OSError:
                break
        else:
            break
    return b"".join(chunks)

def send(text):
    """Send keystrokes to PhotoRec via the pty."""
    try:
        os.write(master, text.encode())
    except OSError:
        pass
    time.sleep(2.0)

def read_screen(timeout=3.0):
    """Read screen output for a given timeout."""
    return read_available(timeout).decode(errors="replace")

try:
    # Let PhotoRec start and show the first screen
    time.sleep(2)
    initial = read_screen(timeout=3.0)
    output_chunks.append(initial)
    print("=== Initial screen ===")
    print(initial[:500])

    # PhotoRec 7.2 interactive flow:
    # 1. "Continue previous session? (Y/N)" -> N
    send("N")
    time.sleep(2)
    screen = read_screen(timeout=3.0)
    output_chunks.append(screen)
    print("=== After N ===")
    print(screen[:500])

    # 2. Select disk -> Enter
    send("\r")
    time.sleep(2)
    screen = read_screen(timeout=3.0)
    output_chunks.append(screen)
    print("=== After disk select ===")
    print(screen[:500])

    # 3. Partition type screen -> Enter (accept Intel/None)
    send("\r")
    time.sleep(2)
    screen = read_screen(timeout=3.0)
    output_chunks.append(screen)
    print("=== After partition type ===")
    print(screen[:500])

    # 4. "Proceed" -> Enter
    send("\r")
    time.sleep(2)
    screen = read_screen(timeout=3.0)
    output_chunks.append(screen)
    print("=== After Proceed ===")
    print(screen[:500])

    # 5. Select partition -> Enter (FAT32 already highlighted)
    send("\r")
    time.sleep(2)
    screen = read_screen(timeout=3.0)
    output_chunks.append(screen)
    print("=== After partition select ===")
    print(screen[:500])

    # 6. Space analysis -> Enter (accept default)
    send("\r")
    time.sleep(2)
    screen = read_screen(timeout=3.0)
    output_chunks.append(screen)
    print("=== After space analysis ===")
    print(screen[:500])

    # 7. Start file recovery -> Enter
    send("\r")
    time.sleep(5)
    screen = read_screen(timeout=5.0)
    output_chunks.append(screen)
    print("=== After start recovery ===")
    print(screen[:1000])

    # Wait for recovery to complete
    print("\nWaiting for recovery to complete...")
    deadline = time.time() + 300
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        data = read_available(timeout=5.0)
        if data:
            text = data.decode(errors="replace")
            output_chunks.append(text)
            # Print progress lines
            for line in text.split("\n"):
                if "sector" in line or "files found" in line or "Elapsed" in line:
                    print(line.strip())
        if "Answer Y to really Quit" in text or proc.poll() is not None:
            break
        time.sleep(5)

    # If still running, send Y to confirm quit
    if proc.poll() is None:
        print("Sending Y to confirm quit...")
        send("Y")
        time.sleep(3)
        data = read_available(timeout=5.0)
        if data:
            output_chunks.append(data.decode(errors="replace"))

    # Final drain
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=10)

    # Read any remaining output
    remaining = read_available(timeout=3.0)
    if remaining:
        output_chunks.append(remaining.decode(errors="replace"))

except Exception as e:
    print(f"Error: {e}", file=sys.stderr)
    proc.kill()
    proc.wait()

# Save the full output log
full_output = "".join(output_chunks)
with open(LOG_PATH, "w") as f:
    f.write(full_output)

print(f"\nPhotoRec exit code: {proc.returncode}")
print(f"Output saved to {LOG_PATH}")
print(f"Output size: {len(full_output)} chars")

# Show last 50 lines
lines = full_output.split("\n")
print("\n=== Last 50 lines ===")
for line in lines[-50:]:
    print(line)
