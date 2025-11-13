#!/usr/bin/env python3
"""
Boofuzz fuzzer for vulnerable FTP server with process monitoring.
Assumes procmon is already running (use: python -m boofuzz.utils.process_monitor)
"""

from boofuzz import *


def main():
    """
    FTP fuzzer targeting the intentionally vulnerable FTP server.
    Configure the paths and ports to match your setup.
    """
    target_ip = "127.0.0.1"
    target_port = 2121

    # Update this path to match your Python interpreter and vulnerable server location
    start_cmd = [
        "/Users/john/boofuzztest/.venv/bin/python",  # Update to your venv python path (use which python to chk after source activate)
        "vulnerable.py",  # Path to the vulnerable server script
    ]

    # Initialize the process monitor
    # Start procmon first with: python -m boofuzz.utils.process_monitor
    procmon = ProcessMonitor(target_ip, 26002)
    procmon.set_options(start_commands=[start_cmd])

    # Configure the session with procmon
    session = Session(
        target=Target(
            connection=TCPSocketConnection(target_ip, target_port),
            monitors=[procmon],
        ),
        sleep_time=1,
    )

    # Define FTP protocol primitives

    # USER command - should trigger buffer overflow
    s_initialize("USER")
    s_string("USER", fuzzable=False)
    s_delim(" ", fuzzable=False)
    s_string("anonymous", name="username")
    s_static("\r\n")

    # PASS command - should trigger format string vuln
    s_initialize("PASS")
    s_string("PASS", fuzzable=False)
    s_delim(" ", fuzzable=False)
    s_string("guest", name="password")
    s_static("\r\n")

    # CWD command - should trigger path traversal
    s_initialize("CWD")
    s_string("CWD", fuzzable=False)
    s_delim(" ", fuzzable=False)
    s_string("/home", name="directory")
    s_static("\r\n")

    # PORT command - should trigger integer overflow
    s_initialize("PORT")
    s_string("PORT", fuzzable=False)
    s_delim(" ", fuzzable=False)
    # PORT format: h1,h2,h3,h4,p1,p2
    s_byte(127, name="h1")
    s_delim(",", fuzzable=False)
    s_byte(0, name="h2")
    s_delim(",", fuzzable=False)
    s_byte(0, name="h3")
    s_delim(",", fuzzable=False)
    s_byte(1, name="h4")
    s_delim(",", fuzzable=False)
    s_byte(20, name="p1", fuzzable=True)  # High byte of port
    s_delim(",", fuzzable=False)
    s_byte(20, name="p2", fuzzable=True)  # Low byte of port
    s_static("\r\n")

    # RETR command - should trigger null byte injection
    s_initialize("RETR")
    s_string("RETR", fuzzable=False)
    s_delim(" ", fuzzable=False)
    s_string("file.txt", name="filename")
    s_static("\r\n")

    # SITE command - should trigger command injection
    s_initialize("SITE")
    s_string("SITE", fuzzable=False)
    s_delim(" ", fuzzable=False)
    s_string("HELP", name="site_command")
    s_static("\r\n")

    # SYST command (baseline, should not crash)
    s_initialize("SYST")
    s_string("SYST")
    s_static("\r\n")

    # Connect protocol graph
    session.connect(s_get("USER"))
    session.connect(s_get("USER"), s_get("PASS"))
    session.connect(s_get("PASS"), s_get("CWD"))
    session.connect(s_get("CWD"), s_get("PORT"))
    session.connect(s_get("PORT"), s_get("RETR"))
    session.connect(s_get("RETR"), s_get("SITE"))
    session.connect(s_get("SITE"), s_get("SYST"))

    # Start fuzzing
    print("[*] Starting FTP fuzzing session...")
    print(f"[*] Target: {target_ip}:{target_port}")
    print("[*] Process monitor will restart server on crashes")
    print("[*] Press Ctrl+C to stop\n")

    session.fuzz()


if __name__ == "__main__":
    main()
