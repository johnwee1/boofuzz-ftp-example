"""
Simplified FTP fuzzer - more stable version
"""

from boofuzz import *


def main():
    target_ip = "127.0.0.1"
    target_port = 2121

    # Update this path to match your setup
    start_cmd = [
        "/Users/john/boofuzztest/.venv/bin/python",
        "vulnerable2.py",
    ]

    # Initialize procmon
    procmon = ProcessMonitor(target_ip, 26002)
    procmon.set_options(start_commands=[start_cmd])

    # Simpler session config
    session = Session(
        target=Target(
            connection=TCPSocketConnection(target_ip, target_port),
            monitors=[procmon],
        ),
        sleep_time=1,
        restart_sleep_time=2,
        crash_threshold_element=10,
        web_port=26000,  # Web interface on different port
    )

    # Simpler protocol definition - just fuzz USER command first
    s_initialize("USER")
    s_string("USER", fuzzable=False)
    s_delim(" ", fuzzable=False)
    s_string("anonymous", name="username", max_len=1000)  # Limit mutations
    s_static("\r\n")

    # No edges - just fuzz USER in isolation
    session.connect(s_get("USER"))

    print("[*] Starting simple FTP fuzzing...")
    print(f"[*] Target: {target_ip}:{target_port}")
    print("[*] Fuzzing USER command only")
    print("[*] Web UI: http://localhost:26000")
    print("[*] Press Ctrl+C to stop\n")

    try:
        session.fuzz()
    except KeyboardInterrupt:
        print("\n[*] Stopped by user")


if __name__ == "__main__":
    main()
