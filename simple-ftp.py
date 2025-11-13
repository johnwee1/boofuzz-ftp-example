"""
Simplified FTP fuzzer - more stable version
"""

from boofuzz import *


def recv_banner(target, fuzz_data_logger, session, *args, **kwargs):
    """
    Receive and log the FTP banner. This is crucial to clear the socket buffer
    before we send our fuzz payload.
    """
    try:
        banner = target.recv(1024)
        fuzz_data_logger.log_info(f"Received banner: {banner.strip().decode('utf-8')}")
    except Exception as e:
        fuzz_data_logger.log_fail(f"Failed to receive banner: {e}")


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

    # Simpler session config with better timing for crash detection
    session = Session(
        target=Target(
            connection=TCPSocketConnection(target_ip, target_port),
            monitors=[procmon],
        ),
        pre_send_callbacks=[recv_banner],  # Add callback to handle the banner
        sleep_time=0.5,  # Can be shorter now that detection is more reliable
        restart_sleep_time=5,  # Give target more time to restart
        crash_threshold_element=10,
        fuzz_db_keep_only_n_pass_cases=2,
        web_port=26000,  # Web interface on different port
        receive_data_after_fuzz=True,  # Try to receive response (will fail if crashed)
        check_data_received_each_request=True,  # Treat failed recv as a crash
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
