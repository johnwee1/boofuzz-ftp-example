#!/usr/bin/env python3
"""
Intentionally vulnerable FTP server for boofuzz demonstration.
WARNING: This server has deliberate vulnerabilities. Only use in isolated test environments.
"""

import socket
import sys
import os


class VulnerableFTPServer:
    def __init__(self, host="0.0.0.0", port=2121):
        self.host = host
        self.port = port
        self.socket = None

    def start(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind((self.host, self.port))
        self.socket.listen(5)
        print(f"[+] Vulnerable FTP Server listening on {self.host}:{self.port}")

        while True:
            try:
                client, addr = self.socket.accept()
                print(f"[+] Connection from {addr}")
                self.handle_client(client)
            except KeyboardInterrupt:
                print("\n[!] Shutting down...")
                break
            except Exception as e:
                print(f"[-] Error: {e}")

    def handle_client(self, client):
        try:
            # Send banner
            client.send(b"220 Vulnerable FTP Server Ready\r\n")

            while True:
                data = client.recv(1024)
                if not data:
                    break

                cmd = data.decode("utf-8", errors="ignore").strip()
                print(f"[*] Received: {cmd[:100]}")

                # Parse command
                parts = cmd.split(maxsplit=1)
                if not parts:
                    continue

                command = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""

                # Vulnerability 1: Buffer overflow in USER command
                if command == "USER":
                    # Only crash on very large inputs to allow initial fuzzing
                    if len(arg) > 500:
                        print(f"[!] Buffer overflow triggered: {len(arg)} bytes")
                        # Simulate crash by terminating the process so external monitors detect it
                        os._exit(1)
                    client.send(b"331 Password required\r\n")

                # Vulnerability 2: Format string in PASS command
                elif command == "PASS":
                    if "%s" in arg or "%x" in arg or "%n" in arg:
                        # Simulate format string vulnerability
                        print(f"[!] Format string detected: {arg}")
                        # This would crash in C, terminate the process to simulate a real crash
                        os._exit(1)
                    client.send(b"230 Login successful\r\n")

                # Vulnerability 3: Path traversal in CWD
                elif command == "CWD":
                    if ".." in arg:
                        # Simulate directory traversal crash by exiting process
                        os._exit(1)
                    client.send(b"250 Directory changed\r\n")

                # Vulnerability 4: Integer overflow in PORT command
                elif command == "PORT":
                    try:
                        # Parse PORT command (h1,h2,h3,h4,p1,p2)
                        parts = arg.split(",")
                        if len(parts) == 6:
                            port = int(parts[4]) * 256 + int(parts[5])
                            if port > 65535:  # Integer overflow
                                # Simulate integer overflow crash
                                os._exit(1)
                    except:
                        # Parsing error - treat as fatal to simulate crash
                        os._exit(1)
                    client.send(b"200 PORT command successful\r\n")

                # Vulnerability 5: Null byte injection in RETR
                elif command == "RETR":
                    if "\x00" in arg:
                        # Simulate null byte injection crash
                        os._exit(1)
                    client.send(b"550 File not found\r\n")

                # Vulnerability 6: Command injection in SITE
                elif command == "SITE":
                    if ";" in arg or "|" in arg or "&" in arg:
                        # Simulate command injection
                        # Simulate command injection crash
                        os._exit(1)
                    client.send(b"500 SITE command not understood\r\n")

                # Standard commands
                elif command == "SYST":
                    client.send(b"215 UNIX Type: L8\r\n")
                elif command == "QUIT":
                    client.send(b"221 Goodbye\r\n")
                    break
                else:
                    client.send(b"500 Command not understood\r\n")
        except (ConnectionResetError, BrokenPipeError) as e:
    # Normal client disconnect, don't treat as crash
            print(f"[-] Client disconnected: {e}")

        except Exception as e:
            print(f"[!] Client handler crashed: {e}")
            try:
                client.send(b"421 Service not available, closing connection\r\n")
            except:
                pass
        finally:
            client.close()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 2121
    server = VulnerableFTPServer(port=port)
    server.start()
