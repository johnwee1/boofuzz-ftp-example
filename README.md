setup:
- install requirements.txt (pyftpdlib boofuzz) and activate venv
- edit simple-ftp to hardcode the command to be the python binary of your VIRTUAL ENVIRONMENT!


in a split terminal
1) run procmon.py first
2) run simple-ftp.py


how this works:

we simulate a ftp server that has a few commands

we build the fuzzer such that

1) it has a non zero chance to fail the username (since the username check fails when string length > 500.)

2) it always passes the password check (the ftp actually doesnt even check for a pw)

3) it will sometimes fail the CWD command (if it generates a string like '..').

