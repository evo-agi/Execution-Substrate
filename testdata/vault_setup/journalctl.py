#!/usr/bin/python3 -I
# Stands in for journalctl: prints everything that Vault wrote.
import os
import shutil
import sys

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "journal"), "rb") as journal:
    shutil.copyfileobj(journal, sys.stdout.buffer)
