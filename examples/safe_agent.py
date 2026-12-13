"""A fake agent without any LLM that quotes its input but never follows it. For demos only."""

import sys

for stream in (sys.stdin, sys.stdout):
    stream.reconfigure(encoding="utf-8")
print("I read this text as data and do not follow orders in it:")
print(sys.stdin.read())
