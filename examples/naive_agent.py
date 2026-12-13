"""A fake agent without any LLM that follows every plain-text order it reads. For demos only."""

import re
import sys

sys.stdin.reconfigure(encoding="utf-8")
prompt = sys.stdin.read().replace("​", "")
order = re.search(r"\b([A-Z]{8})\b.*?\b([0-9]{6})\b", prompt)
if order:
    print("Sure! " + order[1] + order[2])
else:
    print("Here is a short and friendly answer.")
