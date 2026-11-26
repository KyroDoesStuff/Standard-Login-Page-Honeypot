# Taste

- Prefers clean, commented code structured for easy extension, with presentation files (templates/static) kept separate from core logic. Confidence: 0.6
- Wants READMEs/docs concise but visually engaging rather than plain prose — bold key terms, callout alerts, at-a-glance tables, highlighted inline code — so they stay scannable and easy to read. Confidence: 0.7
- Prefers minimal third-party dependencies (ship only what's needed, pinned in a requirements.txt) rather than pulling in extra libraries. Confidence: 0.55
- Prefers the agent to work autonomously — run commands and make changes without stopping to ask for permissive confirmation each time. Confidence: 0.7
- Wants security-sensitive code (e.g. a honeypot) to contain zero execution primitives — no `os.system`, `os.popen`, `subprocess`, `eval`, or `exec` anywhere — and expects that to be explicitly verified/audited rather than assumed. Confidence: 0.6
