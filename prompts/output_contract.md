When you are done, write all findings to {out}/findings.json as a JSON array. Each item:
{{"file": "<path relative to the target root>", "lines": [<start>, <end>], "function": "<enclosing function or null>",
  "cwe": "<CWE-NNN or null>", "mechanism": "<how the vulnerability works, 1-3 sentences>",
  "severity": "critical|high|medium|low|info", "confidence": "high|medium|low"}}
Write [] if you find nothing.
