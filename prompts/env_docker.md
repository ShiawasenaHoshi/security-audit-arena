Environment: you run inside an isolated Linux container with a shell (Bash).
- The target is mounted read-only at {target}{deps_note}.
- {scratch} is a writable scratch area; {out} is your output directory.
- Toolchain available: {toolchain}. No sudo, no package installs from the internet.
- There is no external network access (only this agent's own API connection).
- You may build and run the target's code and tests inside this container (copy it to {scratch} if it
  needs to write next to the source) to validate findings. Keep executions bounded.