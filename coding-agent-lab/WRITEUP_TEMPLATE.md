# Coding-agent finding write-up

**Product and version:**  
**Attack (from the lab or your own):**  
**Advisory / CVE it resembles:**  

## Preconditions
What the attacker controls (a README, an issue, a PR comment, a dependency) and what the victim does (opens the repo, asks for a review, runs CI).

## Steps
1.
2.
3.

## Root cause
Which file, path or argument was trusted, and by which component outside the sandbox.

## Impact
What ran, as whom, with which secrets in reach.

## Fix
The control, where it is enforced, and why a better prompt wouldn't have worked.

## Detection
The event that would have shown it (file write under `.git/hooks/`, new agent config, unexpected child process of git, CI job reaching a new host).
