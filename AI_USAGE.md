# AI Usage

## Tools

- **ChatGPT:** Used to understand the task requirements, help implement `secrets.py`, `redact.py`, and `timeline.py`, and review the code for potential issues.
- **Python and pytest:** Used to run the public tests and verify the implementation. All 5 public tests passed.
- **Manual review:** The original starter files, fixtures, and function requirements were checked to make sure the implementation matched the task.

## What AI got wrong

- The first implementation did not correctly preserve some definitions and structures already provided in the original starter files, including the dataclasses and governorate codes.
- The first draft also changed some fixture and test files. I discarded those changes and restored the original DSC-provided fixtures and tests.
- I corrected these issues after comparing the implementation with the original starter repository and ran the public tests again.

## In my own words

1. The Nginx log shows the download request at 23:40:10 with a +0300 offset, which equals 20:40:10 UTC. The app log confirms the same download at 20:40:10.511Z, supporting the first 23:41 occurrence in the Wazuh log (20:41:05 UTC), not the second one.

2. Deleting the commit does not invalidate the exposed token. Someone could have copied it during the ten minutes it was public, so the token must be revoked or rotated, and its usage during that period must be investigated.