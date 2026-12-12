# Forensic workflow — acquisition and integrity verification

Guided workflow (Beginner → Expert). Principles: repeatability, traceability,
evidence preservation, working copies kept separate from the originals.

## Prerequisites
- A project created in the Security Center (owner + case).
- Where possible, a **hardware write-blocker** on the original. The system
  **cannot** guarantee write protection through software alone: if you only use
  software, state it as such (not as a guarantee).

## Steps
1. **Document the initial state**: device, serial numbers, date/time,
   operator. The Security Center records everything in the project log.
2. **Hash the original (if accessible read-only)**: compute its SHA-256
   (`forensic-hash` wrapper). This is the reference value.
3. **Acquisition**: create a forensic image with dedicated tools
   (`ewfacquire`/`dc3dd`/`dcfldd`). Write to a clean destination medium. Do not
   modify the original.
4. **Hash the image**: compute the SHA-256 of the acquired image and
   **compare** it with the original's (match verification).
5. **Work on copies**: all subsequent analysis (Sleuth Kit, Autopsy, Volatility
   for RAM) is done on **copies**, never on the original.
6. **Timeline and evidence**: rebuild the timeline (Plaso/log2timeline); tag
   findings with a confidence level (confirmed/probable/possible/false
   positive) and keep interpretations separate from the data.
7. **Periodic verification**: recompute the hashes to show that the evidence
   has not changed (chain of custody).
8. **Report**: date/time, tool versions, parameters, hashes, operator.
   JSON/HTML/PDF export from the Security Center.

## Stated limits
- No guarantee of software write protection.
- No guarantee of forensic erasure of RAM or flash memory (wear-leveling).
- Volatile memory (RAM) must be acquired before shutdown if relevant; after
  shutdown, RAM contents are not guaranteed.
