# SATARK first-time usability acceptance study

This protocol is intended for at least five people who have not built or used SATARK. It is not a completed user study.

## Safety and consent

- Use only synthetic sample files, fictional incidents and test tenant accounts.
- Explain that the study records task outcomes and screen interaction, not private files or personal messages.
- Obtain informed consent before recording screen/audio. Allow participants to decline recording without excluding them.
- Do not ask participants to install SATARK on their personal Android device or connect personal WhatsApp/Telegram accounts. Use a dedicated test device and controlled test accounts.

## Participant profile

Recruit a mix of technically confident and non-technical participants. Record only broad, non-identifying experience bands. Do not collect names, phone numbers, personal email addresses or unrelated demographic details.

## Tasks

Give each participant the same scenario without step-by-step coaching:

1. From the home page, explain what SATARK does and identify which features run locally versus require FIRSTLIGHT.
2. Find File Guard instructions and identify how to scan one supplied harmless file.
3. Run a URL review on a supplied reserved/example URL and explain what a no-match result does and does not mean.
4. Create a case, add one finding, attach a supplied evidence object and verify its SHA-256.
5. Find the case timeline and identify the source/time of the evidence.
6. Generate a report and explain the report's limitations.
7. Find the live-response controls and explain why a request requires separate approval and execution identities.
8. On mobile viewport, find the primary navigation and complete the same core case/evidence task using touch and keyboard accessibility as applicable.

Do not coach during the task. If the participant is stuck, record the time and exact point before offering a neutral prompt.

## Measurements

For every task record:
- completed / partially completed / failed;
- time to completion;
- number of errors, dead ends and help requests;
- whether the participant correctly understood local/offline vs hosted behavior;
- whether they interpreted unknown/no-match as proof of safety;
- confidence after task on a 1–5 scale;
- accessibility barriers and device/browser/viewport.

Report task completion rate, median time, error rate and recurring confusion themes. Preserve participant anonymity.

## Suggested acceptance thresholds

These are project targets, not existing measured results:
- At least 4/5 participants complete each core task without help.
- No participant mistakes “no match” or “unknown” for a guarantee of safety after reading the result.
- At least 4/5 correctly distinguish offline File Guard from hosted FIRSTLIGHT.
- No critical keyboard trap, inaccessible primary action or mobile navigation blocker.
- Any repeated confusion or security-critical misunderstanding becomes a tracked issue and is retested.

## Study report

Record study date, candidate SHA, participant count/profile bands, device/browser matrix, task outcomes, anonymized observations, issues filed, changes made and retest results. Do not claim “user-tested” until the sessions and report exist.

## Current status

**BLOCKED — participant sessions have not been run.** The implementer cannot self-certify an independent usability study.
