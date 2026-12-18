# SUBMISSION — Code Olympics Winter Championship 2026

* **Event:** Code Olympics Winter Championship 2026, organised by Hackathon Raptors (UK CIC 15557917)
* **Official brief:** <https://7vndg.r.a.d.sendibm1.com/mk/cl/f/sh/1t6Af4OiGsEag0xb1rvfvjlqE30rxc/jP9_LaTfLWP2>
* **Submission form:** <https://7vndg.r.a.d.sendibm1.com/mk/cl/f/sh/1t6Af4OiGsE8LIlAdVpklTi0qE28FY/kz0VwBMkT3RW>
* **Lane:** Precision. **Team:** one person. **Cost:** free.
* **Kickoff:** 2026-12-19 03:00 KST (Fri 18 Dec 18:00 UTC).
* **Deadline:** 2026-12-22 03:00 KST (Mon 21 Dec 18:00 UTC). Late submissions are not accepted.
* **Judging:** 2026-12-22 to 2027-01-06. **Winners:** 2027-01-08. **Prizes:** by 2027-01-22.

This document is the submission checklist for FrameWright. Nothing in this repository was
submitted to any external form, and nothing was pushed to GitHub by the build assistant; those
steps belong to the account holder.

---

## 1. Project identity

| Field | Value |
|---|---|
| Project name | FrameWright |
| Lane | **Precision** |
| Team member | Park Hae Yong (solo entry) |
| Registration email | to be entered on the submission form from the account holder's registration confirmation |
| Discipline statement | README first screen and §1 |
| One command to run | `python -m framewright report demo/plant_demo.hex` |
| One command to test | `python -m pytest -q` |

## 2. What the submission contains

| Required | Ours |
|---|---|
| A public GitHub repository | prepared repository at the root of this package (`framewright`), ready to publish |
| A README naming the discipline | Precision named on the first screen and in the decisions section |
| How to run the project | README §1, exact commands, Python 3.11+, offline |
| The main decisions behind it | README §3 "The decisions" |
| How AI tools were used | README §6, factual paragraph with the event rule quoted |
| One way to see it | `video/framewright_demo_1080p.mp4` (75 s, 1080p, English) and `gallery/` stills; committed demo scenario and capture |
| Every team member | Park Hae Yong (solo) |
| The lane | Precision |

## 3. Event rules, as numbered on the event page

| | Rule | How FrameWright meets it |
|---|---|---|
| R1 | The window | Every commit and file was created after 2026-12-19 03:00 KST; first commit 2026-12-19 04:15:20 +0900 (see `docs/EVIDENCE.md` §4) |
| R2 | Teams | 1 person, registered by the account holder, one lane, one project |
| R3 | Language | Python; runtime uses the standard library only; tests use pytest |
| R4 | Sprint line count | Not applicable (Precision lane) |
| R5 | Precision tests | `python -m pytest -q` runs 168 tests offline; edge cases named in README §4 and §5 |
| R6 | Repository | README with discipline, run instructions, decisions, AI disclosure; demo video and gallery included |
| R7 | AI tools | Allowed; README §6 states how they were used; author can explain every part |
| R8 | Deadline | Package prepared well before 2026-12-22 03:00 KST; submission form to be sent by the account holder |
| R9 | Ownership | Author keeps all rights to the code |

## 4. Pre-submit gate

- [x] Registration is the account holder's step; done outside this repository (the account holder holds the confirmation email)
- [ ] Repository made public on GitHub by the account holder (no push was performed here)
- [x] README names the discipline and the commands
- [x] A fresh clone works with those commands, on a machine with no network (`docs/EVIDENCE.md` §1)
- [x] One command runs all the tests: `python -m pytest -q`
- [x] No passwords, keys or tokens anywhere in the repository (scan in `docs/EVIDENCE.md` §4)
- [x] The README's measured numbers match `docs/EVIDENCE.md`
- [x] No project code is dated before 2026-12-19 03:00 KST (`git log` review)
- [x] No vendored libraries and no third-party runtime dependency
- [x] The demo video is inside the package (`video/framewright_demo_1080p.mp4`)
- [ ] Account holder sends the submission form before 2026-12-22 02:30 KST and keeps the confirmation

## 5. Steps only the account holder can do

| Step | When |
|---|---|
| Publish the prepared repository to GitHub and keep it public until 2027-01-08 | before submitting |
| Send the submission form with the repository link, lane "Precision", team member Park Hae Yong and the registration email | before 2026-12-22 02:30 KST |
| Prize identity check (legal name and payment details) if a cash prize is won | by 2027-01-22 |

## 6. After the deadline

Leave the repository untouched and public during judging (2026-12-22 to 2027-01-06). Results on
2027-01-08; every submitting team receives a certificate of participation.
