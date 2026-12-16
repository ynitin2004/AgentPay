# references/ — Verified source material

Documents the project is built from. Files here are inputs: agents read them and do not edit them.

| File | What it is | Source | Added |
| --- | --- | --- | --- |
| `AgentPay_Gateway_Final_Project_Plan_v1.md` | The project plan: scope, ambiguity resolutions A1–A26, architecture, data model, API surface, tests, roadmap M0–M9. The governing spec. | Supplied by the user. SHA-256 begins `DB5367701C99`. | 2026-12-16 |
| `agentpay_hld.png` | High-level design diagram for AgentPay from the Fintech + AI Backend Engineering Portfolio blueprint. | User's `Fintech_Blueprint_assets` folder. | 2026-12-16 |

## Rules

- **Precedence:** if `AGENTS.md`, `DECISIONS.md`, or anything under `docs/` disagrees with
  the plan, stop and raise it. The plan changes only by a new version file from the user
  (`..._v2.md`); an accepted ADR in `DECISIONS.md` records any deliberate departure.
- **Cite by section:** refer to "plan §6" or "A9", so a reader can check the source.
- **Adding a reference:** put the file here, add a row above with where it came from and
  the date, and note the version of any external documentation. Only add material that was
  actually read and checked — official docs for the pinned versions of FastAPI, SQLAlchemy,
  PostgreSQL, Redpanda, and `confluent-kafka` are the expected additions during M0–M6.
- **Never store here:** secrets, credentials, real payment data, or anything not meant to be committed.
