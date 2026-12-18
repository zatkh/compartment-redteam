# Changelog

## 1.2

- Installed flat under `.github/skills/`; pack files under `_packs/sandbox-expert-skills/`. `index.json` gains
  `skills_root`; every `path` and `references` entry resolves against it.
- All skills set `user-invocable: false` (repository convention).
- `internal-to-public-generalization`: adds the `Internal overlay:` line and a Hand-offs section.
- Adds `tools/check_pack.py`, the pack consistency gate.

## 1.1

- Initial packaged release: 25 skills (9 domain, 10 method, 6 lesson).
