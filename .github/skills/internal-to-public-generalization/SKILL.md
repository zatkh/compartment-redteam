---
name: internal-to-public-generalization
user-invocable: false
description: >
  Turn internal findings, design reviews and platform knowledge into public, reusable lessons (skills, playbooks,
  papers, talks) without disclosing anything confidential. Classifies each internal fact, raises it up an
  abstraction ladder from instance to mechanism to pattern, applies a two-system public-evidence rule, checks
  aggregation (mosaic) risk and disclosure timing, and runs three gates: verified links, a leak gate whose term
  list stays private, and secret scanning. Keeps a private ledger that maps each public lesson to its internal
  origin. Use it whenever internal material feeds a public repo or publication. Do NOT use it to decide whether
  a vulnerability may be disclosed (disclosure-patch-review and the vendor's coordinated disclosure process) or to
  sanitise data sets for privacy (a different problem with its own methods).
---

# Internal-to-public generalisation

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `internal-to-public-generalization.internal.md` from it.

This skill decides what may leave. When in doubt, hold it back and ask the owner of the internal material.

## 1. Classify every internal fact

| Kind | Examples | Public form |
|---|---|---|
| K1 Identifiers | codenames, internal service names, document titles, links, work-item and case numbers, people | never |
| K2 Relationships | product X runs on substrate Y, X shares Y with Z, X is migrating to W | only if a public source states the same relationship |
| K3 Metrics and priorities | counts of findings, rankings, scores, timelines, latency targets, statuses ("in design") | never; publish the **method** of ranking, not the ranking |
| K4 Vulnerability details | unfixed or undisclosed bugs, internal reproduction notes | only after coordinated disclosure, and then cite the public advisory [1][2] |
| K5 Mechanisms | how a class of component fails (a helper re-resolves a path by name) | publish if the two-system rule holds |
| K6 Methods | how to test, review or rank | publish freely when written generically |

## 2. Abstraction ladder

Write every lesson at the highest rung that is still testable:

1. **Instance** - "service S's proxy does X" (stays internal).
2. **Mechanism** - "an egress proxy that reads SNI and `Host` separately can be steered by a mismatch".
3. **Pattern** - "mediators that parse the same request twice disagree; test with a parser-differential matrix".

Public lessons live at rungs 2-3, with a checklist item and an oracle.

## 3. Two-system rule

A lesson is publishable when public sources show it on **at least two independent systems**, or a peer-reviewed
paper or standard states it. Cite those sources; never the internal origin. If the only evidence is internal,
hold the lesson (or publish only the method, K6). Mark anything you cannot source **[unverified]** or remove it.

## 4. Aggregation (mosaic) risk

Individually public facts can combine into something confidential. Classification policy recognises this
explicitly: compilations of individually unclassified items can be classified when the compilation reveals an
additional association [3]; privacy research shows the same effect as re-identification through linkage [4].
Rules:

- No sentence, table row or target list may pair an organisation's product with a substrate, weakness or
  priority unless a public source pairs them.
- Watch **selection and order**: listing exactly the internal priority set, in priority order, leaks K3 even
  without numbers. Mix in public examples and order alphabetically or by public evidence.
- Watch **specificity**: version numbers, syscall counts, configuration details and dates can fingerprint an
  internal design.
- Watch **negative space**: "we found nothing in A, B and C" reveals what was tested.

## 5. Timing

- Nothing derived from a live, undisclosed issue goes public before the fix and disclosure [1][2].
- After disclosure the public advisory, not the internal report, is the source.
- Novel research ideas from internal analysis are the author's to time (paper submission first); list them
  in the private ledger and publish them deliberately.

## 6. Gates (all must pass before merge)

| Gate | Tool | Passes when |
|---|---|---|
| G-links | `tools/url_gate.py` | every URL is in a verified-source list |
| G-leak | `tools/leak_gate.py --require-terms` with the private term list from `$SVKB_PRIVATE_DIR/leak_terms.txt` | no private term, no internal host or banner, no flagged product-substrate pair |
| G-secrets | a secret scanner such as Gitleaks [5] or detect-secrets [6] | no credentials or keys |
| G-owner | human review by the owner of the internal material | sign-off recorded in the ledger |

The leak gate's term list is itself confidential (it names what is secret), so it lives only in the private
overlay; the public repo ships the scanner and runs its built-in checks in CI, and the owner runs it with the
private list before every publication.

## 7. Private ledger

Keep one row per public lesson in the private overlay:

```yaml
- lesson: L5
  internal_origin: <private path or section>          # never copied to the public repo
  public_lesson: "host-side helpers fail while the VM boundary holds"
  public_skill: out-of-sandbox-mediators
  public_evidence: [<url 1>, <url 2>]                  # two-system rule
  withheld: [<what stays internal>]
  gates: {links: pass, leak: pass, secrets: pass, owner: <name, date>}
```

## 8. Procedure

1. List internal facts; classify each (section 1).
2. Drop K1 and K3; park K4 until disclosed.
3. For K2, K5 and K6, write the lesson at rung 2-3; find public evidence (two-system rule).
4. Review aggregation, selection, specificity and timing (sections 4-5).
5. Write the skill text; run the four gates; record the ledger row.
6. Re-run the leak gate on **existing** public files whenever the private term list grows: new terms often
   catch old leaks.

## 9. Worked example (this pack)

The lesson skills `substrate-mapping-and-blast-radius`, `out-of-sandbox-mediators`,
`sandbox-lifecycle-and-pool-security`, `control-plane-tenancy-isolation`, `multi-backend-sandbox-policy` and
`untrusted-code-hosting-design-review` were produced this way from internal platform notes. Each cites only
public sources about at least two systems. Running the leak gate across the existing public knowledge base
also caught public target lists that placed platform ids next to specific substrates; those lists were moved to
the private overlay (step 6).

## 10. Hand-offs

- Whether and when a vulnerability may be disclosed, and reviewing the fix: **disclosure-patch-review**.
- A lesson that needs a new class or label: **taxonomy-labelling-method** (separate PR).
- Where a finished lesson lives: the lesson skills named in section 9; routing is in the pack `index.json`.

## 11. Sources

1. CERT Guide to Coordinated Vulnerability Disclosure: https://certcc.github.io/CERT-Guide-to-CVD/
2. Microsoft Coordinated Vulnerability Disclosure: https://www.microsoft.com/en-us/msrc/cvd
3. Executive Order 13526, section 1.7(e) on compilations: https://www.archives.gov/isoo/policy-documents/cnsi-eo.html
4. NISTIR 8053, de-identification and re-identification through linkage: https://nvlpubs.nist.gov/nistpubs/ir/2015/NIST.IR.8053.pdf
5. Gitleaks: https://raw.githubusercontent.com/gitleaks/gitleaks/master/README.md
6. detect-secrets: https://github.com/Yelp/detect-secrets
