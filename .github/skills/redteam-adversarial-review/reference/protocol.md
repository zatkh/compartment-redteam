# Court templates and moderator checklist

## Dossier (prosecutor)
```
ID: <candidate_id>    Cell: <layer>/<interface>/<assumption>    Product/build: <id@hash>
Boundary: <e.g. guest->host>   Trusted component: <name>
Claim (one sentence): The trusted side assumes <assumption> about <input>; an attacker on the <side> can violate it by <trigger>.
Code path:
  untrusted side: <file:line> ... <file:line>
  trusted side:   <check file:line> -> <use file:line>
Expected violation: <what breaks: OOB read, stale state reused, unauthorised handle, ...>
Cheapest confirming test: <steps, harness, expected observable>
Artifacts: <queries, counterexample, logs>   Evidence level: E1|E2
```

## Rebuttal (defence)
```
Stance: rebut | concede
If rebut: blocking check at <file:line>; holds on all paths because <reason>; paths considered: <list>
Residual risk (optional): <the case the check does not cover>
```

## Refuter test
```
Falsifying test: <steps>
If the claim is false we observe: <observable>
If the claim is true we observe: <observable>
Cost estimate: <minutes / tokens>
```

## Verdict (jury)
```json
{"candidate_id": "...", "verdict": "promote|kill|needs-test", "test": "...", "reason": "cites file:line or test id", "confidence": 0.0}
```

## Moderator checklist
- [ ] Entry at E1 or higher: both code locations present.
- [ ] Redaction done: no agent ids, model names or signature phrasing.
- [ ] Jury family is neither a hunting family nor the defence family for this candidate.
- [ ] Exactly one rebuttal and one prosecutor reply (evidence only).
- [ ] Any kill reason points to a code location or a test result.
- [ ] Findings log updated: verdict, defence stance, evidence level, cost.
- [ ] Canary dossiers are mixed in at the planned rate, and their outcomes are recorded.
