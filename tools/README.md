# Team Tools

These one-time human steps sit beside the `fim` pipeline: reviewing the case list and running the outside reviewers. They read the pipeline's data but are not part of the experiment. Run everything from the repo root as modules (`python -m tools.<tool>.<script>`).

```
tools/
  common/     shared: advisory, package and CWE lookups; Markdown renderer; page builder
  review/     the team's hand review of the draft case list   -> data/cases.csv
  packets/    blind rating packets for the outside reviewers   -> data/labels/
```

| Step | Command | Details |
| --- | --- | --- |
| Team reviews the draft cases | `python -m tools.review.build`, then publish | [review/README.md](review/README.md) |
| Freeze the case list | `python -m tools.review.apply` | [review/README.md](review/README.md) |
| Pilot the rubric | `python -m tools.packets.build --reviewers R1 R2 --round pilot` | [packets/README.md](packets/README.md) |
| Full rating round | `python -m tools.packets.build --reviewers R1 R2` | [packets/README.md](packets/README.md) |
| File returned ratings | `python -m tools.packets.collect <sheets>` | [packets/README.md](packets/README.md) |
