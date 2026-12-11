# Classification of identity-binding systems (Section 7.1, Appendix C)

- `systems.csv`: one row per system: `id, class, system, verdict, exposed_configuration, mechanism, tier, evidence`
  (the public columns of the classification; `evidence` begins with `tested` or `documented`).
- `appendix-c.md`: the same rows, formatted as in Appendix C of the paper.

145 systems: 39 exposed, 8 first-use window, 16 non-default configuration, 67 defended, 11 undetermined, 4 outside
the class (3 other mechanism, 1 no binding). `check/check_claims.py` recomputes these counts from `systems.csv`.
