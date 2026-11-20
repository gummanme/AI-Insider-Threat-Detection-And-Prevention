"""Static checks of the manuscript (no LaTeX installation needed).

    python paper/check_manuscript.py

Checks: every \\cite key exists in refs.bib and every entry is cited; every \\ref/\\eqref has a \\label; every \\input and
\\includegraphics file exists; every macro used from generated/numbers.tex is defined; braces and environments balance;
counts remaining \\pending / \\todo markers.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

D = Path(__file__).resolve().parent


def strip_comments(t: str) -> str:
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in t.splitlines())


def main() -> int:
    tex = strip_comments((D / "main.tex").read_text(encoding="utf-8"))
    inputs = re.findall(r"\\input\{([^}]+)\}", tex)
    full = tex
    errors: list[str] = []
    for i in inputs:
        p = D / (i if i.endswith(".tex") else i + ".tex")
        if not p.exists():
            errors.append(f"missing \\input file {p.name}")
        else:
            full += "\n" + strip_comments(p.read_text(encoding="utf-8"))
    bib = (D / "refs.bib").read_text(encoding="utf-8")
    cited = {k.strip() for m in re.findall(r"\\cite\{([^}]*)\}", full) for k in m.split(",")}
    keys = set(re.findall(r"^@\w+\{([^,]+),", bib, re.M))
    errors += [f"undefined citation {k}" for k in sorted(cited - keys)]
    unc = sorted(keys - cited)
    labels = set(re.findall(r"\\label\{([^}]+)\}", full))
    refs = set(re.findall(r"\\(?:ref|eqref)\{([^}]+)\}", full))
    errors += [f"undefined reference {r}" for r in sorted(refs - labels)]
    for g in re.findall(r"\\includegraphics(?:\[[^]]*\])?\{([^}]+)\}", full):
        if not (D / g).exists():
            errors.append(f"missing figure {g}")
    nums = D / "generated" / "numbers.tex"
    defined = set(re.findall(r"\\newcommand\{\\(\w+)\}", nums.read_text(encoding="utf-8"))) if nums.exists() else set()
    defined |= set(re.findall(r"\\newcommand\{\\(\w+)\}", tex))
    used = set(re.findall(r"\\([TU][A-Z][A-Za-z]*|Grid[A-Za-z]+|Rand[A-Za-z]+|Rp[A-Za-z]+|Group[A-Za-z]+|Lat[A-Za-z]+|Hw[A-Za-z]+|EtoE[A-Za-z]+|High[A-Za-z]+|Budget|Sessions|MalSessions)\b", full))
    std = {"TeX", "Theta"}
    errors += [f"undefined number macro \\{u}" for u in sorted(used - defined - std)]
    if full.count("{") != full.count("}"):
        errors.append(f"unbalanced braces: {{={full.count('{')} }}={full.count('}')}")
    for env in set(re.findall(r"\\begin\{(\w+\*?)\}", full)):
        b, e = len(re.findall(r"\\begin\{" + re.escape(env) + r"\}", full)), len(re.findall(r"\\end\{" + re.escape(env) + r"\}", full))
        if b != e:
            errors.append(f"environment {env}: {b} begin vs {e} end")
    pend = len(re.findall(r"\\pending\{", tex))
    todo = len(re.findall(r"\\todo\{", tex))
    print(f"citations {len(cited)}/{len(keys)} entries; uncited: {unc}")
    print(f"labels {len(labels)}, refs {len(refs)}, inputs {inputs}")
    print(f"remaining \\pending: {pend}, \\todo: {todo}")
    for e in errors:
        print("ERROR", e)
    print("OK" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
