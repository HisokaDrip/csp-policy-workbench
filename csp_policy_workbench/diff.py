import difflib

from .parser import SOURCE_DIRECTIVES, has_keyword, parse, parse_source


def compare(before, after):
    left = parse(before) if isinstance(before, str) else before
    right = parse(after) if isinstance(after, str) else after
    pairs = []
    for i in range(max(len(left), len(right))):
        a = left[i].directives if i < len(left) else {}
        b = right[i].directives if i < len(right) else {}
        changes = []
        for name in dict.fromkeys([*a, *b]):
            old = a.get(name)
            new = b.get(name)
            if old is None and new is not None:
                status = "added"
            elif new is None and old is not None:
                status = "removed"
            elif set(old) != set(new):
                status = "changed"
            else:
                status = "unchanged"
            old_list = old or []
            new_list = new or []
            added = [v for v in new_list if v not in old_list]
            removed = [v for v in old_list if v not in new_list]
            notes = []
            if status == "removed" and name in SOURCE_DIRECTIVES:
                notes.append("Removing this directive may expose fallback behavior or remove the restriction.")
            if name in SOURCE_DIRECTIVES:
                strict_script = name in ("script-src", "script-src-elem", "script-src-attr") and has_keyword(new_list, "strict-dynamic")
                for v in added:
                    s = parse_source(v)
                    if strict_script and (v == "*" or s.kind in ("scheme", "host")):
                        continue
                    if v.lower() in ("'unsafe-inline'", "'unsafe-eval'", "*") or (
                        s.kind == "scheme" and s.scheme in ("http", "https", "data", "blob")
                    ):
                        notes.append(f"Added broad or unsafe source: {v}")
            changes.append({
                "directive": name,
                "status": status,
                "before": old,
                "after": new,
                "added": added,
                "removed": removed,
                "notes": notes,
            })
        disposition_changed = (
            i < len(left) and i < len(right)
            and left[i].report_only != right[i].report_only
        )
        pairs.append({
            "policy": i + 1,
            "changes": changes,
            "disposition_changed": disposition_changed,
        })

    def lines(policies):
        out = []
        for i, p in enumerate(policies):
            if len(policies) > 1 or p.report_only:
                header = "Content-Security-Policy-Report-Only" if p.report_only else "Content-Security-Policy"
                out.append(f"# {i + 1}: {header}")
            if p.directives:
                out.extend(p.serialize(multiline=True).splitlines())
            else:
                out.append("# empty policy")
        return out

    unified = list(difflib.unified_diff(
        lines(left), lines(right), fromfile="before", tofile="after", lineterm=""
    ))
    counts = {s: 0 for s in ("added", "removed", "changed", "unchanged")}
    for pair in pairs:
        for c in pair["changes"]:
            counts[c["status"]] += 1
    identical = not any(counts[s] for s in ("added", "removed", "changed")) and not any(
        p["disposition_changed"] for p in pairs
    )
    return {
        "identical": identical,
        "policies": pairs,
        "counts": counts,
        "unified": unified,
    }
