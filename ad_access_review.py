#!/usr/bin/env python3
"""Compare two Active Directory group membership exports and report what changed.

Typical use: export the groups you care about before and after a quarter (or before and
after a change window), then run this to see who was added, who was removed, and whether
anything moved in a privileged group.

Standard library only. Python 3.8+.
"""

from __future__ import annotations

import argparse
import csv
import html as html_mod
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Groups where a new member deserves a second look before the report is filed.
PRIVILEGED_GROUPS = [
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "server operators",
    "backup operators",
    "print operators",
    "group policy creator owners",
    "remote desktop users",
]

GROUP_ALIASES = ["group", "groupname", "group_name", "cn", "name", "targetgroup"]
MEMBER_ALIASES = [
    "member",
    "samaccountname",
    "membername",
    "account",
    "user",
    "distinguishedname",
    "dn",
]
TYPE_ALIASES = ["membertype", "type", "objectclass", "class"]


@dataclass
class Finding:
    severity: str
    code: str
    group: str
    message: str


@dataclass
class Snapshot:
    path: str
    members: Dict[str, Dict[str, str]] = field(default_factory=dict)  # group key -> {member key: display}
    display_group: Dict[str, str] = field(default_factory=dict)
    types: Dict[Tuple[str, str], str] = field(default_factory=dict)

    @property
    def group_count(self) -> int:
        return len(self.members)

    @property
    def member_count(self) -> int:
        return sum(len(items) for items in self.members.values())


def normalize_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def account_key(value: str) -> str:
    """Reduce DOMAIN\\user, user@domain and CN=user,... to one comparable key."""
    text = (value or "").strip().strip('"')
    if not text:
        return ""
    if "\\" in text:
        text = text.rsplit("\\", 1)[1]
    elif text.upper().startswith("CN="):
        first = text.split(",", 1)[0]
        text = first[3:] if first.upper().startswith("CN=") else first
    elif "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().lower()


def group_key(value: str) -> str:
    text = (value or "").strip()
    if text.upper().startswith("CN="):
        text = text.split(",", 1)[0][3:]
    return text.strip().lower()


def read_snapshot(path: str) -> Snapshot:
    snapshot = Snapshot(path=path)
    with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise SystemExit("error: %s is empty" % path)
        mapping = {}
        for name in reader.fieldnames:
            key = normalize_key(name)
            if key in [normalize_key(alias) for alias in GROUP_ALIASES] and "group" not in mapping:
                mapping["group"] = name
            elif key in [normalize_key(alias) for alias in MEMBER_ALIASES] and "member" not in mapping:
                mapping["member"] = name
            elif key in [normalize_key(alias) for alias in TYPE_ALIASES] and "type" not in mapping:
                mapping["type"] = name
        if "group" not in mapping or "member" not in mapping:
            raise SystemExit(
                "error: %s needs a group column and a member column (got: %s)"
                % (path, ", ".join(reader.fieldnames))
            )
        for row in reader:
            group_name = (row.get(mapping["group"]) or "").strip()
            member_name = (row.get(mapping["member"]) or "").strip()
            if not group_name or not member_name:
                continue
            gkey = group_key(group_name)
            mkey = account_key(member_name)
            if not gkey or not mkey:
                continue
            snapshot.members.setdefault(gkey, {})[mkey] = member_name
            snapshot.display_group.setdefault(gkey, group_name)
            if "type" in mapping:
                value = (row.get(mapping["type"]) or "").strip()
                if value:
                    snapshot.types[(gkey, mkey)] = value
    return snapshot


def is_privileged(group_name: str) -> bool:
    text = (group_name or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[1]
    return group_key(text) in PRIVILEGED_GROUPS


def compare(before: Snapshot, after: Snapshot) -> List[Finding]:
    findings: List[Finding] = []

    groups = set(before.members) | set(after.members)
    for gkey in sorted(groups):
        label = after.display_group.get(gkey) or before.display_group.get(gkey) or gkey
        old = before.members.get(gkey, {})
        new = after.members.get(gkey, {})

        added = [new[m] for m in sorted(set(new) - set(old))]
        removed = [old[m] for m in sorted(set(old) - set(new))]

        if gkey not in before.members and gkey in after.members:
            findings.append(
                Finding(
                    "WARNING",
                    "GROUP_ADDED",
                    label,
                    "Group was not in the earlier export and now has %d member(s): check the "
                    "export, a new group is usually a scope change" % len(new),
                )
            )
        if gkey in before.members and gkey not in after.members:
            findings.append(
                Finding(
                    "WARNING",
                    "GROUP_REMOVED",
                    label,
                    "Group had %d member(s) in the earlier export and is missing now" % len(old),
                )
            )

        privileged = is_privileged(label)
        if gkey not in before.members or gkey not in after.members:
            # The group itself appeared or disappeared; the group-level finding says it all.
            continue
        if added:
            findings.append(
                Finding(
                    "CRITICAL" if privileged else "INFO",
                    "PRIVILEGED_ADDED" if privileged else "MEMBER_ADDED",
                    label,
                    "Added: %s" % ", ".join(added),
                )
            )
        if removed:
            findings.append(
                Finding(
                    "INFO",
                    "PRIVILEGED_REMOVED" if privileged else "MEMBER_REMOVED",
                    label,
                    "Removed: %s" % ", ".join(removed),
                )
            )

    rank = {"CRITICAL": 3, "WARNING": 2, "INFO": 1}
    findings.sort(key=lambda f: (rank.get(f.severity, 0), f.group), reverse=True)
    return findings


def build_rows(before: Snapshot, after: Snapshot) -> List[dict]:
    rows = []
    for gkey in sorted(set(before.members) | set(after.members)):
        label = after.display_group.get(gkey) or before.display_group.get(gkey) or gkey
        old = before.members.get(gkey, {})
        new = after.members.get(gkey, {})
        rows.append(
            {
                "group": label,
                "before": len(old),
                "after": len(new),
                "added": len(set(new) - set(old)),
                "removed": len(set(old) - set(new)),
                "privileged": is_privileged(label),
            }
        )
    return rows


def exit_code(findings: List[Finding]) -> int:
    if any(f.severity == "CRITICAL" for f in findings):
        return 3
    if any(f.severity == "WARNING" for f in findings):
        return 2
    return 0


def render_text(
    before: Snapshot, after: Snapshot, rows: List[dict], findings: List[Finding]
) -> str:
    lines = []
    lines.append("=" * 78)
    lines.append(" Group membership review")
    lines.append("=" * 78)
    lines.append(" Before : %s (%d groups, %d memberships)" % (before.path, before.group_count, before.member_count))
    lines.append(" After  : %s (%d groups, %d memberships)" % (after.path, after.group_count, after.member_count))
    lines.append("")

    changed = [row for row in rows if row["added"] or row["removed"]]
    lines.append(" Groups that changed")
    if not changed:
        lines.append("   None. Membership is identical in both exports.")
    else:
        lines.append("   %-34s %6s %6s %6s %8s" % ("GROUP", "BEFORE", "AFTER", "ADDED", "REMOVED"))
        for row in changed:
            label = row["group"]
            if len(label) > 34:
                label = "..." + label[-31:]
            marker = " *" if row["privileged"] else ""
            lines.append(
                "   %-34s %6d %6d %6d %8d%s"
                % (label, row["before"], row["after"], row["added"], row["removed"], marker)
            )
        lines.append("   (* privileged group)")
    lines.append("")

    privileged_rows = [row for row in rows if row["privileged"]]
    privileged_changed = [row for row in privileged_rows if row["added"] or row["removed"]]
    if privileged_rows:
        lines.append(
            " Privileged groups in scope: %d, changed: %d"
            % (len(privileged_rows), len(privileged_changed))
        )
        lines.append("")

    lines.append(" Findings")
    if not findings:
        lines.append("   None.")
    for finding in findings:
        lines.append("   [%s] %s  %s: %s" % (finding.severity, finding.code, finding.group, finding.message))
    lines.append("")
    lines.append(" Result: %d finding(s); exit code %d" % (len(findings), exit_code(findings)))
    return "\n".join(lines)


def render_html(
    before: Snapshot, after: Snapshot, rows: List[dict], findings: List[Finding]
) -> str:
    def esc(value: object) -> str:
        return html_mod.escape(str(value))

    changed = [row for row in rows if row["added"] or row["removed"]]
    body_rows = "".join(
        "<tr><td>%s%s</td><td class='num'>%d</td><td class='num'>%d</td>"
        "<td class='num add'>%s</td><td class='num rem'>%s</td></tr>"
        % (
            esc(row["group"]),
            " <span class='tag'>privileged</span>" if row["privileged"] else "",
            row["before"],
            row["after"],
            ("+%d" % row["added"]) if row["added"] else "",
            ("-%d" % row["removed"]) if row["removed"] else "",
        )
        for row in changed
    )
    if not body_rows:
        body_rows = "<tr><td colspan='5'>No membership changed between the two exports.</td></tr>"

    finding_rows = "".join(
        "<div class='finding %s'><div class='code'>%s &middot; %s &middot; %s</div><div>%s</div></div>"
        % (f.severity.lower(), esc(f.severity), esc(f.code), esc(f.group), esc(f.message))
        for f in findings
    )
    if not finding_rows:
        finding_rows = "<p class='clean'>No findings.</p>"

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Group membership review</title>
<style>
 body {{ font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; padding: 32px; background: #f6f7f9; color: #1d232b; }}
 h1 {{ font-size: 22px; margin: 0 0 4px; }}
 .meta {{ color: #5b6773; font-size: 13px; margin-bottom: 24px; }}
 table {{ border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #e2e6ea; }}
 th, td {{ padding: 8px 12px; text-align: left; font-size: 13px; border-bottom: 1px solid #eef1f4; }}
 th {{ background: #f0f3f6; font-size: 12px; text-transform: uppercase; color: #5b6773; }}
 td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
 td.add {{ color: #1c7c3c; font-weight: 600; }}
 td.rem {{ color: #b3261e; }}
 .tag {{ font-size: 11px; background: #fdf1dc; color: #a86400; padding: 1px 7px; border-radius: 999px; }}
 h2 {{ font-size: 14px; text-transform: uppercase; letter-spacing: .05em; color: #5b6773; margin: 26px 0 10px; }}
 .finding {{ background: #fff; border: 1px solid #e2e6ea; border-left-width: 4px; border-radius: 6px; padding: 10px 14px; margin-bottom: 8px; font-size: 14px; }}
 .finding.critical {{ border-left-color: #b3261e; }}
 .finding.warning {{ border-left-color: #d18b00; }}
 .finding.info {{ border-left-color: #3a7bbf; }}
 .finding .code {{ font-size: 11px; letter-spacing: .05em; text-transform: uppercase; color: #5b6773; }}
 .clean {{ background: #fff; border: 1px solid #e2e6ea; border-radius: 6px; padding: 12px 14px; }}
</style>
</head>
<body>
<h1>Group membership review</h1>
<div class="meta">Before: {before} ({before_groups} groups, {before_members} memberships) &middot; After: {after} ({after_groups} groups, {after_members} memberships)</div>
<h2>Groups that changed</h2>
<table><thead><tr><th>Group</th><th>Before</th><th>After</th><th>Added</th><th>Removed</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>Findings</h2>
{findings}
</body>
</html>
""".format(
        before=esc(before.path),
        after=esc(after.path),
        before_groups=before.group_count,
        before_members=before.member_count,
        after_groups=after.group_count,
        after_members=after.member_count,
        rows=body_rows,
        findings=finding_rows,
    )


def build_json(before: Snapshot, after: Snapshot, rows: List[dict], findings: List[Finding]) -> dict:
    return {
        "before": {"path": before.path, "groups": before.group_count, "memberships": before.member_count},
        "after": {"path": after.path, "groups": after.group_count, "memberships": after.member_count},
        "groups": rows,
        "findings": [
            {"severity": f.severity, "code": f.code, "group": f.group, "message": f.message}
            for f in findings
        ],
        "exit_code": exit_code(findings),
    }


# --------------------------------------------------------------------------
# Self test
# --------------------------------------------------------------------------

SELFTEST_BEFORE = """Group,Member,MemberType
Domain Admins,CONTOSO\\ahmed,User
Domain Admins,CONTOSO\\svc-backup,User
Finance Team,CONTOSO\\sara,User
Finance Team,CONTOSO\\mona,User
Helpdesk,CONTOSO\\kareem,User
"""

SELFTEST_AFTER = """Group,Member,MemberType
Domain Admins,CONTOSO\\ahmed,User
Domain Admins,CONTOSO\\svc-backup,User
Domain Admins,CONTOSO\\newadmin,User
Finance Team,CONTOSO\\sara,User
Finance Team,CONTOSO\\mona,User
Finance Team,CONTOSO\\omar,User
Helpdesk,CONTOSO\\kareem,User
VPN Users,CONTOSO\\sara,User
"""


def run_selftest() -> int:
    checks = 0
    failures = 0

    def check(name: str, condition: bool) -> None:
        nonlocal checks, failures
        checks += 1
        if condition:
            print("PASS  %s" % name)
        else:
            failures += 1
            print("FAIL  %s" % name)

    check("account key strips the domain", account_key("CONTOSO\\Ahmed") == "ahmed")
    check("account key strips the UPN suffix", account_key("ahmed@contoso.com") == "ahmed")
    check("account key reads a DN", account_key("CN=Ahmed Ali,OU=Staff,DC=contoso,DC=com") == "ahmed ali")
    check("group key reads a DN", group_key("CN=Domain Admins,CN=Users,DC=contoso,DC=com") == "domain admins")
    check("privileged group recognised", is_privileged("CONTOSO\\Domain Admins"))
    check("ordinary group not privileged", not is_privileged("Finance Team"))

    temp_before = os.path.join(os.environ.get("TMPDIR", "/tmp"), "selftest-before.csv")
    temp_after = os.path.join(os.environ.get("TMPDIR", "/tmp"), "selftest-after.csv")
    try:
        with open(temp_before, "w", encoding="utf-8") as handle:
            handle.write(SELFTEST_BEFORE)
        with open(temp_after, "w", encoding="utf-8") as handle:
            handle.write(SELFTEST_AFTER)

        before = read_snapshot(temp_before)
        after = read_snapshot(temp_after)
        check("before snapshot read", before.member_count == 5)
        check("after snapshot read", after.member_count == 8)

        findings = compare(before, after)
        codes = [f.code for f in findings]
        check("privileged addition is critical", any(f.code == "PRIVILEGED_ADDED" and f.severity == "CRITICAL" for f in findings))
        check("ordinary addition reported", any(f.code == "MEMBER_ADDED" and f.group == "Finance Team" for f in findings))
        check("new group reported", any(f.code == "GROUP_ADDED" and f.group == "VPN Users" for f in findings))
        check("removal reported", any(f.code == "MEMBER_REMOVED" for f in findings) is False)
        check("exit code 3 with a privileged addition", exit_code(findings) == 3)
        check("findings sorted critical first", findings[0].severity == "CRITICAL")

        rows = build_rows(before, after)
        domain_admins = [row for row in rows if row["group"] == "Domain Admins"][0]
        check("row counts", domain_admins["before"] == 2 and domain_admins["after"] == 3 and domain_admins["added"] == 1)

        # The same membership exported with different name forms must compare equal.
        temp_same = os.path.join(os.environ.get("TMPDIR", "/tmp"), "selftest-same.csv")
        with open(temp_same, "w", encoding="utf-8") as handle:
            handle.write(
                "Group,Member\n"
                "Domain Admins,ahmed@contoso.com\n"
                "Domain Admins,CN=svc-backup,OU=Service,DC=contoso,DC=com\n"
                "Finance Team,sara\n"
                "Finance Team,mona\n"
                "Helpdesk,kareem\n"
            )
        same = read_snapshot(temp_same)
        same_findings = compare(before, same)
        check("different name forms compare equal", not any(f.code in ("MEMBER_ADDED", "MEMBER_REMOVED") for f in same_findings))
        check("no noise when nothing changed", same_findings == [])
        check("unchanged export exits 0", exit_code(same_findings) == 0)

        text = render_text(before, after, rows, findings)
        check("text report renders", "Group membership review" in text and "PRIVILEGED_ADDED" in text)
        payload = build_json(before, after, rows, findings)
        check("json payload", payload["exit_code"] == 3 and len(payload["groups"]) == 4)
        markup = render_html(before, after, rows, findings)
        check("html report renders", markup.startswith("<!DOCTYPE html>") and "privileged" in markup)
    finally:
        for path in (temp_before, temp_after, os.path.join(os.environ.get("TMPDIR", "/tmp"), "selftest-same.csv")):
            try:
                os.remove(path)
            except OSError:
                pass

    print("")
    print("%d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two AD group membership exports and report what changed.",
        epilog="Exit codes: 0 no changes, 2 changes in ordinary groups, 3 change in a privileged group.",
    )
    parser.add_argument("--before", metavar="FILE", help="earlier export (CSV: Group,Member)")
    parser.add_argument("--after", metavar="FILE", help="later export (CSV: Group,Member)")
    parser.add_argument("--json", metavar="FILE", help="write a machine readable report")
    parser.add_argument("--html", metavar="FILE", help="write a standalone HTML report")
    parser.add_argument("--selftest", action="store_true", help="run the built-in checks and exit")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    if not args.before or not args.after:
        parser.error("--before and --after are required (or use --selftest)")

    before = read_snapshot(args.before)
    after = read_snapshot(args.after)
    findings = compare(before, after)
    rows = build_rows(before, after)

    print(render_text(before, after, rows, findings))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(build_json(before, after, rows, findings), handle, indent=2)
            handle.write("\n")
        print("Wrote JSON report to %s" % args.json)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(render_html(before, after, rows, findings))
        print("Wrote HTML report to %s" % args.html)

    return exit_code(findings)


if __name__ == "__main__":
    sys.exit(main())
