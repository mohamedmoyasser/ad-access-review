# ad-access-review

A Python script that compares two Active Directory group membership exports and prints
what changed: who joined which group, who left, and whether anything moved in a
privileged group.

Exit codes make it usable as a check: `0` nothing changed, `2` ordinary changes, `3` a
privileged group changed.

## The problem

Access reviews run on a calendar, but the data they need does not. "Show me who was added
to Domain Admins since the last review" means exporting group membership twice and
comparing a few hundred rows by eye, which is exactly the kind of comparison people get
wrong.

The two exports also never use the same name form: one lists `CONTOSO\sara.adel`, the
other `sara.adel@contoso.com`, and a third lists the distinguished name. Comparing them as
text produces a list of fake changes.

This script reduces every member to one comparable key, compares the two snapshots, and
prints only the differences.

![Example HTML report](report-example.png)

## What it reports

| Code | Severity | Meaning |
| --- | --- | --- |
| `PRIVILEGED_ADDED` | critical | A member was added to a privileged group (Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account/Server/Backup/Print Operators, Group Policy Creator Owners, Remote Desktop Users) |
| `GROUP_ADDED` | warning | A group exists in the later export and not in the earlier one |
| `GROUP_REMOVED` | warning | A group existed in the earlier export and is missing from the later one |
| `MEMBER_ADDED` | info | A member joined an ordinary group |
| `MEMBER_REMOVED` | info | A member left an ordinary group |
| `PRIVILEGED_REMOVED` | info | A member left a privileged group |

A group that appears or disappears is reported once, at group level, instead of listing
every membership as a change.

## Requirements

Python 3.8 or newer. Nothing else. The script reads two CSV files; it does not connect to
Active Directory.

## Quick start

Export the groups you care about, twice: once at the start of the period and once at the
end. The same command both times, only the file name changes:

```powershell
$groups = 'Domain Admins','Enterprise Admins','Finance Team','Helpdesk','IT Support'
$stamp  = Get-Date -Format 'yyyy-MM-dd'

$groups | ForEach-Object {
    $group = $_
    Get-ADGroupMember -Identity $group -ErrorAction SilentlyContinue |
        Select-Object @{ n = 'Group'; e = { $group } },
                      @{ n = 'Member'; e = { $_.SamAccountName } },
                      @{ n = 'MemberType'; e = { $_.objectClass } }
} | Export-Csv "C:\tools\groups-$stamp.csv" -NoTypeInformation -Encoding UTF8
```

Then compare:

```bash
python3 ad_access_review.py --before groups-2026-10-01.csv --after groups-2026-12-27.csv
```

Try it with the included sample:

```bash
python3 ad_access_review.py --before sample-before.csv --after sample-after.csv --html report.html
```

## Example output

From the included samples (8 groups, fictional accounts):

```
==============================================================================
 Group membership review
==============================================================================
 Before : sample-before.csv (8 groups, 21 memberships)
 After  : sample-after.csv (8 groups, 23 memberships)

 Groups that changed
   GROUP                              BEFORE  AFTER  ADDED  REMOVED
   Domain Admins                           3      4      1        0 *
   Finance Team                            3      4      1        0
   Helpdesk                                3      2      0        1
   Old Project Team                        2      0      0        2
   VPN Users                               0      3      3        0
   (* privileged group)

 Privileged groups in scope: 3, changed: 1

 Findings
   [CRITICAL] PRIVILEGED_ADDED  Domain Admins: Added: CONTOSO\contractor.temp
   [WARNING] GROUP_ADDED  VPN Users: Group was not in the earlier export and now has 3 member(s): check the export, a new group is usually a scope change
   [WARNING] GROUP_REMOVED  Old Project Team: Group had 2 member(s) in the earlier export and is missing now
   [INFO] MEMBER_REMOVED  Helpdesk: Removed: CONTOSO\nada.kamal
   [INFO] MEMBER_ADDED  Finance Team: Added: CONTOSO\omar.said

 Result: 5 finding(s); exit code 3
```

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--before FILE` | required | Earlier export (CSV with a group column and a member column) |
| `--after FILE` | required | Later export, same shape |
| `--json FILE` | none | Also write a machine readable report |
| `--html FILE` | none | Also write a standalone HTML report |
| `--selftest` | off | Run the built-in checks (21 of them) and exit |

Column names are matched loosely: `Group`, `GroupName`, `CN` or `Name` for the group, and
`Member`, `SamAccountName`, `Account`, `User` or `DistinguishedName` for the member. A
`MemberType` column is optional.

## How it compares

- Every member is reduced to a key before comparing: `CONTOSO\sara.adel`,
  `sara.adel@contoso.com` and `CN=Sara Adel,OU=Staff,DC=contoso,DC=com` all become
  `sara adel`. A rename in the export format is not reported as a change.
- Group names are reduced the same way, and a `DOMAIN\Group` prefix is ignored when
  deciding whether a group is privileged.
- Comparison is case-insensitive, which is how Active Directory treats account names.
- A group that only exists in one of the two exports is reported once, as `GROUP_ADDED`
  or `GROUP_REMOVED`, instead of reporting all of its members as changes.
- `--selftest` runs 21 checks: name normalisation for all three formats, the privileged
  list, the finding codes, the exit codes, the row counts and the HTML.

## Limitations

- It compares two files. It does not query AD, so a group that was not in both exports
  cannot be compared.
- Nested groups are reported as members (their `objectClass` is `group`), not expanded.
  A change inside a nested group appears only if you export that group too.
- It reads membership, not permissions. A group that gained a member is not the same as
  that member gaining access somewhere; that is what a permission audit answers.
- The reports list real account names. Treat the CSV, JSON and HTML as internal
  documents.

## License

MIT. See `LICENSE`.
