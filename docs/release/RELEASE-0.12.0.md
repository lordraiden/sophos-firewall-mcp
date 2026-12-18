# Release 0.12.0 — publish a WAN service in one call

**Status:** prepared for publication — the owner requested this release on 2026-12-18.
**Previous release:** 0.11.0 (the catalog stops publishing `outputSchema` by default).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371**.

## 1. Release notes

### 1.1 Summary

Publishing a service on a WAN interface is not one rule. It is a **DNAT rule** that translates the
public destination to an internal host, plus an **accepting firewall rule** that admits the traffic
before the translation happens. The two must agree on four things — the inbound interface, the
interface's system object (`#PortN`), the source zone and the **internal destination zone** — and the
appliance checks none of them. A firewall rule aimed at the translated address, or one placed in the
WAN zone, simply never matches: the NAT table looks correct and the traffic is dropped.

0.12.0 adds **`publish_wan_service`**, a composite that writes that pair from one description of the
service and refuses to write until every object it names exists. It also closes the smaller defects
around the same workflow:

- **`firewall_rule_list(view="order")`** reads a whole rule base's evaluation order in one page,
  without the match references `view="summary"` keeps;
- **`nat_rule_list`** stops publishing a false `position` on a filtered page;
- **`nat_rule_create`/`update`** reject the `linkedFirewallRule`-without-translation shape (an inert
  all-ANY rule) and check that the rules and services they reference exist before writing;
- **`audit_firewall_rules`** stops flagging the unlinked DNAT rules that a publication legitimately
  creates.

The default catalog is now **113 tools / 263,242 bytes** (+8,808, +3.5% over 0.11.0).

### 1.2 Behaviour changes

**B1 — new tool and new view.** `publish_wan_service` (nat domain, high risk, IPv4) and
`firewall_rule_list(view="order")` are additive: no existing tool, argument or result changes.

**B2 — `nat_rule_list` publishes `null` positions on a filtered page.** A list filtered by
`nameContains`/`nameNotEquals` used to report `(page-1)*page_size + index + 1`, which is the rank
inside the filtered sequence, not the rule base's evaluation position. It now reports `null`, the
decision `firewall_rule_list` took in #97. A caller that relied on the (wrong) number must list
without a filter.

**B3 — `nat_rule_create`/`nat_rule_update` validate more.** A create with `linked_firewall_rule`
but neither `translated_destination` nor `translated_service` is rejected before any request; a
referenced firewall rule or `translated_service` object that does not exist is rejected with a
`does not exist` error instead of reaching the appliance. A create or update that was accepted before
because the appliance tolerated the reference still succeeds when the object exists.

**B4 — `audit_firewall_rules` no longer reports unlinked NAT rules.** `nat-without-rule` reported a
null `linkedFirewallRule` as a medium/low finding. An inbound DNAT publication and a plain
source-NAT rule are standalone rules — the lab appliance's five real publications all carry a null
link — so the check now reports only a link that names a rule absent from the scanned rule base. A
deployment that filtered on `nat-without-rule` will see fewer findings, and they will now be real
broken pairings.

### 1.3 What is new

- **`publish_wan_service`** (`tools/nat_rules.py`, `models/nat.py`): resolves the WAN interface (it
  must be in a zone of type `wan`), derives `#PortN` from its `hardwareName`, validates the published
  service, the optional internal service and the internal IPv4 host object, resolves the destination
  zone from the interface network that contains the host address (or takes `destination_zone`), and
  refuses the WAN zone as the destination. `apply=false` (default) returns the plan: the resolved
  objects, the ports, both bodies and the expected match. `apply=true` creates the firewall rule,
  then the DNAT rule; a definitive rejection of the DNAT create deletes the firewall rule again, and
  a transport timeout is reported as an unknown outcome without a rollback. Both rules are created
  with the same `enabled` state; neither carries a `linkedFirewallRule`.
- **`firewall_rule_list(view="order")`** (`tools/firewall_rules.py`, `models/firewall.py`): the
  ordering projection — `position`, `name`, `ipFamily`, `enabled`, `action` — with the same position
  contract as the other views (`null` on a filtered list) and `include` rejected.
- **`PublishWanServiceInput`/`PublishWanServiceOutput`** (`models/nat.py`): closed input, and an
  output that returns a summary of each created rule rather than two full rule schemas (a full shape
  measured 546,842 bytes for the catalog and was rejected against the 10% budget).
- **Curated coverage** (`scripts/coverage_curated.yaml`, `docs/API-COVERAGE.md`): the composite, the
  `dnat_publication_pair` live observation and the `rule-hit-counters` accepted regression.
- **`docs/live-evidence/publish-recon-2026-12-18.md`**: the read-only reconstruction of a stored
  publication (both bodies, `#PortN`, the null link) and what it does not prove.

### 1.4 Verification evidence

**Test suite and static analysis (after the version bump):**

| Gate | Result |
|---|---|
| `pytest -q` | **1691 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `scripts/measure_catalog.py` | default 113 tools, **263,242 bytes** |

**Catalog (`scripts/measure_catalog.py`):**

- Default: 113 tools, **263,242 bytes** — input 201,023 / output 0 / descriptions 42,789 / envelope
  19,430. Against 0.11.0's 254,434: **+8,808 (+3.5%)**, the one new tool.
- `--output-schemas`: 113 tools, **537,228 bytes** — output 272,178.
- `management` only: 14 tools, **12,119 bytes** default.
- All seven domains: 127 tools, **275,258 bytes** default.

**Surface:** 113 tools = 74 read-only + 39 mutations; 25 high risk / 14 normal; 3 prompts;
4 resources. The tests pin the tool count, the mutation annotation table, the risk map and the input/
output property counts, so all four were updated deliberately.

**Live evidence:** read-only only. The lab appliance was read on 2026-12-18 to reconstruct the stored
publication pair; no write was performed, and `translatedService` (port translation) remains
contract-tested only. See §1.6.

### 1.5 Upgrade notes

1. **Nothing to configure.** The new tool is additive; the default catalog keeps every existing tool.
2. **A filtered `nat_rule_list` now reports `position: null`.** If you derived a rule's global order
   from a filtered page, list that family without a name filter instead.
3. **`publish_wan_service` is IPv4 only.** IPv6 NAT has a different `translatedDestination` shape and
   is out of this release's scope.
4. **Port translation is validated but not yet exercised on the appliance.** If the appliance
   rejects `translatedService` for a given service pair, the tool reports its message and removes the
   firewall rule it created in the same call; inspect the message before retrying.

### 1.6 Known limitations

- **No hits/verification tool.** The Configuration REST API exposes no per-rule hit counter, traffic
  statistic, session table or firewall-log query, so a publication cannot be confirmed from the API.
  `publish_wan_service` returns the plan, `explain_connectivity` explains which rule should decide
  the flow, and the rule's hits and the traffic log are in the appliance's WebUI. This is recorded as
  an accepted regression (`rule-hit-counters`), not as a missing feature.
- **`translatedService` is contract-derived only.** All 30 NAT rules on the lab appliance have it
  null, and this release performed no write, so the accepted shape and the appliance's validation of
  it are not proven live.
- **The destination zone is derived from the first matching interface.** If the host address falls
  inside more than one interface network, the tool refuses and asks for `destination_zone`.
- **The 0.10.x/0.11.0 limitations are unchanged:** firmware compatibility is limited to the tested
  SFOS 23.0.0 build, the high-risk mutations rely on client-side confirmation, and the default
  catalog publishes no `outputSchema` unless `SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true`.

## 2. Rollback to 0.11.0

The server is stateless: rolling back changes no appliance configuration and no stored data.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.11.0` (use the exact tag, not the `0.11`
   alias).
2. If you run from source, check out `v0.11.0` and reinstall (`uv sync --locked`).
3. **Behaviour that changes on rollback:** `publish_wan_service` and `view="order"` disappear; a
   filtered `nat_rule_list` reports the (wrong) derived position again; a NAT create with a link but
   no translation is accepted again; `nat-without-rule` reports unlinked NAT rules again. Rules
   already created by `publish_wan_service` are ordinary rules and keep working.
4. Tool names, arguments and results of every other tool are identical in both releases.

## 3. Publication checklist

- [x] `pyproject.toml` says `0.12.0`; `uv.lock` records `sophos-firewall-mcp-server` `0.12.0` (the
      project-version line only — no dependency changed).
- [x] `CHANGELOG.md` has the `[0.12.0]` entry; `README.md` reflects 0.12.0 (banner, surface table,
      context cost, publication recipe, domain table); `docs/CATALOG-SIZE.md` has the 0.12.0
      measurements; `docs/API-COVERAGE.md` is regenerated; the live-evidence record exists and is
      indexed.
- [x] `docs/release/RELEASE-0.12.0.md` is this document.
- [x] Local gates green on this branch — see the gate record below.
- [ ] CI green on the merge commit.
- [ ] Tag `v0.12.0` on the merge commit; the Docker workflow publishes `0.12.0`, `0.12` and
      `latest`.
- [ ] GitHub release with these notes.
- [ ] Post-publish: image tags present; the container build and STDIO smoke test ran green in CI.

**Gate record (this branch, after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.12.0` |
| `pytest -q` | **1691 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |
| `scripts/measure_catalog.py` | default 113 tools, **263,242 bytes** |
| `scripts/measure_catalog.py --output-schemas` | 113 tools, **537,228 bytes** |
| `scripts/measure_catalog.py --domains management` | 14 tools, **12,119 bytes** |
| `scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management` | 127 tools, **275,258 bytes** |

## 4. Approval record

**Approved for publication.** On 2026-12-18 the owner asked to execute
[lordraiden/homeserver#1116](https://github.com/lordraiden/homeserver/issues/1116) and publish a new
release, and chose read-only live verification with a temporary lab credential. The release is
published from the `release/0.12.0` merge commit with the annotated tag `v0.12.0` and the GitHub
release body taken from §1.
