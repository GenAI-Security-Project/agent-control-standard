# ACS conformance claim

One page. Copy it once per implementation, fill every cell, publish the filled copy where a
reader can fetch it unchanged.

## 1. Claim header

| Field | Value |
|---|---|
| Implementation under test | `<name and version>` |
| Specification version claimed against | `v0.1.0` |
| Release the claim was tested against | `<release tag, such as v0.1.5>` at `<full commit SHA>` |
| Date of claim | `<date>` |
| Claimant | `<organisation or individual>` |
| Published at | `<URL that resolves to fixed bytes>` |
| SHA-256 of this filled copy, computed with the digest replaced by the literal `<digest>` | `<digest>` and `<filename it belongs to>` |

The specification version names the schema namespace, and each release can change the
schemas at the `v0.1.0` URIs in place. Name the release by tag and full commit SHA so a reader
knows which bytes you tested against. A tag can move, and `version.txt` has disagreed with the
latest tag before. A full SHA is computed from the bytes and cannot name
anything else.

## 2. Trust topology

| Field | Value |
|---|---|
| Who operates the Observed Agent | `<party>` |
| Who operates the Guardian | `<party>` |
| Same party operates both | `<yes / no>` |
| If no, which profile carries integrity beyond the shared secret | `<acs-crypto / acs-audit / none, and why>` |

This block is not optional and it is not a formality. ACS-Core's baseline integrity is
HMAC-SHA256 with an HKDF-derived per-session key from deployment-provided key material. It is
symmetric, so it authenticates possession of that key but cannot give the non-repudiation and
external verifiability that ACS-Crypto adds. Both ends hold the same key, so a signed decision
is not attributable to the Guardian against the Observed Agent (§8.6).

Two deployments can fill the rest of this page identically and truthfully while one operates
both ends and the other governs a customer's agents behind an independently operated Guardian.
The second is making a much weaker claim, and without this block the page does not show it.

## 3. Profile matrix

One row per profile, one column per role. The unit is the profile times the role, not the
deployment: `profiles_supported` is declared by the Observed Agent in ClientHello and
`profiles_accepted` by the Guardian in ServerHello, so a profile active at one end and not
claimed at the other is a normal outcome of per-session negotiation, not an inconsistency.

Every cell carries a state token and, where the state is not `EXERCISED`, a reason code from
section 4. **A blank cell is not a claim of any kind and voids the row.**

| Profile | Observed Agent (`profiles_supported`) | Guardian (`profiles_accepted`) |
|---|---|---|
| `acs-core` | | |
| `acs-trace` | | |
| `acs-inspect` | | |
| `acs-inspect-dynamic` | | |
| `acs-provenance` | | |
| `acs-crypto` | | |
| `acs-audit` | | |

**States.**

`EXERCISED` the profile is declared and something in the deployment demonstrates it.
`NOT CLAIMED` deliberately not declared. Carries a reason code.
`NOT ESTABLISHED` the claimant cannot say either way from what they have. Carries a reason code.

The third state is the one that disappears when a form offers a checkbox, because an unticked
box reads as the second. A reader who cannot separate a deliberate non-claim from an unmeasured
one sees a clean sheet in both cases.

## 4. Reason codes

Closed vocabulary. One code per non-exercised cell, no free text in the matrix. Free text turns
a one-pager into prose; no reason at all turns it back into a checkbox. A closed list is also
what lets two claims be compared later, which is the property a registry would need.

For `NOT CLAIMED`:

| Code | Meaning |
|---|---|
| `not-implemented` | The methods are not implemented. |
| `not-offered` | The product does not offer this profile. |
| `governed-elsewhere` | The control is provided outside this deployment. |
| `out-of-scope` | Deliberately outside the scope of this claim. |

For `NOT ESTABLISHED`:

| Code | Meaning |
|---|---|
| `no-test` | No test in this run covers it. |
| `no-sink` | The required sink or recorder is not installed. |
| `not-negotiated` | The peer never negotiated the profile in any observed session. |
| `not-observed` | The path exists but no traffic was seen traversing it. |

Anything that does not fit a code above is `NOT ESTABLISHED` plus a note in section 6, not a new
code invented on the page.

## 5. ACS-Core decision posture

Required whenever `acs-core` is `EXERCISED`. ACS-Core requires decisions to be honored, but
deployments may opt into `proceed` when no usable decision is received. Without this
information, a claim cannot distinguish actions allowed by a Guardian decision from actions
that proceeded without one.

| Field | Value |
|---|---|
| Failure posture applied (§6.4): `deny` unless the deployment opted into `proceed`, and `deny` whenever the Guardian declared `on_decision_failure: deny` | `<proceed / deny>` |
| Startup posture on handshake failure (§4.1) | `<proceed / refuse>` |
| Sessions observed in this run | `<n>` |
| Decision failures and refusals recorded, by failure class (`sessionEnd` `summary.decision_failures`) | `<class: n, ...>` |
| Sessions started unguarded after handshake failure | `<n>` |
| Where the decision-failure audit events were recorded | `<Guardian audit / deployment audit log / not recorded>` |

An action permitted by policy and an action permitted because no decision happened are
indistinguishable on the wire and both look like conformance. Section 6.4 requires every
decision failure and refusal to be recorded as an audit event, under either posture, and
`sessionEnd` reports the count for each failure class in `summary.decision_failures`. The count
includes refusals, which block under either posture, so under `proceed` it does not show how
many steps proceeded without a decision. Each audit event records its cause, which tells a
refusal from a decision failure (§6.4). A session started unguarded has no Guardian to receive
that event, so it belongs in the deployment's own log.

## 6. Limits of this claim

State what the claim does not cover, in the claimant's own words. At minimum, any cell marked
`NOT ESTABLISHED`, whether the environment in which the run happened still exists, and who
authored the policy and answered the ASKs.

| Field | Value |
|---|---|
| Policy authorship | `<human-authored / generated / vendor default>` |
| ASK responses during this run | `<human-answered / service-answered / mixed / no ASKs occurred>` |

ACS-Core checks that the channel is authenticated and the Observed Agent honors decisions. It
does not check who wrote the policy or who answered an ASK. A deployment whose policy was
generated and whose ASKs were all answered by a service is fully conformant, and a claim that
stays silent on it lets a reader supply oversight that ACS never checked.

`<free text>`

## 7. What this page is

Quoted from `docs/spec/conformance.md` so that it travels with the claim:

> What "ACS-Core conformant" guarantees: the channel is authenticated and the Observed Agent
> honors the Guardian's decisions on the four MUST-support dispositions (ALLOW, DENY, ASK,
> DEFER). [...] This clause does NOT assert that a deployment's policies are strict, nor that
> the audit chain is tamper-evident against a compromised Guardian (that is the ACS-Crypto and
> ACS-Audit profiles, since the HMAC baseline is symmetric). A permissive Guardian is a
> conformant but permissive deployment, not a violation.

> Who verifies a conformance claim: nobody, in v0.1.0. `profiles_supported` and
> `profiles_accepted` are self-declaration on the wire. No registry of conformant
> implementations exists, and no steward body arbitrates a disputed claim.

This page records what an implementer asserts about itself. A claim form that does not repeat
that limit inside itself will be quoted without it.
