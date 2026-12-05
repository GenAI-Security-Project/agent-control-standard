# Extending SPDX

SPDX 3.0 is one of the normative AgBOM serializations in ACS 0.2. The canonical AgBOM document is the source of truth, and the Guardian derives SPDX 3.0 JSON-LD from it on request. The `inspect/format-mapping.json` schema governs the mapping. When ACS publishes the 0.2 schemas, it will be available at the [ACS 0.2 mapping schema URL](https://owaspacs.org/schema/v0.2.0/inspect/format-mapping.json).

## Component-type mapping

Each canonical component becomes one SPDX Element node.

| Canonical type | SPDX class | Notes |
|---|---|---|
| `model` | `spdx:AIPackage` | The SPDX 3.0 AI profile's class for models. |
| `tool` | `spdx:SoftwarePackage` | Agent-callable code. |
| `mcp_server` | `spdx:Service` | An endpoint reachable through MCP. |
| `a2a_peer` | `spdx:Service` | A peer agent's endpoint. |
| `knowledge_source` | `spdx:Service` | A datastore or search endpoint. |
| `memory_store` | `spdx:DatasetPackage` | A long-lived state store. |
| `agent_capability` | `spdx:Bundle` | Aggregates the components it references through `CONTAINS` relationships. |
| `skill` | `spdx:SoftwarePackage` | Carries a verified checksum derived from its definition digest, and aggregates the components it references through `CONTAINS` relationships. |

## Relationships

| ACS edge | SPDX relationship |
|---|---|
| `agent_capability.tools[]`, `.mcp_servers[]`, `.a2a_peers[]` | `agent_capability CONTAINS <component>` |
| `skill.tools[]`, `.mcp_servers[]`, `.a2a_peers[]`, `.composed_skills[]` | `skill CONTAINS <component>` |
| `mcp_server.tools[]` | `mcp_server EXPOSES tool` |

AgBOM-level metadata (`agent.agent_id`, `generated_at`, `agbom_hash`) maps to `spdx:CreationInfo` and SPDX Element identifiers.

## Status

Working draft. The mapping file fixes the classes and relationships above. The full SPDX 3.0 JSON-LD bindings are evolving alongside SPDX's AI profile work.
