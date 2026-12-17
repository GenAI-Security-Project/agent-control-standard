# Extending CycloneDX

This page defines the normative ACS 0.2 mapping to CycloneDX 2.0-dev. The examples are illustrative.

Explore the current mapping, sample AgBOMs, and use cases in the [AgBOM Viewer](agbom-viewer/index.html).

## Map the canonical AgBOM to CycloneDX 2.0-dev

CycloneDX 2.0-dev is a work in progress. ACS 0.2 targets the [CycloneDX 2.0-dev JSON Schema](https://github.com/CycloneDX/specification/blob/adba3705c606173bcc2ba80969a3a90ae633835e/schema/2.0/cyclonedx-2.0.schema.json) and its referenced schemas at commit `adba3705c606173bcc2ba80969a3a90ae633835e`. Validate exports against that revision.

The export uses `"specFormat": "CycloneDX"` and `"specVersion": "2.0-dev"`. A Guardian that can render this format advertises `cyclonedx-2.0-dev` in `ServerHello.agbom_serializations_supported`. ACS will adopt the `cyclonedx-2.0` token after validating the mapping against the final CycloneDX 2.0 schema. [D-055](../../decisions/index.md#d-055-support-only-cyclonedx-20-in-acs-02)

The Observed Agent sends the canonical AgBOM on the wire. These rules define how an implementation with CycloneDX export support derives a CycloneDX document from that snapshot. The AgBOM Viewer demonstrates the mapping with prepared examples. The `inspect/format-mapping.json` schema governs the mapping. When ACS publishes the 0.2 schemas, it will be available at the [ACS 0.2 mapping schema URL](https://owaspacs.org/schema/v0.2.0/inspect/format-mapping.json).

### Inventory and components

Write one `inventories[]` entry per rendered snapshot. Use `inventories[0].subject` for the agent, with type `application` and the canonical `agent_id` as its `refId`. Copy the agent's name, version, and description when present.

Write one entry per canonical component in `inventories[0].components[]`. Copy `id` to `refId`, and preserve the name and version when supplied. If the agent or a component has no name, use its `refId` as the display name and add `acs:name-is-id` with the string value `"true"`.

| Canonical type | CycloneDX component type |
|---|---|
| `model` | `machine-learning-model` |
| `mcp_server`, `a2a_peer`, `knowledge_source`, `memory_store` | `service` |
| `tool`, `skill` | `application` |
| `agent_capability` | `data` |

Add `acs:kind` with the canonical type to each non-model component. Put a service endpoint in `endpoints[]`. Use `acs:endpoint` for other component endpoints. Copy the skill or capability description to `description`. Put a skill definition's reference and digest in a single `externalReferences[]` entry with `type: distribution`, `url`, and `hashes[]`. Copy the digest value to `content` and map `sha-256` and `sha-512` to `SHA-256` and `SHA-512` in `alg`.

### ACS properties

Use CycloneDX `properties[]` entries with a string `value`. Encode numbers in decimal. Encode arrays and objects as JSON text per [RFC 8785 (JCS)](https://www.rfc-editor.org/rfc/rfc8785.html). Omit properties for absent fields and preserve supplied values, including zero and empty arrays.

| Location | ACS property names |
|---|---|
| Document | `acs:agbom_version`, `acs:generated_at`, `acs:agbom_hash` |
| Subject | `acs:vendor` |
| Component | `acs:provider`, `acs:endpoint`, `acs:kind` |
| Subject or component | `acs:name-is-id` for the display fallback |
| Component registration provenance | `acs:provenance:provenance_id`, `acs:provenance:origin`, `acs:provenance:source_id`, `acs:provenance:derived_from` |
| Model | `acs:model:context_window`, `acs:model:args` |
| A2A peer | `acs:a2a_peer:protocol_version`, `acs:a2a_peer:agent_card_ref` |
| Tool | `acs:tool:capability` |
| Knowledge source | `acs:knowledge_source:source_type`, `acs:knowledge_source:schema_ref` |
| Memory store | `acs:memory_store:scope`, `acs:memory_store:store_type`, `acs:memory_store:path`, `acs:memory_store:window_size` |
| Skill | `acs:skill:declared_capabilities` |

`acs:agbom_hash` copies the hash of the canonical source when present. Provider and vendor properties preserve source labels. Registration provenance records how the component entered the inventory. The Guardian computes trust classification against local policy. CycloneDX output omits that classification. [Instrument §7.1](../instrument/specification.md#71-optional-trust-enum)

### Relationships and changes

When the graph has relationships, use a named `blueprints[]` entry with `modelTypes: ["operational"]`. Each `relationships[]` record uses `ref` for the source component's `refId`. Each `custom[]` entry carries the ACS relationship `type` and its ordered list of target `refId` values in `targets`.

| Canonical source | Canonical field | Custom relationship type |
|---|---|---|
| MCP server | `tools` | `acs:exposes-tool` |
| Skill or agent capability | `tools` | `acs:uses-tool` |
| Skill or agent capability | `mcp_servers` | `acs:uses-mcp-server` |
| Skill or agent capability | `a2a_peers` | `acs:uses-peer` |
| Skill | `models` | `acs:bundles-model` |
| Skill | `composed_skills` | `acs:may-load-skill` |

For an explicitly empty list, add a property to the source component with the string value `"true"`. Replace the relationship type's `acs:` prefix with `acs:empty:` to get the property name, for example `acs:empty:exposes-tool`. For an absent list, omit both the relationship and the property.

When the inventory changes, derive a new full CycloneDX snapshot from the updated canonical graph. The canonical `agbom/changed` event can carry a full snapshot or a diff in `added[]`, `removed[]`, and `changed[]`.

### Current export limitations

The canonical ACS schema accepts some values that have no lossless representation in the pinned CycloneDX 2.0-dev schema. The limits below come from the CycloneDX target.

- CycloneDX requires each `refId` to be unique within the output document and to be a nonempty string outside the reserved `urn:cdx:` prefix.
- CycloneDX limits version strings to 1024 characters and skill hash content to hexadecimal strings of supported lengths.
- CycloneDX requires a nonempty list of unique targets per custom relationship. ACS properties preserve explicit empty lists. Duplicate target IDs have no lossless representation in the mapping.

The canonical document retains source values outside these limits. Native CycloneDX fields carry inventory, reference IDs, service endpoints, and skill distribution references. ACS properties and custom relationship types carry ACS-specific semantics without native CycloneDX fields, including component roles, registration lineage, and which tools an MCP server exposes.

## Examples

The Viewer examples include model AIBOM links (`externalReferences` of type `bom`) as supplemental evidence outside the ACS mapping.

The [sample ACS inventory](agbom-viewer/examples/sample-agbom-v0.1.0.json) and its [CycloneDX export](agbom-viewer/examples/sample-cyclonedx.json) cover all eight canonical component types. The export uses `acs:exposes-tool` from `mcp_server-2` to `tool-3` and `tool-4`.

The Ledger agent's [startup export](agbom-viewer/examples/example-ledger-agent_startup.cdx.json) and [post-discovery export](agbom-viewer/examples/example-ledger-agent_after-discovery.cdx.json) show how tool discovery changes the inventory and the server's outgoing relationship. Use the [Local BOMs guide](agbom_viewer_local.md) to inspect your own files.
