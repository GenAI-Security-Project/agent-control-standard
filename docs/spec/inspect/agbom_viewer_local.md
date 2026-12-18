# Inspect Local BOMs

Run the AgBOM Viewer from your ACS checkout to inspect your own bills of materials (BOMs). The server reads files in place and listens on the loopback address.

1. Install Node.js 22 or later.
2. Create `inventory/` at the root of the ACS checkout and put your BOMs there. Git ignores this folder and its contents. Use subfolders for captures with identical filenames.
3. Open the ACS checkout in VS Code. In the integrated terminal at the repository root, run:

    ```sh
    node tools/agbom-viewer/serve.mjs
    ```

4. Open `http://127.0.0.1:4173/` in your browser. Select **Local BOMs**, then **Refresh local inventory** after adding or changing files.
5. Press **Ctrl+C** in the terminal to stop the server.

Wait for **Local inventory refreshed.** before reopening an updated BOM. The Viewer keeps your current capture and filters when available.

Each refresh reads up to 100 JSON files under `inventory/`. In each folder it reads the files first, in name order, and then the subfolders. When the limit stops the scan, **Local data notices** names the first skipped file and warns that captures or CycloneDX partners past that point may be missing.

The Viewer also skips each file larger than 1 MiB and reports it separately in **Local data notices**. Move files you do not need out of `inventory/` and refresh to inspect the rest.

## Select an agent and capture

**Agent** lists ACS captures with a nonblank `agent.agent_id` and supported standalone CycloneDX inventories with an identifiable subject. For an ACS capture, the Viewer uses `agent.name` when supplied and falls back to the ID. For a standalone CycloneDX inventory, it uses the subject name and falls back to the subject's `refId`.

Each standalone CycloneDX inventory needs a nonblank `subject.refId`. The Viewer checks for duplicates among the inventory subjects in the same CycloneDX file and reports each inventory with an ambiguous subject ID. Component IDs and subjects in other files can reuse the ID.

ACS captures group by agent ID. Standalone inventories are identified by their source file and position in that file. When agent names collide, the Viewer adds file or ID information to distinguish the choices. **Local data notices** lists the filename and reason for excluded AgBOMs.

Choose **Agent**, then **ACS Capture**. Use **Compare snapshots** above the mapping table to choose a **Baseline** and **Comparison**. The choices stay within the selected agent and, for a capture with a recorded `session_id` or `metadata.session_id`, within that session. Two eligible captures from the same group can be compared.

The Viewer uses `generated_at` for capture order and falls back to file modification time. Open **Files and capture metadata** to see those times. The comparison defaults to the selected capture and its previous eligible capture. For the earliest capture, the Viewer uses the next eligible capture. A single eligible capture appears in both selectors.

ACS capture names come from `capture-index.json` when a label is supplied, or from the filename. The Viewer includes enough of the relative path to distinguish duplicate filenames.

Use the **Snapshot matrix** for a side-by-side comparison, or choose **Change brief** to group changes by component. **Swap snapshots** reverses the direction. Expand **Technical details** for exact change values and **Files and capture metadata** for source paths.

**Sample AgBOM** and **Explore Use Cases** also use **Agent**, **ACS Capture**, and **Compare snapshots**. In the sample, **Review full mapping** opens the selected capture’s mapping. In a mapping table, select **View Rule** for the field’s schema and mapping details.

## Assign capture phases

**Startup**, **Runtime**, and **Capture phase not recorded** are Viewer groups. Empty groups show **None**. The canonical ACS AgBOM document has no stage field.

You can add an optional `phase` to each capture entry in `capture-index.json`. Use lowercase `startup` or `runtime`. Existing indexes can omit the field.

```json
{
  "series": [
    {
      "id": "review",
      "captures": [
        { "file": "capture-01.acs.json", "label": "Initial inventory", "phase": "startup" },
        { "file": "capture-02.acs.json", "label": "Updated inventory", "phase": "runtime" }
      ]
    }
  ]
}
```

An ACS event can supply the phase when its embedded snapshot matches exactly one local ACS capture. A `session_start` snapshot supplies **Startup**. A `renegotiation` snapshot or a full `agbom/changed` snapshot supplies **Runtime**. A diff alone supplies no phase. The Viewer uses filenames, folders, labels, times, and list position only for display or ordering.

When valid evidence disagrees, the capture appears under **Capture phase not recorded** and **Local data notices** reports the conflict. Unsupported phase values are reported and ignored. A capture with no valid evidence also appears under **Capture phase not recorded**.

## Arrange inventory files

When you store several captures in one folder, use a distinct filename stem for each capture. A capture ID or timestamp can make the files easier to identify. Use the same stem for the ACS snapshot and its CycloneDX export, such as `museum-20261201T140000Z.acs.json` and `museum-20261201T140000Z.cdx.json`. You can reuse filenames in separate capture folders.

The Viewer orders ACS snapshots by the `generated_at` timestamp recorded in the snapshot. If that value is missing or invalid, it uses the file’s last-modified time. If you include a timestamp in the filename, keep it consistent with the recorded capture time so the label and ordering agree.

| Layout under `inventory/` | How the Viewer matches files |
| --- | --- |
| Capture and export together | Place `startup.acs.json` beside `startup.cdx.json`. ACS captures can also use `startup.agbom.json` or `startup.json`. Use separate folders for captures with the same filenames. |
| Capture and export in separate folders | With no same-folder match, the Viewer looks for a unique compatible CycloneDX 2.0 or 2.0-dev export. It checks for a shared AgBOM hash, then a matching agent ID and capture time, then a matching filename stem and agent ID. Competing matches appear in **Local data notices**. |
| Standalone CycloneDX inventories | Each eligible inventory has its own **Agent** choice. The inventory appears under **Capture phase not recorded**. |
| Capture labels and model files | An optional `capture-index.json` supplies labels and phases for ACS captures. An optional `model-associations.json` records a capture’s model and its AIBOM. Paths in these files resolve relative to the folder that contains them and must stay inside it. The Viewer ignores paths that start with `/`, contain a backslash or `:`, or have an empty, `.` or `..` segment. |

Open a model AIBOM through its linked AgBOM. Select the agent and capture, set **Focus area** to **Model**, then choose **Open AIBOM JSON** in **Referenced model AIBOM**.

A relative AIBOM link starts in the directory of the CycloneDX AgBOM that records it. For example, `../models/x.aibom.json` in `inventory/captures/startup.cdx.json` resolves to `inventory/models/x.aibom.json`. Each `..` moves up one directory within the same inventory root. The Viewer ignores paths that climb above that root, start with `/`, or contain a backslash or `:`.

**Local data notices** lists the path of each recognized AIBOM that has no link from a local AgBOM.

The Viewer detects model AIBOMs that include library or framework components from their contents. For model AIBOMs that also include data components, use an `.aibom.json` suffix.

A component's BOM-Link counts for an AIBOM when it names that AIBOM's document UUID and BOM revision, or when one of the AIBOM's model entries records that same whole BOM-Link. Its component fragment then selects the model entry with that reference. If one link names an entry and another points to a missing entry in the same AIBOM, the Viewer reports the broken link alongside the valid link's verdict.

A plain component selector looks for an exact model reference first and falls back to the fragment of a recorded whole BOM-Link only when it finds no exact match. When model entries share a reference and disagree, **Mismatch** shows the conflicting values and their sources.

A BOM-Link resolves byte-identical copies across folders as one AIBOM document. If files claim the same document UUID and BOM revision with different bytes, **Conflicting AIBOM copies** lists the paths. **BOM revision** comes from the AIBOM document’s top-level `version`. **Recorded model revision** comes from the model component.

The [public viewer](agbom-viewer/index.html) uses only the bundled examples.

**For contributors.** Run the ACS → CycloneDX mapping validation suite when you change a schema, mapping rule, or fixture. Run that suite and the Viewer use cases and functionality suite when you change the Viewer. See the [maintainer README](https://github.com/GenAI-Security-Project/agent-control-standard/blob/integration/tools/agbom-viewer/README.md) for local commands.

For a manual smoke test with known inputs, follow [Test the Viewer with the Museum BERT pack](agbom_viewer_museum.md).
