# Test the Viewer with the Museum BERT pack

Use the Museum BERT fixture to verify that Local BOMs opens three captures, resolves their linked model AIBOMs, and shows the expected changes between captures. For setup requirements and instructions for your own files, see [Inspect Local BOMs](agbom_viewer_local.md).

## Copy the fixture into local inventory

Run the commands from the ACS repository root. The fixture folder in the checkout contains all 11 files.

PowerShell

```powershell
New-Item -ItemType Directory -Force -Path inventory | Out-Null
Copy-Item -LiteralPath 'tests/agbom_viewer/fixtures/museum-collections-hf-bert' -Destination 'inventory/' -Recurse
```

Bash

```bash
mkdir -p inventory
cp -R tests/agbom_viewer/fixtures/museum-collections-hf-bert inventory/
```

The copy creates `inventory/museum-collections-hf-bert/` with three capture folders, a `models/` folder, the capture index, the model associations, and the standalone kiosk inventory.

## Load the three captures

Start the viewer from the repository root.

```sh
node tools/agbom-viewer/serve.mjs
```

Open `http://127.0.0.1:4173/`, select **Local BOMs**, and choose **Refresh local inventory**. Under **Agent**, select **Museum Collections Assistant (BERT)**.

In **ACS Capture**, select the **Startup** snapshot under **Startup**, then **After discovery** and **Public-hours profile** under **Runtime**. The Viewer reads the labels and phases from the fixture’s `capture-index.json`. Each capture shows its paired **CycloneDX AgBOM · 2.0-dev** export.

## Open each linked model AIBOM

For each capture, set **Focus area** to **Model** and find **Referenced model AIBOM**. Expect **Matching recorded identifier and revision** and confirmation that the CycloneDX BOM-Link matches the document UUID and BOM revision. Select **Open AIBOM JSON** and check the filename in the dialog, the model's `components[0].version`, and the document's top-level `serialNumber` and `version`.

| Capture | AIBOM filename | Model revision | Document UUID | BOM revision |
| --- | --- | --- | --- | --- |
| Startup | `bert-base-uncased-1dbc166c.aibom.json` | `1dbc166c` | `3c20bea3-4ee5-4100-af5a-8d1c8fd1d3f4` | `1` |
| After discovery | `bert-base-uncased-1dbc166c.aibom.json` | `1dbc166c` | `3c20bea3-4ee5-4100-af5a-8d1c8fd1d3f4` | `1` |
| Public-hours profile | `bert-base-uncased-86b5e093.aibom.json` | `86b5e093` | `835698ca-9a84-4627-b65f-88e75313bd8c` | `1` |

The JSON includes the `urn:uuid:` prefix in `serialNumber`. Close the AIBOM dialog before choosing another capture.

## Compare Startup with After discovery

Expand **Compare snapshots**. Set **Baseline** to **Startup** and **Comparison** to **After discovery**. The **Snapshot matrix** shows the ACS changes side by side. Open **Files and capture metadata** to see the source paths.

Expect **Added components (2)** to list **Check exhibit status** and the **Visitor Services Assistant** A2A peer. Expect **Removed components (0)**. BERT stays at `1dbc166c`.

## Compare After discovery with Public hours

Set **Baseline** to **After discovery** and **Comparison** to **Public-hours profile**. Both captures are under **Runtime**.

- **Added components (0)** and **Removed components (1)**. The removed component is **Check exhibit status**.
- **Changed component fields (3)**. Expect **Model revision** to show `1dbc166c` → `86b5e093`, **Registration source** to change to `configuration/models-public-hours.json`, and **Memory window** to show `24` → `0`.
- **Changed typed relationships (2)**. Both **Collections Catalog** and **Answer exhibit questions** show **Removed: Check exhibit status**.
- **Document metadata and agent fields (2)**. The snapshot time changes and **Snapshot hash changed** appears. Expand **Technical details** on the hash row to see both full hashes.

Select **Change brief** to see the same changes grouped by component. Select **Swap snapshots** to compare **Public-hours profile** with **After discovery**. The model revision now goes from `86b5e093` to `1dbc166c`, and both tool reference changes show **Added: Check exhibit status**. Select **Matrix** to return to the side-by-side view.

## Inspect the standalone kiosk inventory

Under **Agent**, choose **Museum Kiosk Assistant**. In **ACS Capture**, select **museum-kiosk.cdx.json** under **Capture phase not recorded**. Set **Focus area** to **Model** and open the referenced AIBOM.
Expect `bert-base-uncased-1dbc166c.aibom.json`, the same pinned document linked
from the Collections Assistant's Startup capture.

Press **Ctrl+C** in the terminal to stop the viewer.
