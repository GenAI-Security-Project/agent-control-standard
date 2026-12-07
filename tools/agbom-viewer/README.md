# Maintain the AgBOM Viewer

Use Node.js 22 or later. Run every command in this file from the repository root. To inspect your own BOMs, see [Inspect Local BOMs](../../docs/spec/inspect/agbom_viewer_local.md).

## Rebuild the public viewer data

Edit the mapping data and viewer configuration in `tools/agbom-viewer/`. The shared viewer assets and indexed examples live in `docs/spec/inspect/agbom-viewer/`.

After changing the mapping data, field reference, viewer configuration, or indexed examples, regenerate `docs/spec/inspect/agbom-viewer/viewer-data.js` and include it with the input changes.

```sh
node tools/agbom-viewer/build.mjs
```

## Trace the Financial Filings example

The captures describe a simulated deployment of [FinBERT](https://huggingface.co/ProsusAI/finbert).
Their CycloneDX 1.7 model AIBOMs come from the OWASP AIBOM Generator at
[the startup commit](https://huggingface.co/ProsusAI/finbert/commit/39fddf3422cafe65ffd80a12b729a4317c4e1755)
and [the Safetensors update](https://huggingface.co/ProsusAI/finbert/commit/2f829913942c0144ed7b1cb8bcdad3bf8494c3b4).
The publisher reports equivalent outputs after the conversion. The fixture
omits two spurious dataset entries that the generator extracted from prose.
The AIBOMs retain their original document IDs, model identifiers, versions,
and commit links.

## Set up local tests

Run these commands from the repository root in Windows PowerShell. If Node.js is installed in the default Windows location and is missing from `PATH`, add it for the current session.

```powershell
$env:Path = 'C:\Program Files\nodejs;' + $env:Path
```

Install the locked Node dependencies. The Viewer functionality suite also needs the matching headless Chromium. In PowerShell, `npm.cmd` selects the Windows command shim. On macOS or Linux, use `npm`.

```powershell
npm.cmd ci --ignore-scripts --prefix tests/agbom_viewer
npm.cmd --prefix tests/agbom_viewer exec -- playwright install chromium --only-shell
```

For mapping validation, make the schema commits in [viewer.config.json](viewer.config.json) available locally. The CycloneDX repository defaults to a sibling named `cyclonedx-specification`. Set `VIEWER_CDX_REPO` to an absolute path to use a different local Git repository. The test reads pinned Git objects directly. Only the setup fetches missing commits.

```powershell
$pins = Get-Content tools/agbom-viewer/viewer.config.json -Raw | ConvertFrom-Json
$acsPin = $pins.acsCommit
$cdxPin = $pins.targetCommit
$cdxRepo = if ($env:VIEWER_CDX_REPO) { $env:VIEWER_CDX_REPO } else {
    Join-Path (Split-Path $PWD.Path -Parent) 'cyclonedx-specification'
}
git cat-file -e ($acsPin + '^{commit}')
if ($LASTEXITCODE -ne 0) {
    git fetch --no-tags https://github.com/GenAI-Security-Project/agent-control-standard.git $acsPin
    if ($LASTEXITCODE -ne 0) { throw 'Could not fetch the reviewed ACS commit' }
}
if (-not (Test-Path -LiteralPath $cdxRepo)) {
    git init --bare $cdxRepo
    if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the CycloneDX schema repository' }
}
git -C $cdxRepo cat-file -e ($cdxPin + '^{commit}')
if ($LASTEXITCODE -ne 0) {
    git -C $cdxRepo fetch --no-tags --depth=1 https://github.com/CycloneDX/specification.git $cdxPin
    if ($LASTEXITCODE -ne 0) { throw 'Could not fetch the pinned CycloneDX commit' }
}
```

## Run the two suites

```powershell
npm.cmd --prefix tests/agbom_viewer run test:mapping
npm.cmd --prefix tests/agbom_viewer run test:viewer
npm.cmd --prefix tests/agbom_viewer test
```

- **ACS → CycloneDX mapping validation** checks the checkout’s AgBOM schemas against the reviewed ACS baseline. It validates the ACS source and CycloneDX export in each shipped pair against the schema pins. It checks rule semantics and prints covered and uncovered rule IDs. The rule-link and bundle freshness tests report separately.
- **Viewer use cases and functionality** checks public and offline evidence, filter reset and exact downloads, agent and session comparison defaults, split-folder pairing, refresh, and AIBOM links with identical or conflicting copies.
- **Both suites** run in one Node test invocation and report both results even when a test fails.

Before submitting a PR, run mapping validation for ACS schema, mapping, or shipped example changes. Run both suites for Viewer changes. The individual checks remain available.

```powershell
node tools/agbom-viewer/build.mjs --check
node --test --test-reporter=spec tests/agbom_viewer/evidence.test.mjs tests/agbom_viewer/server.test.mjs
node --test --test-reporter=spec tests/agbom_viewer/browser.test.mjs
```

Run the agent selection, split-folder matching, and AIBOM copy regressions directly from the repository root.

```powershell
node --test --test-reporter=spec --test-name-pattern='Agent and Capture scope|AIBOM links collapse|pairs split inventory folders' tests/agbom_viewer/browser.test.mjs tests/agbom_viewer/server.test.mjs
```

## Choose test inputs

The [public example index](../../docs/spec/inspect/agbom-viewer/examples/index.json) supplies every pair for the 54 mapping rules.
It lists the Sample AgBOM, both Ledger captures, and both Financial Filings captures.
The suite reads the source JSON files directly and checks that each rule cites a shipped export that exercises it.

Schema boundary tests clone the Sample AgBOM pair before changing IDs, versions, or digests.
The Ledger captures exercise comparison and read-only inventory discovery.
Developer Support event files exercise snapshot matching and diff corroboration.
Use small in-memory or temporary fixtures for focused regressions such as empty inventories and invalid exports.
The checked-in Museum BERT pack supplies the Local BOMs smoke test.

## Read a schema drift failure

The mapping suite prints both pins from the config. A drift message names the changed schema and JSON Pointer, shows the reviewed and candidate constraints, and lists affected rule IDs when available. `Unresolved ACS schema pointer` identifies a stale rule link. `Mapping decision needed` identifies a new field without a rule. Review the mapping and shipped examples before updating the baseline pin.

The negative controls edit temporary schema and fixture copies. They demonstrate schema-only drift and rejection by a referenced CycloneDX schema, while leaving checkout inputs and the generated bundle in place.

The model layout, mixed-document discovery, BOM-Link, and relationship comparison checks run on the merged [PR #691](https://github.com/GenAI-Security-Project/agent-control-standard/pull/691) behavior. The server and browser suites exercise the [PR #692](https://github.com/GenAI-Security-Project/agent-control-standard/pull/692) inventory limits at the 100-file and 1 MiB boundaries, including automatic notices and recovery after refresh.

## Run the Museum smoke tests

The Viewer suite runs the BERT smoke test against the checked-in fixture. Run it by itself from the repository root.

```powershell
node --test --test-reporter=spec --test-name-pattern='^Museum BERT' tests/agbom_viewer/browser.test.mjs
```

The [Museum BERT testing guide](../../docs/spec/inspect/agbom_viewer_museum.md) gives the manual steps and expected results. Set `VIEWER_MUSEUM_BERT_PACK` to test a different copy of the same fixture.

For the optional synthetic Museum smoke test, set `VIEWER_MUSEUM_PACK` to the directory containing that pack's `capture-index.json`, `model-associations.json`, and capture folders. If the pack is in the neighboring Viewer checkout, run the following commands.

```powershell
$env:VIEWER_MUSEUM_PACK = (Resolve-Path '..\agbom-mapping-viewer\inventory\museum-collections-test').Path
node --test --test-reporter=spec --test-name-pattern='^Museum captures' tests/agbom_viewer/browser.test.mjs
Remove-Item Env:VIEWER_MUSEUM_PACK
```

The smoke test opens all three Museum captures, checks their linked model AIBOMs, and verifies the differences from startup to discovery and from discovery to public hours. It skips by default when `VIEWER_MUSEUM_PACK` is unset.
