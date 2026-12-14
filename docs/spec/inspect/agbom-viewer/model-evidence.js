const agbomModelEvidence = (() => {
  const items = (value) => Array.isArray(value) ? value : [];

  function modelEntries(bom) {
    function visitEntry(entry, path) {
      return [
        ...(entry?.type === 'machine-learning-model' ? [{entry, path}] : []),
        ...visit(entry?.components, [...path, 'components']),
      ];
    }

    function visit(entries, prefix) {
      return items(entries).flatMap((entry, i) => visitEntry(entry, [...prefix, i]));
    }

    const subject = bom.metadata?.component;
    const subjectPath = ['metadata', 'component'];
    const listed = [
      ...visit(subject?.components, [...subjectPath, 'components']),
      ...visit(bom.components, ['components']),
      ...items(bom.inventories).flatMap((inventory, i) => visit(inventory?.components, ['inventories', i, 'components'])),
    ];
    if (subject?.type !== 'machine-learning-model') return listed;
    const duplicates = listed.filter(({entry}) => shareModelReference(subject, entry));
    const subjectEntry = {entry: subject, path: subjectPath};
    const references = modelReferences(subject);
    if (duplicates.every(({entry}) => sameModelIdentity(subject, entry))) {
      if (duplicates.some(({entry}) => references.every((reference) => hasModelReference(entry, reference)))) return listed;
      // Keep the subject's source path when it carries the extra refId.
      const copy = references.length === 2 && duplicates.find(({entry}) =>
        modelReferences(entry).length === 1 && hasModelReference(entry, subject['bom-ref']));
      if (copy) return [subjectEntry, ...listed.filter((candidate) => candidate !== copy)];
    }
    return [subjectEntry, ...listed];
  }

  const uuidPattern = '[\\da-f]{8}(?:-[\\da-f]{4}){3}-[\\da-f]{12}';
  const bomLinkPattern = new RegExp('^(urn:cdx:)(' + uuidPattern + ')/([1-9]\\d*)(?:#(.*))?$', 'i');
  const serialPattern = new RegExp('^urn:uuid:(' + uuidPattern + ')$', 'i');

  function parseBomLink(reference) {
    const match = typeof reference === 'string' && bomLinkPattern.exec(reference);
    if (!match) return undefined;
    const [, , uuid, revision, rawFragment] = match;
    return { reference, uuid, revision, fragment: decodeFragment(rawFragment), rawFragment,
      document: 'urn:cdx:' + uuid + '/' + revision };
  }

  // BOM-Link percent-encodes a bom-ref that holds reserved characters, such
  // as a purl with qualifiers, so the decoded form is the one to compare. A
  // fragment with a malformed escape keeps its document link but names no
  // component (null). resolveReference reads the raw form only as a last
  // resort, in this AIBOM's document.
  function decodeFragment(raw) {
    if (raw === undefined) return undefined;
    try { return decodeURIComponent(raw); } catch { return null; }
  }

  function aibomDocumentLink(bom) {
    const serial = typeof bom?.serialNumber === 'string' && serialPattern.exec(bom.serialNumber);
    if (serial && Number.isInteger(bom.version) && bom.version > 0) return 'urn:cdx:' + serial[1] + '/' + bom.version;
  }

  function aibomReferenceKey(cdxFile, reference, root = '') {
    if (typeof reference !== 'string') return undefined;
    const link = parseBomLink(reference);
    if (link) return link.document.toLowerCase();
    if (!reference || reference.startsWith('/') || /[\\:]/.test(reference)) return undefined;
    const rootPrefix = root ? root + '/' : '';
    if (!cdxFile?.startsWith(rootPrefix)) return undefined;
    const parts = cdxFile.slice(rootPrefix.length).split('/').slice(0, -1);
    for (const part of reference.split('/')) {
      if (part === '..') {
        if (!parts.length) return undefined;
        parts.pop();
      } else if (part && part !== '.') {
        parts.push(part);
      }
    }
    return rootPrefix + parts.join('/');
  }

  function draftInventoryIndices(cdx, agentId) {
    const inventories = items(cdx?.inventories);
    const matches = inventories.flatMap((inventory, index) => inventory?.subject?.refId === agentId ? [index] : []);
    if (matches.length) return matches;
    return inventories.length === 1 && inventories[0]?.subject?.refId == null ? [0] : [];
  }

  function cdxComponentKind(component) {
    return items(component?.properties).find((property) => property?.name === 'acs:kind')?.value ??
      (component?.type === 'machine-learning-model' ? 'model' : undefined);
  }

  function bomReferenceKey(value) {
    if (typeof value !== 'string') return value;
    return value.replace(bomLinkPattern, (_, prefix, uuid, revision, fragment) =>
      prefix + uuid.toLowerCase() + '/' + revision + (fragment === undefined ? '' : '#' + fragment));
  }

  function sameBomReference(before, after) {
    return bomReferenceKey(before) === bomReferenceKey(after);
  }

  const gitSha1 = /^[\da-f]{7,40}$/i;
  const revisionKey = (value) => typeof value === 'string' && (gitSha1.test(value) || /^[\da-f]{64}$/i.test(value))
    ? value.toLowerCase() : value;

  function packageIdentity(value) {
    if (typeof value !== 'string') return {};
    const match = /^pkg:huggingface\/([^@?#]+)(?:@([^?#]+))?(?:[?#].*)?$/i.exec(value);
    if (match) return { id: match[1], revision: match[2], source: 'Hugging Face' };
    const packageRef = /^(pkg:[a-z][a-z0-9.+-]*\/[^@?#]+)(?:@([^?#]+))?(?:[?#].*)?$/i.exec(value);
    return packageRef ? { id: packageRef[1], revision: packageRef[2] } : {};
  }

  function repositoryName(value) {
    return typeof value === 'string' && /^[\w.-]+\/[\w.-]+$/.test(value) ? value : undefined;
  }

  function modelReferences(entry) {
    return [entry['bom-ref'], entry.refId].filter((value) => typeof value === 'string' && value !== '');
  }

  function hasModelReference(entry, target) {
    const link = parseBomLink(target);
    return modelReferences(entry).some((reference) => sameBomReference(reference, target) ||
      (link?.fragment && sameWholeLink(reference, link)));
  }

  const isParsedLink = (value) => typeof value?.reference === 'string' && typeof value?.document === 'string';

  // Two whole links are the same when their documents match and their
  // decoded fragments are equal.
  function sameWholeLink(value, link) {
    const other = parseBomLink(value);
    return !!other?.fragment && sameBomReference(other.document, link.document) && other.fragment === link.fragment;
  }

  // The one place a reference becomes model entries, so a component BOM-Link
  // and an association selector are judged by the entry they name, never by
  // how each spells it. A BOM-Link names every entry whose bom-ref or refId
  // is the same whole link, compared decoded on both sides, and, in this AIBOM's
  // document, every entry its decoded fragment names. All of those count, so
  // two entries the decoded link could mean surface as ambiguous. In this
  // document the raw fragment is a last resort, read only when nothing
  // decoded matched, for a producer that wrote a literal "%" into a bom-ref.
  // A plain selector falls back to decoded fragments of recorded whole links
  // only when no model reference matches it exactly.
  function resolveReference(entries, reference, document) {
    if (typeof reference !== 'string' && !isParsedLink(reference)) return [];
    const link = typeof reference === 'string' ? parseBomLink(reference) : reference;
    if (!link) {
      const exact = entries.filter(({entry}) => modelReferences(entry).some((value) => sameBomReference(value, reference)));
      return exact.length ? exact : entries.filter(({entry}) => modelReferences(entry).some((value) =>
        parseBomLink(value)?.fragment === reference));
    }
    // A link with no fragment, or an empty one, names a document, never a component.
    if (!link.fragment) return [];
    const inDocument = sameBomReference(link.document, document);
    const named = entries.filter(({entry}) => modelReferences(entry).some((value) => sameWholeLink(value, link) ||
      (inDocument && sameBomReference(value, link.fragment))));
    if (named.length || !inDocument) return named;
    return entries.filter(({entry}) => modelReferences(entry).some((value) => sameBomReference(value, link.rawFragment)));
  }

  function referenceTargetsAibom(entries, link, document) {
    return sameBomReference(link.document, document) || resolveReference(entries, link, document).length > 0;
  }

  // Two entries share a reference when one of their references is equal, or
  // is the same whole BOM-Link after decoding, the comparison resolveReference
  // uses, so the conflict check groups entries the way a link does.
  function shareModelReference(left, right) {
    return modelReferences(left).some((reference) => hasModelReference(right, reference));
  }

  function upstreamEvidence(entry, path) {
    return items(entry.externalReferences).flatMap((reference, i) => {
      if (typeof reference?.url !== 'string') return [];
      const match = /^https:\/\/huggingface\.co\/([^/]+\/[^/]+)\/commit\/([\da-f]{40})\/?$/i.exec(reference.url);
      return match ? [{ id: match[1], revision: match[2], path: [...path, 'externalReferences', i, 'url'] }] : [];
    });
  }

  function purlKey(value) {
    return packageIdentity(value).revision
      ? value.replace(/@([^?#]+)(?=[?#]|$)/, (_, revision) => '@' + revisionKey(revision))
      : value;
  }

  const identityFact = (source, label, value, path) => ({source, label, value, path});
  const aibomFact = (label, value, path) => identityFact('aibom', label, value, path);
  const associationFact = (label, value, field) => identityFact('association', label, value, [field]);
  const acsFact = (label, value, field) => identityFact('acs', label, value, [field]);

  const identityFields = [
    ['name', 'Model name', (value) => value],
    ['group', 'Model group', (value) => value],
    ['purl', 'Model PURL', purlKey],
    ['version', 'Model revision', revisionKey],
  ];
  const commitKeys = (commits) => new Set(commits.map(({id, revision}) => id + '@' + revisionKey(revision)));
  function sameCommits(left, right) {
    const a = commitKeys(left);
    const b = commitKeys(right);
    return a.size === b.size && [...a].every((commit) => b.has(commit));
  }

  function sameModelIdentity(left, right) {
    return identityFields.every(([field, , key]) => key(left[field]) === key(right[field])) &&
      sameCommits(upstreamEvidence(left, []), upstreamEvidence(right, []));
  }

  function upstreamCommitFact(aibom, {path}) {
    return aibomFact('Upstream commit URL', path.reduce((value, key) => value[key], aibom), path);
  }

  function distinctIdentityEvidence(aibom, candidates) {
    const facts = identityFields.flatMap(([field, label, key]) =>
      new Set(candidates.map(({entry}) => key(entry[field]))).size > 1
        ? candidates.map(({entry, path}) => aibomFact(label, entry[field], [...path, field])) : []);
    if (candidates.some(({upstreamCommits}) => !sameCommits(upstreamCommits, candidates[0].upstreamCommits))) {
      facts.push(...candidates.flatMap(({path, upstreamCommits}) => upstreamCommits.length
        ? upstreamCommits.map((commit) => upstreamCommitFact(aibom, commit))
        : [aibomFact('Upstream commit URL', undefined, [...path, 'externalReferences'])]));
    }
    return facts;
  }

  function componentReferenceEvidence({entry, path}) {
    return ['bom-ref', 'refId'].flatMap((field) => entry[field]
      ? [aibomFact('Model ' + field, entry[field], [...path, field])] : []);
  }

  const linkFact = ({reference, path}) => identityFact('cdx', 'Component BOM-Link', reference, path);

  function inspectModelIdentity(model, association, componentLinks = []) {
    const {record, aibom} = association;
    if (!record.aibom && !association.aibomFile) return { status: 'No AIBOM supplied' };
    if (!aibom) return { status: 'AIBOM reference supplied but unavailable' };
    const selector = record.aibomComponentRef;
    const entries = modelEntries(aibom);
    const document = aibomDocumentLink(aibom);
    const named = (reference) => resolveReference(entries, reference, document);
    const noDocument = 'The AIBOM has no urn:uuid serial number with a positive integer version, so a BOM-Link cannot name its document.';
    const targetsAibom = (link) => referenceTargetsAibom(entries, link, document);
    const links = componentLinks.filter(targetsAibom);
    if (componentLinks.length && !links.length) {
      return { status: 'Mismatch', detail: document
        ? 'The component BOM-Link points to a different document UUID or BOM revision.' : noDocument };
    }
    const selectorLink = typeof selector === 'string' ? parseBomLink(selector) : undefined;
    if (selectorLink && !targetsAibom(selectorLink)) {
      return { status: 'Mismatch', detail: document
        ? 'The association component reference points to a different document UUID or BOM revision.' : noDocument,
        disagreements: [associationFact('Association component reference', selector, 'aibomComponentRef'), ...links.map(linkFact)] };
    }
    // A selector comes from a JSON file, so only a string can name an entry.
    const selected = !selector ? entries : typeof selector === 'string' ? named(selector) : [];
    const linked = new Set(links.flatMap(named));
    const matches = links.length ? entries.filter((candidate) => linked.has(candidate)) : selected;
    const conflicts = new Set();
    for (const match of matches) {
      for (const candidate of entries) {
        if (match !== candidate && shareModelReference(match.entry, candidate.entry) && !sameModelIdentity(match.entry, candidate.entry)) {
          conflicts.add(match);
          conflicts.add(candidate);
        }
      }
    }
    if (conflicts.size) {
      const candidates = entries.filter((candidate) => conflicts.has(candidate)).map(({entry, path}) =>
        ({entry, path, upstreamCommits: upstreamEvidence(entry, path)}));
      return { status: 'Mismatch', detail: 'Model entries share a BOM reference but record different identity fields.',
        candidates, disagreements: distinctIdentityEvidence(aibom, candidates) };
    }
    const selectorFact = associationFact('Association component reference', selector, 'aibomComponentRef');
    if (matches.length > 1 || (!matches.length && !selector && !links.length)) {
      return { status: 'Insufficient evidence', detail: matches.length
        ? 'Multiple machine-learning-model entries match.' : 'No matching machine-learning-model entry.' };
    }
    if (!matches.length) {
      return { status: 'Mismatch', detail: links.length
        ? 'The BOM-Link fragment does not identify a machine-learning-model entry.' : 'No matching machine-learning-model entry.',
        disagreements: [
          ...(links.length ? links.map(linkFact) : [selectorFact]),
          ...(entries.length === 1 ? componentReferenceEvidence(entries[0]) : []),
        ] };
    }
    const {entry, path} = matches[0];
    if (links.length && selector && !selected.includes(matches[0])) {
      return { status: 'Mismatch', detail: 'The BOM-Link fragment and the local association identify different model components.',
        disagreements: [selectorFact, ...links.filter((link) => named(link).includes(matches[0])).map(linkFact)] };
    }
    const refField = entry['bom-ref'] == null ? 'refId' : 'bom-ref';
    const ref = packageIdentity(entry[refField]);
    const purl = packageIdentity(entry.purl);
    const declared = typeof record.identifier === 'string' ? packageIdentity(record.identifier).id ?? record.identifier : undefined;
    const acsName = repositoryName(model.name);
    const expected = declared ?? acsName;
    const identifier = purl.id ?? ref.id;
    const upstreamCommits = upstreamEvidence(entry, path);
    const facts = { entry, path, expected, identifier, source: purl.source ?? ref.source, upstreamCommits };
    const acsNameFact = acsFact('Model identifier', acsName, 'name');
    const declaredFact = associationFact('Model identifier', declared, 'identifier');
    const observed = [
      aibomFact('Model identifier in PURL', purl.id, [...path, 'purl']),
      aibomFact('Model identifier in ' + refField, ref.id, [...path, refField]),
    ].filter(({value}) => value);
    const recordedRevisions = [
      acsFact('Model revision', model.version, 'version'),
      associationFact('Model revision', record.revision, 'revision'),
    ].filter(({value}) => typeof value === 'string' && value);
    const observedRevisions = [
      aibomFact('Model revision', entry.version, [...path, 'version']),
      aibomFact('Model revision in PURL', purl.revision, [...path, 'purl']),
      aibomFact('Model revision in ' + refField, ref.revision, [...path, refField]),
    ].filter(({value}) => typeof value === 'string' && value);
    const disagreements = new Set();
    if (declared && acsName && declared !== acsName) {
      disagreements.add(acsNameFact);
      disagreements.add(declaredFact);
    }
    const identifierEvidence = [declared == null ? acsNameFact : declaredFact, ...observed].filter(({value}) => value);
    if (new Set(identifierEvidence.map(({value}) => value)).size > 1) {
      identifierEvidence.forEach((fact) => disagreements.add(fact));
    }
    const revisionEvidence = [...recordedRevisions, ...observedRevisions];
    if (new Set(revisionEvidence.map(({value}) => revisionKey(value))).size > 1) {
      revisionEvidence.forEach((fact) => disagreements.add(fact));
    }
    for (const commit of upstreamCommits) {
      const observedId = observed[0];
      const observedRevision = observedRevisions[0];
      const differentId = observedId && commit.id !== observedId.value;
      const differentRevision = observedRevision && gitSha1.test(observedRevision.value) &&
        !revisionKey(commit.revision).startsWith(revisionKey(observedRevision.value));
      if (differentId) disagreements.add(observedId);
      if (differentRevision) disagreements.add(observedRevision);
      if (differentId || differentRevision) disagreements.add(upstreamCommitFact(aibom, commit));
    }
    if (disagreements.size) {
      return { ...facts, status: 'Mismatch', detail: 'Recorded model identifiers or revisions disagree.', disagreements: [...disagreements] };
    }
    if (!expected || !observed.length || !recordedRevisions.length || !entry.version) {
      return { ...facts, status: 'Insufficient evidence', detail: 'A comparable repository identifier and recorded model revision are needed on both sides.' };
    }
    return { ...facts, status: 'Matching recorded identifier and revision' };
  }

  return { aibomDocumentLink, aibomReferenceKey, cdxComponentKind, draftInventoryIndices, inspectModelIdentity,
    modelEntries, parseBomLink, referenceTargetsAibom, resolveReference, sameBomReference };
})();

if (typeof module === 'object' && module.exports) module.exports = agbomModelEvidence;
