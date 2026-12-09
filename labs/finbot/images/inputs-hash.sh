#!/bin/sh
# Prints one hash over every input of the two lab images: the files acs.Dockerfile copies, the Dockerfile and its
# ignore file, and the FinBot build pin in compose.yaml. lab.sh pulls the published images only when this matches
# images/pinned-inputs, so a checkout whose lab code has moved past the published build builds its own images.
# labs-images.yml prints the same value for the commit it builds, to go in images/pinned-inputs with the digests.
# Working-tree content is hashed, so uncommitted edits count. Prints nothing and exits 1 outside a git checkout.
set -eu
cd "$(dirname "$0")/../../.."
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 1
# Every pattern in the image's ignore file leaves the hash too, so a change to a file the image never holds, such as a
# test, still lets the lab pull. Each pattern excludes the path itself and everything under it.
set --
while IFS= read -r pattern; do
    case $pattern in '' | '#'*) continue ;; esac
    set -- "$@" ":(glob,exclude)$pattern" ":(glob,exclude)$pattern/**"
done < labs/finbot/images/acs.Dockerfile.dockerignore
list=$(git ls-files -- specification/v0.1.0 adapters labs/finbot/cli labs/finbot/viewer labs/finbot/ui \
    labs/finbot/images/acs.Dockerfile labs/finbot/images/acs.Dockerfile.dockerignore \
    labs/finbot/images/claims-requirements.txt labs/finbot/images/entrypoint.sh \
    docs/topics/signature-benchmark.md "$@")
{
    # One git process hashes every file. A file deleted from the working tree fails the hash, so the images build.
    printf '%s\n' "$list" | git hash-object --stdin-paths
    printf '%s\n' "$list"
    # FinBot's image is built from the context, target and contexts in its build section. The image line is left
    # out, because it holds the digest this hash is recorded beside.
    sed -n '/^  finbot:$/,/^    environment:$/p' labs/finbot/compose.yaml | grep -v '^    image:'
} | git hash-object --stdin
