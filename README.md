# birdtable/.github

This repository holds the organization's profile page: `profile/README.md` and its banner.

The shared CI that used to live here, the `public-text` workflow and the `setup-go-lib` action, now
lives in [birdtable/ci](https://github.com/birdtable/ci), with the presets, the actions and the
change-based selection every birdtable repository calls. A caller moves by changing its `uses:` line:

| Was | Now | Its page |
| --- | --- | --- |
| `birdtable/.github/.github/workflows/public-text.yml@<sha>` | `birdtable/ci/.github/workflows/public-text.yml@main` | [public-text](https://github.com/birdtable/ci/blob/main/docs/public-text.md) |
| `birdtable/.github/.github/actions/setup-go-lib@<sha>` | `birdtable/ci/actions/setup-go-lib@<sha>` | [setup-go-lib](https://github.com/birdtable/ci/blob/main/docs/setup-go-lib.md) |
| `birdtable/.github/.github/actions/setup-go-lib/save@<sha>` | `birdtable/ci/actions/setup-go-lib/save@<sha>` | [setup-go-lib](https://github.com/birdtable/ci/blob/main/docs/setup-go-lib.md) |

A call pinned to a commit of this repository from before the move keeps running that commit's copy,
which is no longer changed. birdtable/ci's `setup-go-lib` takes the same inputs, plus an optional
`cache` whose default is this copy's behaviour. A repository whose CI calls birdtable/ci's `go-lib.yml`
preset sets up Go through that preset, so it needs neither `setup-go-lib` line.
