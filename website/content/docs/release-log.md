+++
title = "A log for your releases in ten minutes"
description = "A GitHub Action that registers each release in a log of your own, kept in a branch of your repository: no server, no account."
weight = 20

[extra]
group = "how-to"
+++

**Know first what this proves.** Until somebody from outside follows the log, it is your own word. Who can
make a release in your project can also write another log. The log makes that visible to those who kept something of the
old one. It does not prevent it.

What you get all the same: one public list of all your releases, in which everybody who follows it sees a change, and two
small files on each release with which your users check it offline. There is no server. The log is a branch of your repository, and a
job adds to it. GitHub's [attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
answer another question, where a file was built. The two go well together.

You need:

- a public repository at GitHub, and the rights of an administrator in it. A private one needs a paid plan: the free
  one has no secrets for an environment there
- once, a Linux machine with `git`, Python 3.9 or newer and [`gh`](https://cli.github.com/). `gh auth status` has to
  say that you are logged in; if not, `gh auth login` does it
- a release that you make with a tag, such as `v1.0`

## 1. Make the log

In the commands below, `you/app` is your repository. Load the script:

<!-- docs-test: skip the commit is the one of the action -->
```sh
curl -fsSLO https://raw.githubusercontent.com/NormB/scitt-server/beb85838d7923153e4019c03f76a35d79843b13e/release-log/release_log.py
```

It changes your repository, so read it first, or let somebody read it. Then run it. `--home` is a new directory for the
keys, outside of any repository. `--tags` says what the tags of your releases look like, where `*` stands for anything but a `/`:
`'v*'` for `v1.0`, `'[0-9]*'` for `1.0`.

<!-- docs-test: skip it changes a repository at GitHub -->
```sh
python3 release_log.py new --repo you/app --home ~/release-log-keys --tags 'v*'
```

It says what it will change, and waits for `yes`. If it stops with an error, run the same command again: it goes on. Then
your repository has:

| What | For |
|---|---|
| The branch `release-log` | The log. Never merge, change or delete it |
| A rule for that branch | Nobody deletes it or pushes it by force |
| The environment `release-log` with the secret `RELEASE_LOG_KEYS` | The keys of the log, for jobs of those tags alone |

And in `~/release-log-keys`:

| File | What to do with it |
|---|---|
| `operator-key.pem` | Take it off this machine and keep it. It alone can change who may register |
| `secret.json` | Keep a copy offline, as secret as a password. Without these keys the log ends |
| `public-keys/` | Three files for your users. They are not secret |

Put the public keys where your users find them: into your repository, and on your website if you have one. In your copy of the
repository:

<!-- docs-test: skip it needs your repository -->
```sh
cp -r ~/release-log-keys/public-keys release-log-keys
git add release-log-keys
git commit -m "Add the public keys of the release log"
```

## 2. Add the job

Save this as `.github/workflows/release-log.yml` in your repository, commit it and push it. It is for releases that you
publish by hand, on the website of GitHub or with `gh release create`:

{% raw %}
```yaml
name: Release log
on:
  release:
    types: [published]

permissions: {}

jobs:
  register:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    environment: release-log
    permissions:
      contents: write
    steps:
      - uses: NormB/scitt-server/release-log@beb85838d7923153e4019c03f76a35d79843b13e
        with:
          keys: ${{ secrets.RELEASE_LOG_KEYS }}
```
{% endraw %}

### If a workflow of yours makes the release

Then the one above never starts: GitHub starts no second workflow for what a job did with its own token. Put the job into your
workflow. That has to start with the tag, because only a run for such a tag gets the keys:

{% raw %}
```yaml
on:
  push:
    tags: ['v*']

jobs:
  release:
    # Yours. It makes the release, here as a draft:
    # gh release create "$GITHUB_REF_NAME" --draft app-*.tar.gz
  register:
    needs: release
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    environment: release-log
    permissions:
      contents: write
    steps:
      - uses: NormB/scitt-server/release-log@beb85838d7923153e4019c03f76a35d79843b13e
        with:
          keys: ${{ secrets.RELEASE_LOG_KEYS }}
      - run: gh release edit "$GITHUB_REF_NAME" --draft=false
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
```
{% endraw %}

With `--draft` and the last step, the release is published when all its files are there. Your releases are
[immutable](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)? Then this is the
only way, because later no file can be added. Otherwise you can leave out both.

## 3. Make a release

Push first, so that the tag has the new workflow in it. Then publish a release as always, with at least one file, for example:

<!-- docs-test: skip it makes a release -->
```sh
git push
gh release create v1.0 app-1.0.tar.gz --title "app 1.0" --notes "The first release with a log"
```

The tab "Actions" of your repository shows the job. It takes less than a minute, and the release then has three more files:

| File | What it is |
|---|---|
| `SHA256SUMS` | The checksums of its files. If you have one already, it is checked and stays |
| `SHA256SUMS.scitt` | Your signature on that list, and the receipt of the log |
| `release-log.checkpoint` | The state of the log. The next jobs compare it with the branch. Never delete it |

If you want to try it first, take a tag such as `v0.0.1-test`. Its entry stays in the log for ever. Delete that release only
after the next one is in the log: its checkpoint is needed until then.

## What your users do

They need [scitt-client](@/docs/install.md), on Linux or macOS, and your public keys from another place than the release.
In the directory with what they downloaded, `SHA256SUMS` and `SHA256SUMS.scitt` among it, and with the public keys:

<!-- docs-test: skip it needs a release of yours -->
```sh
scitt-client verify --text --statement SHA256SUMS.scitt --file SHA256SUMS \
  --subject https://github.com/you/app/releases/tag/v1.0 \
  --issuer-key issuer-public-key.pem --service-key receipt-public-key.pem
sha256sum --check --ignore-missing SHA256SUMS
```

```text
Signed, registered and not changed.
issuer: https://github.com/you/app
subject: https://github.com/you/app/releases/tag/v1.0
…
app-1.0.tar.gz: OK
```

**`--subject` names the version that you wanted.** An older release is signed and registered too, so without it somebody could give
you old files under a new name. It is there from version 0.7.0 of `scitt-client` on.
The job prints this address in its last line. Copy it from there: a `+` in a tag, for example, is `%2B` in it.

Put this into your README. Both commands are needed, and neither asks the network. A file that the
second one does not name was not checked. On macOS it is `shasum -a 256 --check --ignore-missing SHA256SUMS`.

## Let somebody follow it

This is what makes the log worth more than your word. Anybody with [scitt-server](@/docs/install.md) can do it, every day:

<!-- docs-test: skip it needs a log of yours -->
```sh
scitt-server follow --from https://raw.githubusercontent.com/you/app/release-log/files \
  --data ./copy-of-app --checkpoint-key checkpoint-public-keys.txt
```

It says so if the log lost an entry, or if it shows another past than before: [what each status
means](@/docs/copies.md#get-a-message). Ask somebody who depends on your project. Do it yourself too, on a machine that is not
GitHub's: `--watch-issuer https://github.com/you/app` tells you of each new entry, also of one that is not yours.

## When the job fails

A job that was killed has done no harm: run it again. It goes on where the first one stopped, and never makes a second entry.
Several jobs at once are fine too. Otherwise the last lines say what happened:

| It says | What to do |
|---|---|
| `did not take the entry` | The job needs `contents: write`. A rule of yours for all branches can also be the reason |
| `no release has a release-log.checkpoint` | The job of an older release did not end. Run that one again first |
| `IS AN OLDER STATE OF THE LOG` | Somebody put an old state back. [Put it right](#put-it-right) |
| `THE LOG HAS TWO VERSIONS` | The same, and the log went on from it, or somebody else has your keys. Keep everything, and tell your users |
| `ARE NOT THOSE THAT WERE REGISTERED` | The files of the release were changed after it was registered. Find out by whom. For new files make a new release |
| `is not a good log` | Somebody changed the branch by hand. [Put it right](#put-it-right) |
| `published and immutable` | The job came too late to add its files. [Register the release while it is a draft](#if-a-workflow-of-yours-makes-the-release) |
| `is not allowed to deploy to release-log` | GitHub says it: the run did not start from a tag that you named with `--tags`. In a tag with a `/`, each part needs its own pattern, such as `app/v*` |
| `takes nothing new` | The last words say why. If they are about the anchor file, somebody changed that by hand: [put it right](#put-it-right) |

### Put it right

Every commit of a job is called `Release` and a tag. Find the last good one, here `GOOD`, and take back what came after it. This
adds a commit, because the rule allows no forced push:

<!-- docs-test: skip it needs a broken log -->
```sh
git fetch origin release-log
git switch release-log
git log --oneline
git revert --no-edit GOOD..HEAD
git push origin release-log
```

Then run the job again. It checks the whole log, so a wrong choice is found.

## Limits

- **Who may make a tag of a release can use the keys,** with a workflow of his own. So give few people the right to write, or
  [make a rule](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
  for who creates such tags.
- A pull request from a fork gets no keys: GitHub passes it no secrets, and the environment takes only your tags.
- The job signs the files that the release has at that moment. Who could change them before gets them signed.
- The job knows that the branch is old only from the checkpoints at the newest 20 releases that have one. Who puts back an
  old state and deletes those, or makes 20 newer releases with an old checkpoint, is found by those who follow the log, and by
  nobody else.
- The log is about the files of a release. The source archives that GitHub makes, the name and the text of the release, and the
  commit of the tag are not in it. A file that your own `SHA256SUMS` leaves out is not either: the job warns of it.
- Your own `SHA256SUMS` has to look as `sha256sum` writes it, and name only files of the release. Otherwise the job refuses.
- It runs on Linux runners. It loads scitt-server and scitt-client, compares their checksums, and compiles nothing.
- [Witnesses](@/docs/witnesses.md) cannot sign such a log yet.

## Next

- [Sign a release](@/docs/release.md) with a log that somebody runs as a service.
- [Keep it for years](@/docs/keep.md): what to put away with each release.
- [What a receipt proves](@/docs/receipts.md).
