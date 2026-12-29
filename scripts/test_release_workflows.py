#!/usr/bin/env python3
"""Tests of the rules of the release workflows, which run only at a release:

- the jobs whose files or image are published, or that publish them, use no Actions cache, so
  nothing that another workflow run saved goes into a published file or image;
- release archives and the SBOM are checked against a signed manifest before drafting;
- every image that takes part in the build of the release image is named by its digest;
- `python-publish` of release-packages.yml uploads only the files `python-build` built: the
  shell steps that write and compare the sha256 of each file are run here as they stand in the
  workflow.

`python3 scripts/test_release_workflows.py` (standard library only; needs bash and sha256sum).
The workflows are read as text, in the form they have, not with a YAML parser.
"""

import os
import pathlib
import re
import subprocess
import tempfile
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
RELEASE = "release.yml"
PACKAGES = "release-packages.yml"

# The jobs whose files or image are published, or that publish them. The other jobs of
# release-packages.yml, `python` and `typescript`, upload nothing.
PUBLISHING = [
    (RELEASE, "build"),
    (RELEASE, "image"),
    (RELEASE, "checksums"),
    (RELEASE, "release"),
    (PACKAGES, "python-build"),
    (PACKAGES, "python-publish"),
    (PACKAGES, "typescript-publish"),
]

# Actions that use the Actions cache unless an input turns it off.
CACHES_BY_DEFAULT = {
    "docker/setup-qemu-action": "cache-image: false",
    "docker/setup-buildx-action": "cache-binary: false",
    "actions/setup-node": "package-manager-cache: false",
}

# The other actions of the publishing jobs. None of them uses the Actions cache with the inputs
# it has there. Check that in the action's own `action.yml` before you add one.
NO_CACHE = {
    "actions/checkout",
    "actions/download-artifact",
    "actions/setup-python",
    "actions/upload-artifact",
    "anchore/sbom-action",
    "docker/build-push-action",
    "docker/login-action",
    "docker/metadata-action",
    "dtolnay/rust-toolchain",
    "orhun/git-cliff-action",
    "pypa/gh-action-pypi-publish",
    "sigstore/cosign-installer",
    "softprops/action-gh-release",
}

# When `python-publish` runs: only when someone starts the workflow and turns the dry run off.
PYTHON_PUBLISH_IF = (
    "github.event_name == 'workflow_dispatch' && inputs.dry_run == false"
    " && inputs.package != 'typescript'"
)

# The steps of `python-publish`, without the version of an action and without the script of the
# second one. They are compared as a whole, so an `if`, a `continue-on-error` or another folder
# is noticed.
PYTHON_PUBLISH_STEPS = [
    """uses: actions/download-artifact
        with:
          name: python-dist
          path: dist
""",
    """name: The files are the ones python-build built
        env:
          BUILT: ${{ needs.python-build.outputs.sha256 }}
        run: |
""",
    """uses: pypa/gh-action-pypi-publish
""",
]


def jobs(name: str) -> dict[str, str]:
    """The text of each job of a workflow, without the lines that are only a comment."""
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    body = text.split("\njobs:\n", 1)[1]
    lines = [line for line in body.splitlines() if not line.lstrip().startswith("#")]
    parts = re.split(r"^  ([\w-]+):\n", "\n".join(lines) + "\n", flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def steps(job: str) -> list[str]:
    """The text of each step of a job."""
    return re.split(r"^      - ", job.split("    steps:\n", 1)[1], flags=re.M)[1:]


def action(step: str) -> str | None:
    """The action a step uses, without its version."""
    found = re.search(r"^(?: {8})?uses: ([^@\s]+)", step, flags=re.M)
    return found and found.group(1)


def script(job: str, name: str) -> str:
    """The shell script of the step called `name`."""
    found = [step for step in steps(job) if step.startswith(f"name: {name}\n")]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} steps are called {name!r}")
    return textwrap.dedent(found[0].split("        run: |\n", 1)[1])


class NoCache(unittest.TestCase):
    def test_no_publishing_job_uses_an_actions_cache(self):
        for name, job in PUBLISHING:
            with self.subTest(workflow=name, job=job):
                text = jobs(name)[job]
                for off in CACHES_BY_DEFAULT.values():
                    text = text.replace(off, "")
                found = [line.strip() for line in text.splitlines() if "cache" in line.lower()]
                # pip is told not to use one.
                found = [line for line in found if "--no-cache-dir" not in line]
                self.assertEqual(found, [])

    def test_an_action_that_caches_by_default_is_told_not_to(self):
        seen = set()
        for name, job in PUBLISHING:
            for step in steps(jobs(name)[job]):
                used = action(step)
                if off := CACHES_BY_DEFAULT.get(used):
                    seen.add(used)
                    with self.subTest(workflow=name, job=job, action=used):
                        self.assertRegex(step, rf"(?m)^          {off}$")
        self.assertEqual(seen, set(CACHES_BY_DEFAULT))

    def test_every_action_is_known(self):
        """A new action has to be put in CACHES_BY_DEFAULT or in NO_CACHE."""
        used = set()
        for name, job in PUBLISHING:
            text = jobs(name)[job]
            found = [action(step) for step in steps(text)]
            found = [one for one in found if one]
            # Each `uses:` of the job is one that `action` reads.
            self.assertEqual(len(found), len(re.findall(r"\buses:", text)), (name, job))
            used.update(found)
        self.assertEqual(used, set(CACHES_BY_DEFAULT) | NO_CACHE)

    def test_every_job_is_known(self):
        """A new job has to be put in PUBLISHING, or here."""
        known = {job for name, job in PUBLISHING if name == RELEASE}
        self.assertEqual(set(jobs(RELEASE)), known)
        known = {job for name, job in PUBLISHING if name == PACKAGES}
        self.assertEqual(set(jobs(PACKAGES)), known | {"python", "typescript"})


class ReleaseChecksums(unittest.TestCase):
    """Run the actual manifest steps with fake assets. Stand in for the OIDC service."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        self.dist = root / "dist"
        self.dist.mkdir()
        sbom = root / "dist-sbom"
        sbom.mkdir()
        (sbom / "artifact").write_bytes(b"{}")
        self.jobs = jobs(RELEASE)
        targets = re.findall(r"- target: (\S+)", self.jobs["build"])
        self.archives = [self.dist / f"attenuo-v1.2.3-{target}.tar.gz" for target in targets]
        for archive in self.archives:
            archive.write_text(archive.name)
        self.env = dict(os.environ, GITHUB_REPOSITORY="example/project", GITHUB_REF="refs/tags/v1.2.3",
                        GITHUB_REF_NAME="v1.2.3", PATH=f"{root}:{os.environ['PATH']}")
        cosign = root / "cosign"
        cosign.write_text("""#!/bin/bash
set -eu
case $1 in
  sign-blob)
    [[ "$*" == 'sign-blob --yes --new-bundle-format --bundle SHA256SUMS.sigstore.json SHA256SUMS' ]]
    cp SHA256SUMS SHA256SUMS.sigstore.json ;;
  verify-blob)
    [[ "$*" == 'verify-blob --new-bundle-format --bundle SHA256SUMS.sigstore.json --certificate-identity https://github.com/example/project/.github/workflows/release.yml@refs/tags/v1.2.3 --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS' ]]
    cmp SHA256SUMS SHA256SUMS.sigstore.json ;;
  *) exit 1 ;;
esac
""")
        cosign.chmod(0o700)

    def step(self, job, name):
        return subprocess.run(["bash", "-eo", "pipefail", "-c", script(self.jobs[job], name)],
                              cwd=self.dist, env=self.env, capture_output=True)

    def verify(self):
        return self.step("release", "Verify the manifest and every asset before drafting")

    def test_only_complete_sets_are_signed(self):
        self.archives[0].unlink()
        self.assertNotEqual(self.step("checksums", "SHA256SUMS").returncode, 0)

    def test_signature_and_exact_files_required(self):
        for name in ("SHA256SUMS", "Sign the manifest"):
            result = self.step("checksums", name)
            self.assertEqual(result.returncode, 0, result.stderr)
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        extra = self.dist / "extra.tar.gz"
        extra.write_bytes(b"extra")
        self.assertNotEqual(self.verify().returncode, 0)
        extra.unlink()
        self.archives[0].write_bytes(b"changed")
        self.assertNotEqual(self.verify().returncode, 0)
        self.archives[0].write_text(self.archives[0].name)
        self.env["GITHUB_REF"] = "refs/tags/v1.2.4"
        self.assertNotEqual(self.verify().returncode, 0)
        self.env["GITHUB_REF"] = "refs/tags/v1.2.3"
        (self.dist / "SHA256SUMS.sigstore.json").unlink()
        self.assertNotEqual(self.verify().returncode, 0)

    def test_separate_permissions_and_draft(self):
        self.assertIn("id-token: write", self.jobs["checksums"])
        self.assertNotIn("contents: write", self.jobs["checksums"])
        release = self.jobs["release"]
        self.assertNotIn("id-token: write", release)
        self.assertIn("needs: checksums", release)
        self.assertLess(release.index("Verify the manifest"), release.index("Create draft release"))
        self.assertIn("dist/SHA256SUMS.sigstore.json", release)


class PinnedImages(unittest.TestCase):
    """An image named by a tag alone is whatever the registry has under it that day."""

    PINNED = r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}"

    def test_the_images_of_the_setup_steps(self):
        used_by = [action(step) for step in steps(jobs(RELEASE)["image"])]
        image = dict(zip(used_by, steps(jobs(RELEASE)["image"])))
        for used, key, options in [
            (
                "docker/setup-qemu-action",
                "image: docker.io/tonistiigi/binfmt",
                {"image", "cache-image"},
            ),
            (
                "docker/setup-buildx-action",
                "driver-opts: image=docker.io/moby/buildkit",
                {"driver-opts", "cache-binary"},
            ),
        ]:
            with self.subTest(used):
                self.assertEqual(used_by.count(used), 1)
                # Another option, such as `append` or `driver`, can bring in another builder.
                self.assertEqual(
                    set(re.findall(r"(?m)^ {10}([^\s#][^:]*):", image[used])), options
                )
                found = re.findall(rf"(?m)^          {key.split(' ')[0]} (.*)$", image[used])
                self.assertEqual(len(found), 1)
                self.assertTrue(f"{key.split(' ')[0]} {found[0]}".startswith(f"{key}:"))
                self.assertRegex(found[0].removeprefix("image="), rf"\A{self.PINNED}\Z")

    def test_the_build_step_names_no_other_image(self):
        """An option such as `build-args`, `build-contexts`, `sbom` or `file` can bring in
        another image, frontend or Dockerfile: check what it names before you add it here."""
        job = jobs(RELEASE)["image"]
        self.assertNotRegex(job, r"(?m)^    (container|services):")
        (build,) = [s for s in steps(job) if action(s) == "docker/build-push-action"]
        self.assertEqual(
            re.findall(r"(?m)^ {10}([^\s#][^:]*):", build),
            ["context", "target", "platforms", "push", "tags", "labels"],
        )

    def test_the_images_of_the_dockerfile(self):
        text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        # The first line names the frontend; anywhere else it would be a comment.
        self.assertRegex(text.splitlines()[0], rf"\A# syntax={self.PINNED}\Z")
        stages = set()
        for line in re.findall(r"(?mi)^\s*FROM\s+(.*)$", text):
            image, _, stage = line.partition(" AS ")
            with self.subTest(line):
                if image not in stages:
                    self.assertRegex(image, rf"\A{self.PINNED}\Z")
            stages.add(stage)
        # What a stage copies comes from the build context or from a stage above.
        for source in re.findall(r"(?i)\bfrom=([^\s,]+)", text):
            self.assertIn(source, stages)


class BuiltFiles(unittest.TestCase):
    """The step of `python-build` that writes the sha256 of each file, and the step of
    `python-publish` that compares them."""

    WHEEL = "attenuo-1.2.3-py3-none-any.whl"
    SDIST = "attenuo-1.2.3.tar.gz"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        self.dist = self.root / "dist"
        self.dist.mkdir()
        (self.dist / self.WHEEL).write_bytes(b"wheel")
        (self.dist / self.SDIST).write_bytes(b"sdist")

    def run_step(self, job: str, name: str, **env: str) -> subprocess.CompletedProcess:
        # As the runner does for a `run` without `shell`: `bash -e` on a file.
        path = self.root / "step.sh"
        path.write_text(script(jobs(PACKAGES)[job], name), encoding="utf-8")
        return subprocess.run(
            ["bash", "-e", str(path)],
            cwd=self.root,
            env={"PATH": os.environ["PATH"], **env},
            capture_output=True,
            text=True,
        )

    def built(self) -> str:
        """The job output, read from the file of outputs as the runner reads it."""
        out = self.root / "output"
        out.write_text("", encoding="utf-8")
        ran = self.run_step("python-build", "The sha256 of each file", GITHUB_OUTPUT=str(out))
        self.assertEqual(ran.returncode, 0, ran.stderr)
        value = re.fullmatch(r"files<<(\w+)\n(.*)\n\1\n", out.read_text(encoding="utf-8"), re.S)
        self.assertIsNotNone(value)
        return value.group(2)

    def compare(self, built: str) -> int:
        name = "The files are the ones python-build built"
        return self.run_step("python-publish", name, BUILT=built).returncode

    def test_the_output_names_each_file(self):
        names = [line.split("  ", 1)[1] for line in self.built().splitlines()]
        self.assertEqual(names, [self.WHEEL, self.SDIST])

    def test_the_same_files_pass(self):
        self.assertEqual(self.compare(self.built()), 0)

    def test_any_other_files_stop_the_job(self):
        built = self.built()

        def changed():
            (self.dist / self.WHEEL).write_bytes(b"other")

        def missing():
            (self.dist / self.SDIST).unlink()

        def added():
            (self.dist / "attenuo-1.2.3-cp312-none-any.whl").write_bytes(b"new")

        def hidden():
            (self.dist / ".hidden").write_bytes(b"new")

        def folder():
            (self.dist / "more").mkdir()

        def renamed():
            (self.dist / self.WHEEL).rename(self.dist / "attenuo-9.9.9-py3-none-any.whl")

        def empty():
            for path in self.dist.iterdir():
                path.unlink()

        for change in (changed, missing, added, hidden, folder, renamed, empty):
            with self.subTest(change.__name__):
                self.setUp()
                self.assertEqual(self.compare(built), 0)
                change()
                self.assertNotEqual(self.compare(built), 0)

    def test_no_output_stops_the_job(self):
        self.assertNotEqual(self.compare(""), 0)
        for path in self.dist.iterdir():
            path.unlink()
        self.assertNotEqual(self.compare(""), 0)

    def test_the_output_reaches_the_publish_job(self):
        build = jobs(PACKAGES)["python-build"]
        publish = jobs(PACKAGES)["python-publish"]
        self.assertIn("    outputs:\n      sha256: ${{ steps.sha256.outputs.files }}\n", build)
        self.assertIn("\n        id: sha256\n", build)
        self.assertIn("BUILT: ${{ needs.python-build.outputs.sha256 }}\n", publish)
        # The tests of the `python` job come first too, and none of the three is allowed to fail.
        self.assertIn("\n    needs: [python, python-build]\n", "\n" + publish)
        self.assertIn(f"\n    if: {PYTHON_PUBLISH_IF}\n", publish)
        self.assertNotIn("continue-on-error", jobs(PACKAGES)["python"] + build + publish)

    def test_the_order_of_the_steps(self):
        """The files are listed after the last check of them and before the upload of the
        artifact, and compared right before they go to PyPI."""
        build = [step.splitlines()[0] for step in steps(jobs(PACKAGES)["python-build"])]
        self.assertEqual(build[-2], "name: The sha256 of each file")
        self.assertTrue(build[-1].startswith("uses: actions/upload-artifact@"))
        publish = steps(jobs(PACKAGES)["python-publish"].rstrip("\n") + "\n")
        publish = [re.sub(r"(uses: [^@\s]+)@.*", r"\1", step) for step in publish]
        publish = [re.sub(r"(?s)(        run: \|\n).*", r"\1", step) for step in publish]
        self.assertEqual(publish, PYTHON_PUBLISH_STEPS)


if __name__ == "__main__":
    unittest.main()
