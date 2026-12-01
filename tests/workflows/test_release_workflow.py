"""The release build refuses a checkout or a wheel set that is not the gated release."""

from __future__ import annotations

import re
import subprocess
import tomllib
import zipfile
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from webauth import __version__

_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_RELEASE = _WORKFLOWS / "release.yml"
_ROOT_PYPROJECT = _ROOT / "pyproject.toml"
_TESTING_PYPROJECT = _ROOT / "packages" / "testing" / "pyproject.toml"
_CHECK_DISTRIBUTIONS = _ROOT / "scripts" / "check_distributions.sh"
_WITHIN_STEP = r"(?:(?!      - ).*\n)*?"
_COMMIT_STEP = "Refuse unless the checkout is the commit the gate judged"
_QUALITY_WORKFLOW = r"overnightworks/quality/\.github/workflows/{}\.yml@(\S+ # v\S+)"


@dataclass(frozen=True)
class _Release:
    """What one release dispatches and the commit the gate judged."""

    gated_commit: str = ""


@pytest.fixture
def release() -> _Release:
    return _Release()


def _project_name(pyproject: Path) -> str:
    return tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["name"]


def _distribution(pyproject: Path) -> str:
    return _project_name(pyproject).replace("-", "_")


_REQUIRED_NAME = _project_name(_ROOT_PYPROJECT)


def _run_script(step_name: str) -> str:
    step = re.search(
        rf"- name: {re.escape(step_name)}\n{_WITHIN_STEP}        run: \|\n((?:          .*\n|\n)+)",
        _RELEASE.read_text(encoding="utf-8"),
    )
    assert step, f"release.yml has no run script for {step_name}"
    return "\n".join(line[10:] for line in step.group(1).splitlines())


def _run_step(
    step_name: str, directory: Path, release: _Release
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/bin/bash", "-e", "-c", _run_script(step_name)],
        cwd=directory,
        env={
            "PATH": "/usr/bin:/bin",
            "COMMIT": release.gated_commit,
        },
        capture_output=True,
        text=True,
        check=False,
    )


def _refused_once(result: subprocess.CompletedProcess[str]) -> bool:
    return (
        result.returncode != 0
        and len(result.stderr.splitlines()) == 1
        and result.stderr.startswith("Refused: ")
    )


def _checkout_head(directory: Path) -> str:
    git_env = {
        "PATH": "/usr/bin:/bin",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    for command in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "head"]):
        subprocess.run(["git", *command], cwd=directory, env=git_env, check=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=directory,
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@pytest.mark.parametrize("gated_is_head", [True, False], ids=["the gated commit", "another commit"])
def test_the_build_must_check_out_the_commit_the_gate_judged(tmp_path, release, gated_is_head):
    head = _checkout_head(tmp_path)
    gated = replace(release, gated_commit=head if gated_is_head else "0" * 40)

    result = _run_step(_COMMIT_STEP, tmp_path, gated)

    assert gated_is_head is (result.returncode == 0)
    assert gated_is_head or _refused_once(result)


@dataclass(frozen=True)
class _Build:
    """The wheels one build left in `dist`; a field differing from the default is the defect."""

    root_version: str = __version__
    testing_version: str = __version__
    root_entries: tuple[str, ...] = ()
    testing_entries: tuple[str, ...] = ()
    testing_requires: tuple[str, ...] = (f"{_REQUIRED_NAME}=={__version__}",)
    has_root: bool = True
    has_testing: bool = True
    extra_wheels: tuple[str, ...] = ()
    has_dist: bool = True


def _write_wheel(
    directory: Path,
    pyproject: Path,
    package: str,
    version: str,
    entries: tuple[str, ...],
    requires: tuple[str, ...] = (),
) -> None:
    distribution = _distribution(pyproject)
    headers = "".join(f"Requires-Dist: {requirement}\n" for requirement in requires)
    with zipfile.ZipFile(directory / f"{distribution}-{version}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(f"{package}/__init__.py", "")
        wheel.writestr(
            f"{distribution}-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: {distribution}\nVersion: {version}\n{headers}\nbody\n",
        )
        for entry in entries:
            wheel.writestr(entry, "")


def _fabricate(directory: Path, build: _Build) -> Path:
    dist = directory / "dist"
    if build.has_dist:
        dist.mkdir()
    if build.has_root:
        _write_wheel(dist, _ROOT_PYPROJECT, "webauth", build.root_version, build.root_entries)
    if build.has_testing:
        _write_wheel(
            dist,
            _TESTING_PYPROJECT,
            "webauth_testing",
            build.testing_version,
            build.testing_entries,
            build.testing_requires,
        )
    for name in build.extra_wheels:
        (dist / name).touch()
    return dist


def _check_distributions(version: str, dist: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/bin/bash", str(_CHECK_DISTRIBUTIONS), version, str(dist)],
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )


_ANOTHER_VERSION = "9999.0.0"
_ANOTHER_REQUIREMENT = f"{_REQUIRED_NAME}=={_ANOTHER_VERSION}"


@pytest.mark.parametrize(
    ("build", "dispatched_version", "passes"),
    [
        (_Build(), __version__, True),
        (_Build(), _ANOTHER_VERSION, False),
        (
            _Build(root_version=_ANOTHER_VERSION, testing_version=_ANOTHER_VERSION),
            __version__,
            False,
        ),
        (_Build(testing_version=_ANOTHER_VERSION), __version__, False),
        (_Build(root_entries=("webauth_testing/x.py",)), __version__, False),
        (_Build(root_entries=("stray.py",)), __version__, False),
        (_Build(testing_entries=("webauth/x.py",)), __version__, False),
        (_Build(testing_requires=(_ANOTHER_REQUIREMENT,)), __version__, False),
        (
            _Build(testing_requires=(f"{_REQUIRED_NAME}=={__version__}",) * 2),
            __version__,
            False,
        ),
        (_Build(testing_requires=(f"{_REQUIRED_NAME}>=0",)), __version__, False),
        (_Build(testing_requires=()), __version__, False),
        (_Build(has_testing=False), __version__, False),
        (_Build(has_root=False), __version__, False),
        (_Build(has_root=False, has_testing=False), __version__, False),
        (_Build(has_dist=False, has_root=False, has_testing=False), __version__, False),
        (_Build(extra_wheels=("another-1.0.0-py3-none-any.whl",)), __version__, False),
    ],
    ids=[
        "the two wheels at the version",
        "another dispatched version",
        "both wheels at another version",
        "the wheels at different versions",
        "a testing file in the production wheel",
        "a stray top-level file in the production wheel",
        "a production file in the testing wheel",
        "the testing wheel requires another version",
        "the testing wheel requires the production wheel twice",
        "the testing wheel requires a range",
        "the testing wheel requires nothing",
        "only the production wheel",
        "only the testing wheel",
        "no wheel",
        "no dist directory",
        "an extra wheel",
    ],
)
def test_the_build_is_two_wheels_at_the_version_with_own_packages_and_testing_pinning_production(
    tmp_path, build, dispatched_version, passes
):
    result = _check_distributions(dispatched_version, _fabricate(tmp_path, build))

    assert passes is (result.returncode == 0)
    assert passes or _refused_once(result)


@pytest.mark.parametrize("workflow", ["ci.yml", "release.yml"])
def test_ci_and_the_release_build_through_the_one_script(workflow):
    text = (_WORKFLOWS / workflow).read_text(encoding="utf-8")

    assert re.search(r"^ +run: scripts/build_distributions\.sh ", text, re.MULTILINE)
    assert "uv build" not in text


def _jobs() -> dict[str, str]:
    text = _RELEASE.read_text(encoding="utf-8")
    jobs_block = text.split("\njobs:\n", 1)[1]
    return {
        match.group(1): match.group(0)
        for match in re.finditer(r"^  (\w+):\n(?:(?:    .*)?\n)*", jobs_block, re.MULTILINE)
    }


def test_a_release_run_value_never_interpolates_an_expression():
    run_values = re.findall(
        r"^ +run: (.*(?:\n(?: {10}.*|)$)*)", _RELEASE.read_text(encoding="utf-8"), re.MULTILINE
    )

    assert run_values
    assert not [value for value in run_values if "${{" in value]


def test_only_the_tag_job_may_write():
    jobs = _jobs()

    assert [name for name, job in jobs.items() if ": write" in job] == ["tag"]
    assert re.search(r"^permissions: \{\}$", _RELEASE.read_text(encoding="utf-8"), re.MULTILINE)


def _needs(job: str) -> set[str]:
    needs = re.search(r"^    needs: (.*)$", job, re.MULTILINE)
    assert needs
    return set(re.findall(r"\w+", needs.group(1)))


def _value(job: str, key: str) -> str:
    value = re.search(rf"^      {key}: (.*)$", job, re.MULTILINE)
    assert value
    return value.group(1)


def test_the_build_and_the_tag_wait_for_the_jobs_before_them():
    jobs = _jobs()

    assert _needs(jobs["build"]) == {"gate"}
    assert _needs(jobs["tag"]) == {"gate", "build"}


def test_the_tag_lands_on_the_commit_and_version_the_build_verified():
    jobs = _jobs()

    assert _value(jobs["tag"], "commit") == _value(jobs["build"], "COMMIT")
    assert _value(jobs["tag"], "version") == _value(jobs["build"], "VERSION")


def test_a_failed_or_skipped_gate_or_build_skips_the_jobs_after_it():
    jobs = _jobs()

    conditioned = [
        name for name in ("build", "tag") if re.search(r"^    if:", jobs[name], re.MULTILINE)
    ]

    assert conditioned == []


@pytest.mark.parametrize("workflow", ["release-gate", "release-tag"])
def test_each_quality_workflow_is_pinned_where_ci_pins_the_quality_gate(workflow):
    ci_pin = re.search(
        _QUALITY_WORKFLOW.format("gate"), (_WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    )
    assert ci_pin

    release_pin = re.search(
        _QUALITY_WORKFLOW.format(workflow), _RELEASE.read_text(encoding="utf-8")
    )

    assert release_pin
    assert release_pin.group(1) == ci_pin.group(1)
