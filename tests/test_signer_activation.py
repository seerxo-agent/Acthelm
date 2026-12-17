import copy
import json
import runpy
from pathlib import Path

import pytest

ACTIVATE = runpy.run_path(str(
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "activate-review-signer.py"
))

SHA = "a" * 40
IMAGE = "sha256:" + "b" * 64

ARGS = (
    SHA, IMAGE,
    Path("/evidence"),
    Path("/statement"),
    Path("/signature"),
)


def test_failed_preflight_performs_no_docker_operation():
    calls = []

    def refuse(*args):
        raise ValueError("invalid provenance")

    with pytest.raises(ValueError):
        ACTIVATE["replace_signer"](
            *ARGS,
            preflight=refuse,
            run=lambda *args: calls.append(args),
        )

    assert calls == []


def test_exact_image_and_isolation():
    command = ACTIVATE["activation_command"](IMAGE)

    assert command[-1] == IMAGE
    assert command[0] == "create"
    assert "--read-only" in command

    for flag, expected in (
        ("--pull", "never"),
        ("--restart", "no"),
        ("--user", "10002:10002"),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--network", "company-review-net"),
    ):
        assert command[command.index(flag) + 1] == expected

    assert not any("docker.sock" in x for x in command)


def valid_container():
    return {
        "Image": IMAGE,
        "State": {"Running": False},
        "Config": {
            "User": "10002:10002",
            "Cmd": ["python", "-m", "app.review_signer"],
            "Entrypoint": None,
        },
        "HostConfig": {
            "ReadonlyRootfs": True,
            "Privileged": False,
            "CapDrop": ["ALL"],
            "CapAdd": None,
            "PortBindings": None,
            "SecurityOpt": ["no-new-privileges"],
            "NetworkMode": "company-review-net",
            "RestartPolicy": {"Name": "no"},
            "Memory": 268435456,
            "MemorySwap": 268435456,
            "PidsLimit": 64,
            "Tmpfs": {"/tmp": "size=64m,mode=1777"},
        },
        "Mounts": [
            {
                "Type": "bind",
                "Source": "/etc/review-signer",
                "Destination": "/run/review-signer",
                "RW": False,
            },
            {
                "Type": "bind",
                "Source": "/run/review-signer-socket",
                "Destination": "/run/review-signer-socket",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": "/var/lib/review-signer",
                "Destination": "/var/lib/review-signer",
                "RW": True,
            },
        ],
    }


def test_valid_created_container():
    ACTIVATE["verify_created"](valid_container(), IMAGE)


@pytest.mark.parametrize("field,value", [
    ("Privileged", True),
    ("ReadonlyRootfs", False),
    ("CapAdd", ["SYS_ADMIN"]),
    ("SecurityOpt", []),
    ("NetworkMode", "bridge"),
    ("MemorySwap", -1),
    ("PortBindings", {"80/tcp": []}),
])
def test_unsafe_container_refused(field, value):
    info = valid_container()
    info["HostConfig"][field] = value

    with pytest.raises(ValueError):
        ACTIVATE["verify_created"](info, IMAGE)


def test_writable_key_mount_refused():
    info = valid_container()
    info["Mounts"][0]["RW"] = True

    with pytest.raises(ValueError):
        ACTIVATE["verify_created"](info, IMAGE)


def test_activation_order():
    calls = []
    elapsed = [0.0]
    old_id = "c" * 64

    def preflight(*args):
        calls.append(("verified",))

    def sleep(seconds):
        elapsed[0] += seconds

    def docker(*args):
        calls.append(args)

        if args[:2] == ("network", "inspect"):
            return json.dumps([{"Internal": True}])

        if args[:2] == ("container", "inspect"):
            if args[2] == "company-review-signer":
                return json.dumps([{
                    "Id": old_id,
                    "Image": "sha256:" + "d" * 64,
                }])

            if args[2] == old_id:
                return json.dumps([{
                    "Id": old_id,
                    "State": {
                        "Running": False,
                        "Status": "exited",
                    },
                    "HostConfig": {
                        "RestartPolicy": {"Name": "no"},
                    },
                }])

            return json.dumps([valid_container()])

        if args[0] == "create":
            assert elapsed[0] >= 601
            return "new-container"

        if args[0] == "start":
            assert elapsed[0] >= 601

        return ""

    ACTIVATE["replace_signer"](
        *ARGS,
        preflight=preflight,
        capture=lambda *identity: calls.append(("capture",)),
        run=docker,
        monotonic=lambda: elapsed[0],
        wall_clock=lambda: 1000000 + elapsed[0],
        sleep=sleep,
    )

    assert elapsed[0] == 601
    assert calls[0] == ("verified",)

    assert [x[0] for x in calls] == [
        "verified", "network", "container",
        "update", "stop", "container",
        "container", "rename",
        "create", "container", "container",
        "capture", "container", "start",
    ]

    assert calls.count(
        ("container", "inspect", old_id)
    ) == 4



def test_external_network_refused():
    calls = []

    def docker(*args):
        calls.append(args)
        return json.dumps([{"Internal": False}])

    with pytest.raises(ValueError):
        ACTIVATE["replace_signer"](
            *ARGS,
            preflight=lambda *args: None,
            run=docker,
        )

    assert len(calls) == 1
    assert calls[0][0] == "network"


def test_the_activated_signer_gets_exactly_the_compose_environment():
    """The wrapper replaces compose for activation: a variable it drops (the audit recipient) would leave the V2
    signer answering 503 to every review."""
    import yaml
    compose = yaml.safe_load((Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text())
    expected = {f"{k}={v}" for k, v in compose["services"]["company-review-signer"]["environment"].items()}
    command = ACTIVATE["activation_command"](IMAGE)
    given = {command[i + 1] for i, flag in enumerate(command) if flag == "-e"}
    assert given == expected
    assert {"REVIEW_AUDIT_RECIPIENT=/run/review-signer/audit-recipient.pem",
            "REVIEW_AUDIT_RECIPIENT_SIG=/run/review-signer/audit-recipient.pem.sig",
            "REVIEW_FOUNDER_KEY=/run/review-signer/founder.pub"} <= given


@pytest.mark.parametrize("progress", [0, 599, 600])
def test_legacy_fence_refuses_insufficient_wall_progress(progress):
    elapsed = [0.0]

    def sleep(seconds):
        elapsed[0] += seconds

    with pytest.raises(
        ValueError, match="insufficient wall-clock progress"
    ):
        ACTIVATE["wait_legacy_fence"](
            monotonic=lambda: elapsed[0],
            wall_clock=lambda: 1000000 + elapsed[0] * progress / 601,
            sleep=sleep,
        )

    assert elapsed[0] == 601


def test_legacy_fence_refuses_clock_rollback():
    elapsed = [0.0]

    def sleep(seconds):
        elapsed[0] += seconds

    def wall_clock():
        if elapsed[0] >= 10:
            return 999900
        return 1000000 + elapsed[0]

    with pytest.raises(
        ValueError, match="clock rollback"
    ):
        ACTIVATE["wait_legacy_fence"](
            monotonic=lambda: elapsed[0],
            wall_clock=wall_clock,
            sleep=sleep,
        )

    assert elapsed[0] == 10


@pytest.mark.parametrize("fault", [
    "identity",
    "running",
    "status",
    "restart",
])
def test_previous_signer_must_be_safely_stopped(fault):
    old_id = "c" * 64

    info = {
        "Id": old_id,
        "State": {
            "Running": False,
            "Status": "exited",
        },
        "HostConfig": {
            "RestartPolicy": {"Name": "no"},
        },
    }

    if fault == "identity":
        info["Id"] = "e" * 64
    elif fault == "running":
        info["State"]["Running"] = True
    elif fault == "status":
        info["State"]["Status"] = "restarting"
    elif fault == "restart":
        info["HostConfig"]["RestartPolicy"]["Name"] = "always"

    with pytest.raises(
        ValueError, match="previous signer is not safely stopped"
    ):
        ACTIVATE["verify_stopped"](
            lambda *args: json.dumps([info]),
            old_id,
        )


@pytest.mark.parametrize("fault", [
    "initial_stop",
    "clock_rollback",
    "wall_progress",
    "after_wait",
    "before_start",
    "boundary_failure",
    "after_capture",
])
def test_activation_fence_failure_never_starts_candidate(fault):
    calls = []
    elapsed = [0.0]
    inspections = [0]
    old_id = "c" * 64

    def sleep(seconds):
        elapsed[0] += seconds

    def wall_clock():
        if fault == "clock_rollback" and elapsed[0] >= 10:
            return 999900

        if fault == "wall_progress":
            return 1000000

        return 1000000 + elapsed[0]

    def docker(*args):
        calls.append(args)

        if args[:2] == ("network", "inspect"):
            return json.dumps([{"Internal": True}])

        if args[:2] == ("container", "inspect"):
            if args[2] == "company-review-signer":
                return json.dumps([{
                    "Id": old_id,
                    "Image": "sha256:" + "d" * 64,
                }])

            if args[2] == old_id:
                inspections[0] += 1

                running = (
                    (fault == "initial_stop" and inspections[0] == 1)
                    or (fault == "after_wait" and inspections[0] == 2)
                    or (fault == "before_start" and inspections[0] == 3)
                    or (fault == "after_capture" and inspections[0] == 4)
                )

                return json.dumps([{
                    "Id": old_id,
                    "State": {
                        "Running": running,
                        "Status": "running" if running else "exited",
                    },
                    "HostConfig": {
                        "RestartPolicy": {"Name": "no"},
                    },
                }])

            return json.dumps([valid_container()])

        if args[0] == "create":
            return "new-container"

        return ""

    def capture(*identity):
        calls.append(("capture",))
        if fault == "boundary_failure":
            raise ValueError("audit boundary persistence failed")

    expected = {
        "boundary_failure": "audit boundary persistence failed",
        "after_capture": "previous signer is not safely stopped",
        "initial_stop": "previous signer is not safely stopped",
        "clock_rollback": "clock rollback",
        "wall_progress": "insufficient wall-clock progress",
        "after_wait": "previous signer is not safely stopped",
        "before_start": "previous signer is not safely stopped",
    }[fault]

    with pytest.raises(ValueError, match=expected):
        ACTIVATE["replace_signer"](
            *ARGS,
            preflight=lambda *args: None,
            run=docker,
            monotonic=lambda: elapsed[0],
            wall_clock=wall_clock,
            sleep=sleep,
            capture=capture,
        )

    assert not any(call[0] == "start" for call in calls)
    assert not any(call[0] == "rm" for call in calls)

    if fault not in (
        "before_start",
        "boundary_failure",
        "after_capture",
    ):
        assert not any(call[0] == "create" for call in calls)
        assert not any(call[0] == "rename" for call in calls)
