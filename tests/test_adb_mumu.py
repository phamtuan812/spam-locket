"""Unit tests for pvta_spamlocket.adb_mumu (mocked subprocess + optional live MuMu smoke test)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from pvta_spamlocket.adb_mumu import (
    DEFAULT_MUMU_PORTS,
    DUSK_BINARY_PATH,
    AdbError,
    AdbMumuClient,
    AdbTimeoutError,
    MuMuInstance,
    build_mumu_sh_command,
    build_root_shell_command,
    discover_mumu_instances,
    find_adb_binary,
    parse_mumu_info_json,
    scan_adb_ports,
)


def _cp(args: list[str], rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=args, returncode=rc, stdout=stdout, stderr=stderr)


# ---------------------------------------------------------------------------
# MuMuManager JSON parsing & instance discovery
# ---------------------------------------------------------------------------


def test_parse_mumu_info_json_multi_instance_and_sorting() -> None:
    payload = json.dumps(
        {
            "1": {
                "adb_host_ip": "127.0.0.1",
                "adb_port": 16416,
                "is_android_started": False,
                "is_process_started": False,
                "player_state": "stopped",
                "index": "1",
                "name": "Secondary",
            },
            "0": {
                "adb_host_ip": "127.0.0.1",
                "adb_port": 16384,
                "android_version": "15.0",
                "is_android_started": True,
                "is_process_started": True,
                "player_state": "start_finished",
                "index": "0",
                "name": "Android Device",
                "pid": 6412,
            },
            "2": {
                "name": "NoPort",
                "is_android_started": False,
            },
        }
    )
    instances = parse_mumu_info_json(payload)
    assert len(instances) == 2
    assert instances[0].index == 0
    assert instances[0].serial == "127.0.0.1:16384"
    assert instances[0].is_running is True
    assert instances[0].pid == 6412
    assert instances[1].index == 1
    assert instances[1].is_running is False


def test_parse_mumu_info_json_single_dict_with_noise() -> None:
    raw = (
        "[INFO] MuMu rpc ready\n"
        '{"adb_host_ip":"127.0.0.1","adb_port":16384,"is_android_started":true,"player_state":"start_finished"}\n'
        "done\n"
    )
    instances = parse_mumu_info_json(raw)
    assert len(instances) == 1
    assert instances[0].serial == "127.0.0.1:16384"
    assert instances[0].is_running is True


def test_discover_mumu_instances_uses_mumumanager_when_running(tmp_path: Path) -> None:
    fake_mgr = tmp_path / "MuMuManager.exe"
    fake_mgr.write_text("", encoding="utf-8")

    mgr_json = json.dumps(
        {
            "0": {
                "adb_host_ip": "127.0.0.1",
                "adb_port": 16384,
                "is_android_started": True,
                "player_state": "start_finished",
                "index": "0",
                "name": "MuMu0",
            }
        }
    )

    with (
        patch("pvta_spamlocket.adb_mumu.subprocess.run", return_value=_cp([str(fake_mgr)], stdout=mgr_json)) as mock_run,
        patch("pvta_spamlocket.adb_mumu.scan_adb_ports") as mock_scan,
    ):
        found = discover_mumu_instances(mumu_manager_path=fake_mgr)

    assert len(found) == 1
    assert found[0].serial == "127.0.0.1:16384"
    mock_run.assert_called_once()
    mock_scan.assert_not_called()


def test_discover_mumu_instances_falls_back_to_port_scan_on_failure(tmp_path: Path) -> None:
    fake_mgr = tmp_path / "MuMuManager.exe"
    fake_mgr.write_text("", encoding="utf-8")

    def fake_create_connection(addr: tuple[str, int], timeout: float = 0.4) -> MagicMock:
        if addr[1] in (16384, 7555):
            cm = MagicMock()
            cm.__enter__.return_value = MagicMock()
            cm.__exit__.return_value = False
            return cm
        raise OSError("connection refused")

    with (
        patch("pvta_spamlocket.adb_mumu.subprocess.run", return_value=_cp([str(fake_mgr)], rc=1, stderr="rpc error")),
        patch("pvta_spamlocket.adb_mumu.socket.create_connection", side_effect=fake_create_connection),
    ):
        found = discover_mumu_instances(mumu_manager_path=fake_mgr)

    assert [inst.adb_port for inst in found] == [16384, 7555]
    assert all(inst.source == "port_scan" for inst in found)


def test_scan_adb_ports_deduplicates_and_preserves_order() -> None:
    def fake_conn(addr: tuple[str, int], timeout: float = 0.4) -> MagicMock:
        if addr[1] == 16416:
            cm = MagicMock()
            cm.__enter__.return_value = MagicMock()
            cm.__exit__.return_value = False
            return cm
        raise OSError("closed")

    with patch("pvta_spamlocket.adb_mumu.socket.create_connection", side_effect=fake_conn):
        hits = scan_adb_ports("127.0.0.1", ports=(16384, 16416, 16416, 5555))

    assert len(hits) == 1
    assert hits[0].serial == "127.0.0.1:16416"
    assert DEFAULT_MUMU_PORTS == (16384, 16416, 16448, 7555, 5555)


# ---------------------------------------------------------------------------
# Binary discovery
# ---------------------------------------------------------------------------


def test_find_adb_binary_prefers_explicit_path(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")
    assert find_adb_binary(preferred_path=adb) == str(adb)


def test_find_adb_binary_missing_preferred_raises(tmp_path: Path) -> None:
    with patch("pvta_spamlocket.adb_mumu.shutil.which", return_value=None):
        with pytest.raises(AdbError):
            find_adb_binary(preferred_path=tmp_path / "missing_adb.exe")


# ---------------------------------------------------------------------------
# Connection, daemon restart retry, and root command construction
# ---------------------------------------------------------------------------


def test_ensure_connected_auto_discovers_and_connects(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")

    inst = MuMuInstance(
        index=0,
        name="Android Device",
        adb_host="127.0.0.1",
        adb_port=16384,
        is_android_started=True,
        player_state="start_finished",
    )

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        sub = cmd[1:]
        if sub == ["-s", "127.0.0.1:16384", "get-state"]:
            # First check not connected yet; second check after connect -> device.
            get_state_calls = [c for c in calls if c[1:] == ["-s", "127.0.0.1:16384", "get-state"]]
            if len(get_state_calls) == 1:
                return _cp(cmd, rc=1, stderr="error: device '127.0.0.1:16384' not found")
            return _cp(cmd, rc=0, stdout="device\n")
        if sub == ["connect", "127.0.0.1:16384"]:
            return _cp(cmd, rc=0, stdout="connected to 127.0.0.1:16384\n")
        raise AssertionError(f"Unexpected command: {cmd}")

    with (
        patch("pvta_spamlocket.adb_mumu.discover_mumu_instances", return_value=[inst]),
        patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run),
    ):
        client = AdbMumuClient(adb_path=adb, retry_delay=0)
        serial = client.ensure_connected()

    assert serial == "127.0.0.1:16384"
    assert client.serial == "127.0.0.1:16384"


def test_run_shell_retries_cleanly_after_daemon_restart(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")

    attempts = {"shell": 0}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        sub = cmd[1:]
        if sub == ["-s", "127.0.0.1:16384", "shell", "getprop ro.product.model"]:
            attempts["shell"] += 1
            if attempts["shell"] == 1:
                return _cp(
                    cmd,
                    rc=1,
                    stderr="* daemon not running; starting now at tcp:5037\n* daemon started successfully\nadb.exe: device '127.0.0.1:16384' not found\n",
                )
            return _cp(cmd, rc=0, stdout="SM-G9980\n")
        if sub == ["connect", "127.0.0.1:16384"]:
            return _cp(cmd, rc=0, stdout="connected to 127.0.0.1:16384\n")
        if sub == ["-s", "127.0.0.1:16384", "get-state"]:
            return _cp(cmd, rc=0, stdout="device\n")
        raise AssertionError(f"Unexpected command: {cmd}")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb, retry_delay=0)
        out = client.run_shell("getprop ro.product.model")

    assert out.strip() == "SM-G9980"
    assert attempts["shell"] == 2


def test_build_root_shell_command_dusk_vs_su_vs_direct() -> None:
    assert build_root_shell_command("id", "dusk") == f"{DUSK_BINARY_PATH} sh -c id"
    assert build_root_shell_command("id && whoami", "dusk") == f"{DUSK_BINARY_PATH} sh -c 'id && whoami'"
    assert build_root_shell_command("id", "su") == "su -c id"
    assert build_root_shell_command("id && whoami", "su") == "su -c 'id && whoami'"
    assert build_root_shell_command("id && whoami", "direct") == "id && whoami"
    assert build_root_shell_command("id && whoami", "adb_root") == "id && whoami"
    assert "base64 -d | sh; echo __PVTA_RC__=$?" in build_mumu_sh_command("id && whoami")


def test_run_shell_root_prefers_mumumanager_sh_and_propagates_exit_code(tmp_path: Path) -> None:
    import base64

    adb = tmp_path / "adb.exe"
    mgr = tmp_path / "MuMuManager.exe"
    adb.write_text("", encoding="utf-8")
    mgr.write_text("", encoding="utf-8")

    info_json = json.dumps(
        {"0": {"adb_host_ip": "127.0.0.1", "adb_port": 16384, "is_android_started": True, "index": "0"}}
    )
    ok_b64 = base64.b64encode(b"id").decode("ascii")

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if cmd == [str(mgr), "info", "-v", "all"]:
            return _cp(cmd, rc=0, stdout=info_json)
        if cmd == [str(mgr), "sh", "-v", "0", "-c", "id -u"]:
            return _cp(cmd, rc=0, stdout="0\n")
        if cmd[:5] == [str(mgr), "sh", "-v", "0", "-c"]:
            if ok_b64 in cmd[5]:
                return _cp(cmd, rc=0, stdout="uid=0(root)\n__PVTA_RC__=0\n")
            return _cp(cmd, rc=0, stdout="__PVTA_RC__=42\n")
        raise AssertionError(f"Unexpected command: {cmd}")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb, mumu_manager_path=mgr, retry_delay=0)
        out = client.run_shell("id", root=True)
        assert out.strip() == "uid=0(root)"

        with pytest.raises(AdbError) as exc_info:
            client.run_shell("fail_cmd", root=True)
        assert exc_info.value.returncode == 42


def test_run_shell_root_selects_dusk_or_su_from_probe(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")

    for method_name, expected_cmd in (
        ("dusk", f"{DUSK_BINARY_PATH} sh -c 'id && whoami'"),
        ("su", "su -c 'id && whoami'"),
        ("direct", "id && whoami"),
    ):
        executed: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            executed.append(cmd)
            sub = cmd[1:]
            if sub[:2] == ["-s", "127.0.0.1:16384"] and sub[2] == "shell":
                if "echo direct;" in sub[3]:
                    return _cp(cmd, rc=0, stdout=f"{method_name}\n")
                if sub[3] == expected_cmd:
                    return _cp(cmd, rc=0, stdout="uid=0(root)\n")
            raise AssertionError(f"Unexpected command for {method_name}: {cmd}")

        with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
            client = AdbMumuClient(
                "127.0.0.1:16384",
                adb_path=adb,
                mumu_manager_path="",
                retry_delay=0,
            )
            res = client.run_shell("id && whoami", root=True)

        assert res.strip() == "uid=0(root)"
        assert executed[-1][3:] == ["shell", expected_cmd]


def test_run_shell_root_falls_back_to_adb_root_when_dusk_and_su_fail(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")
    state = {"adbd_root": False}
    executed: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        executed.append(cmd)
        sub = cmd[1:]
        if sub == ["-s", "127.0.0.1:16384", "root"]:
            state["adbd_root"] = True
            return _cp(cmd, rc=0, stdout="restarting adbd as root\n")
        if sub == ["connect", "127.0.0.1:16384"]:
            return _cp(cmd, rc=0, stdout="connected to 127.0.0.1:16384\n")
        if sub == ["-s", "127.0.0.1:16384", "get-state"]:
            return _cp(cmd, rc=0, stdout="device\n")
        if sub[:3] == ["-s", "127.0.0.1:16384", "shell"]:
            shell_cmd = sub[3]
            if "echo direct;" in shell_cmd:
                return _cp(cmd, rc=0, stdout="none\n")
            if shell_cmd == "id -u":
                return _cp(cmd, rc=0, stdout="0\n" if state["adbd_root"] else "2000\n")
            if shell_cmd == "cat /proc/1/status":
                return _cp(cmd, rc=0, stdout="Name:\tinit\n")
        raise AssertionError(f"Unexpected command: {cmd}")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient(
            "127.0.0.1:16384",
            adb_path=adb,
            mumu_manager_path="",
            retry_delay=0,
        )
        out = client.run_shell("cat /proc/1/status", root=True)

    assert "Name:\tinit" in out
    assert [str(adb), "-s", "127.0.0.1:16384", "root"] in executed


# ---------------------------------------------------------------------------
# Proxy setup/cleanup, package parsing, UI dump, and error handling
# ---------------------------------------------------------------------------


def test_set_and_clear_http_proxy_with_reverse(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")
    cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd[1:])
        return _cp(cmd, rc=0, stdout="")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb)
        client.set_http_proxy("127.0.0.1", 8080)
        client.clear_http_proxy()

    assert cmds == [
        ["-s", "127.0.0.1:16384", "reverse", "tcp:8080", "tcp:8080"],
        ["-s", "127.0.0.1:16384", "shell", "settings put global http_proxy 127.0.0.1:8080"],
        ["-s", "127.0.0.1:16384", "shell", "settings put global http_proxy :0"],
        ["-s", "127.0.0.1:16384", "reverse", "--remove", "tcp:8080"],
    ]


def test_set_http_proxy_validates_inputs(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")
    client = AdbMumuClient("127.0.0.1:16384", adb_path=adb)

    with pytest.raises(ValueError):
        client.set_http_proxy("127.0.0.1", 0)
    with pytest.raises(ValueError):
        client.set_http_proxy("bad host", 8080)


def test_get_package_info_parses_dumpsys_and_pid(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")

    dumpsys = (
        "Packages:\n"
        "  Package [com.locket.Locket] (ca1d0ac):\n"
        "    appId=10062\n"
        "    codePath=/data/app/~~abc==/com.locket.Locket-xyz==\n"
        "    primaryCpuAbi=x86_64\n"
        "    versionCode=688 minSdk=32 targetSdk=36\n"
        "    versionName=2.6.2\n"
    )

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        shell_cmd = cmd[4]
        if shell_cmd == "pm path com.locket.Locket":
            return _cp(cmd, rc=0, stdout="package:/data/app/~~abc==/com.locket.Locket-xyz==/base.apk\n")
        if shell_cmd == "dumpsys package com.locket.Locket":
            return _cp(cmd, rc=0, stdout=dumpsys)
        if shell_cmd == "pidof com.locket.Locket":
            return _cp(cmd, rc=0, stdout="2875\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb)
        info = client.get_package_info("com.locket.Locket")

    assert info.installed is True
    assert info.version_name == "2.6.2"
    assert info.version_code == 688
    assert info.primary_cpu_abi == "x86_64"
    assert info.code_path == "/data/app/~~abc==/com.locket.Locket-xyz=="
    assert info.pid == 2875
    assert info.uid == 10062


def test_dump_ui_xml_handles_mumu_exit_139_when_xml_written(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")

    sample_xml = "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation=\"0\"></hierarchy>"

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        shell_cmd = cmd[4]
        if "uiautomator dump" in shell_cmd:
            return _cp(cmd, rc=139, stdout="UI hierchary dumped to: /data/local/tmp/window_dump.xml\n", stderr="Segmentation fault \n")
        if shell_cmd.startswith("cat "):
            return _cp(cmd, rc=0, stdout=sample_xml + "\n")
        if shell_cmd.startswith("rm -f "):
            return _cp(cmd, rc=0, stdout="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb)
        xml = client.dump_ui_xml()

    assert xml == sample_xml


def test_timeout_raises_adb_timeout_error(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")

    exc = subprocess.TimeoutExpired(cmd=[str(adb), "shell", "sleep 10"], timeout=1.0, output=b"partial", stderr=b"")
    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=exc):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb, default_timeout=1.0)
        with pytest.raises(AdbTimeoutError) as caught:
            client.run_shell("sleep 10")
    assert isinstance(caught.value, AdbError)
    assert caught.value.stdout == "partial"


def test_push_file_missing_local_raises_adb_error(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")
    client = AdbMumuClient("127.0.0.1:16384", adb_path=adb)

    with pytest.raises(AdbError):
        client.push_file(tmp_path / "does_not_exist.txt", "/data/local/tmp/test.txt")


def test_app_lifecycle_and_ui_automation_commands(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")
    local_bin = tmp_path / "payload.bin"
    local_bin.write_bytes(b"hello")
    local_shot = tmp_path / "shots" / "out.png"

    cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        sub = cmd[1:]
        cmds.append(sub)
        if sub == ["-s", "127.0.0.1:16384", "shell", "cmd package resolve-activity --brief com.locket.Locket"]:
            return _cp(cmd, rc=0, stdout="priority=0\ncom.locket.Locket/.MainActivity\n")
        if sub == ["-s", "127.0.0.1:16384", "shell", "am start -n com.locket.Locket/.MainActivity"]:
            return _cp(cmd, rc=0, stdout="Starting: Intent { cmp=com.locket.Locket/.MainActivity }\n")
        if sub == ["-s", "127.0.0.1:16384", "shell", "pidof com.locket.Locket"]:
            return _cp(cmd, rc=0, stdout="2875\n")
        return _cp(cmd, rc=0, stdout="")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb)
        assert "MainActivity" in client.launch_app("com.locket.Locket")
        assert client.is_app_running("com.locket.Locket") is True
        client.force_stop("com.locket.Locket")
        client.tap(540, 1200)
        client.input_text("hello world&1")
        client.keyevent(4)
        client.push_file(local_bin, "/data/local/tmp/payload.bin")
        out_path = client.screenshot(local_shot)

    assert out_path == local_shot
    assert local_shot.parent.is_dir()
    assert ["-s", "127.0.0.1:16384", "shell", "am force-stop com.locket.Locket"] in cmds
    assert ["-s", "127.0.0.1:16384", "shell", "input tap 540 1200"] in cmds
    assert ["-s", "127.0.0.1:16384", "shell", "input text 'hello%sworld&1'"] in cmds
    assert ["-s", "127.0.0.1:16384", "shell", "input keyevent 4"] in cmds
    assert ["-s", "127.0.0.1:16384", "push", str(local_bin), "/data/local/tmp/payload.bin"] in cmds
    assert ["-s", "127.0.0.1:16384", "pull", "/data/local/tmp/screen.png", str(local_shot)] in cmds


def test_device_info_parses_properties_and_root_status(tmp_path: Path) -> None:
    adb = tmp_path / "adb.exe"
    adb.write_text("", encoding="utf-8")

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        sub = cmd[1:]
        if sub == ["-s", "127.0.0.1:16384", "get-state"]:
            return _cp(cmd, rc=0, stdout="device\n")
        if sub[:3] == ["-s", "127.0.0.1:16384", "shell"]:
            if "ro.build.version.release" in sub[3]:
                return _cp(
                    cmd,
                    rc=0,
                    stdout=(
                        "release=15\n"
                        "sdk=35\n"
                        "abilist=x86_64,arm64-v8a,x86\n"
                        "model=SM-G9980\n"
                        "manufacturer=samsung\n"
                        "uid=2000\n"
                        "dusk_present=1\n"
                        "su_present=0\n"
                    ),
                )
            if "echo direct;" in sub[3]:
                return _cp(cmd, rc=0, stdout="dusk\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with patch("pvta_spamlocket.adb_mumu.subprocess.run", side_effect=fake_run):
        client = AdbMumuClient("127.0.0.1:16384", adb_path=adb, mumu_manager_path="", retry_delay=0)
        info = client.device_info(probe_adb_root=False)

    assert info.android_version == "15"
    assert info.sdk_int == 35
    assert info.abis == ["x86_64", "arm64-v8a", "x86"]
    assert info.model == "SM-G9980"
    assert info.is_rooted is True
    assert info.root_method == "dusk"
    assert info.dusk_present is True
    assert info.su_present is False


# ---------------------------------------------------------------------------
# Optional live read-only smoke test (runs when MuMu 127.0.0.1:16384 is active)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    os.environ.get("PVTA_LIVE_MUMU_TEST", "1") == "0",
    reason="Live MuMu test disabled via PVTA_LIVE_MUMU_TEST=0",
)
def test_live_mumu_readonly_smoke() -> None:
    """Read-only smoke check against active MuMu instance 127.0.0.1:16384."""
    instances = discover_mumu_instances()
    if not any(inst.serial == "127.0.0.1:16384" and inst.is_running for inst in instances):
        pytest.skip("Active MuMu instance 127.0.0.1:16384 not running")

    client = AdbMumuClient("127.0.0.1:16384")
    serial = client.ensure_connected()
    assert serial == "127.0.0.1:16384"

    info = client.device_info(probe_adb_root=True)
    assert info.android_version != ""
    assert len(info.abis) > 0
    assert info.is_rooted is True

    root_id = client.run_shell("id", root=True)
    assert "uid=0(root)" in root_id

    pkg = client.get_package_info("com.locket.Locket")
    assert pkg.installed is True
    assert pkg.version_name is not None
    assert pkg.version_code is not None
