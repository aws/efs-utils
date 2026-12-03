#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import json
import subprocess
import tempfile
from unittest.mock import MagicMock

import watchdog

from .. import utils

try:
    import ConfigParser
except ImportError:
    from configparser import ConfigParser


DEFAULT_MOUNT_POINT = "/mnt"
FIXED_TIME = 1648627041.66836
DEFAULT_MOUNT_TIME = (
    FIXED_TIME - watchdog.DEFAULT_STUNNEL_HEALTH_CHECK_INTERVAL_MIN * 60 * 2 - 1
)
DEFAULT_LAST_STUNNEL_CHECK_TIME = (
    FIXED_TIME - watchdog.DEFAULT_STUNNEL_HEALTH_CHECK_INTERVAL_MIN * 60 - 1
)
DEFAULT_MOUNTS = {
    "mnt": watchdog.Mount(
        "127.0.0.1", DEFAULT_MOUNT_POINT, "nfs4", "port=12345", "0", "0"
    ),
}


def setup_mocks(
    mocker,
    mock_subprocess_success=False,
    mock_subprocess_timeout_sec=None,
    platform="linux",
):
    # These tests exercise the `df`-based health check path. Pin the platform so
    # they run identically on any host, including FreeBSD (where
    # check_stunnel_health takes a different, sockstat-based branch that is
    # covered by the dedicated FreeBSD tests below).
    mocker.patch("watchdog.sys.platform", platform)
    check_time_mock = mocker.patch("time.time", return_value=FIXED_TIME)
    popen_mock = None
    if mock_subprocess_success:
        process_mock = MagicMock()
        process_mock.communicate.return_value = (
            "stdout",
            "stderr",
        )
        process_mock.returncode = 0
        popen_mock = mocker.patch("subprocess.Popen", return_value=process_mock)
    elif mock_subprocess_timeout_sec:
        process_mock = MagicMock()
        process_mock.communicate.side_effect = subprocess.TimeoutExpired(
            "cmd", timeout=mock_subprocess_timeout_sec
        )
        popen_mock = mocker.patch("subprocess.Popen", return_value=process_mock)
    return check_time_mock, popen_mock


def _get_config(
    stunnel_health_check_enabled=True,
    stunnel_health_check_interval_min=5,
    stunnel_health_check_command_timeout_sec=30,
):
    try:
        config = ConfigParser.SafeConfigParser()
    except AttributeError:
        config = ConfigParser()

    config.add_section(watchdog.CONFIG_SECTION)
    config.set(
        watchdog.CONFIG_SECTION,
        "stunnel_health_check_enabled",
        "true" if stunnel_health_check_enabled else "false",
    )
    config.set(
        watchdog.CONFIG_SECTION,
        "stunnel_health_check_interval_min",
        str(stunnel_health_check_interval_min),
    )
    config.set(
        watchdog.CONFIG_SECTION,
        "stunnel_health_check_command_timeout_sec",
        str(stunnel_health_check_command_timeout_sec),
    )
    return config


def test_stunnel_health_not_checked_when_feature_disabled(mocker, tmpdir):
    check_time_mock, _ = setup_mocks(mocker)
    config = _get_config(stunnel_health_check_enabled=False)

    state = {}
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )
    utils.assert_not_called(check_time_mock)


def test_stunnel_health_not_checked_mount_time_not_exist(mocker, tmpdir):
    check_time_mock, subprocess_mock = setup_mocks(mocker, mock_subprocess_success=True)
    config = _get_config(stunnel_health_check_enabled=True)

    state = {}
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )
    utils.assert_called_once(check_time_mock)
    utils.assert_not_called(subprocess_mock)
    with state_file.open() as f:
        new_state = json.load(f)
    assert FIXED_TIME == new_state["mount_time"]


def test_stunnel_health_not_checked_when_mount_passed_short_time(mocker, tmpdir):
    check_time_mock, subprocess_mock = setup_mocks(mocker, mock_subprocess_success=True)
    config = _get_config(stunnel_health_check_enabled=True)

    state = {"mount_time": FIXED_TIME - 1}
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )
    utils.assert_called_once(check_time_mock)
    utils.assert_not_called(subprocess_mock)


def test_stunnel_health_not_checked_when_last_stunnel_check_passed_short_time(
    mocker, tmpdir
):
    check_time_mock, subprocess_mock = setup_mocks(mocker, mock_subprocess_success=True)
    config = _get_config(stunnel_health_check_enabled=True)

    state = {
        "mount_time": DEFAULT_MOUNT_TIME,
        "last_stunnel_check_time": FIXED_TIME
        - watchdog.DEFAULT_STUNNEL_HEALTH_CHECK_INTERVAL_MIN * 60
        + 1,
    }
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )
    utils.assert_called_once(check_time_mock)
    utils.assert_not_called(subprocess_mock)


def test_stunnel_health_checked_passed_for_first_check(mocker, tmpdir):
    check_time_mock, subprocess_mock = setup_mocks(mocker, mock_subprocess_success=True)
    config = _get_config(stunnel_health_check_enabled=True)

    state = {
        "mount_time": DEFAULT_MOUNT_TIME,
        "mountpoint": "/mnt",
        "pid": 9999,
    }
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )

    utils.assert_called_once(check_time_mock)
    utils.assert_called_once(subprocess_mock)
    with state_file.open() as f:
        new_state = json.load(f)
    assert FIXED_TIME == new_state["last_stunnel_check_time"]


def test_stunnel_health_checked_passed_for_non_first_check_default_interval(
    mocker, tmpdir
):
    config = _get_config(stunnel_health_check_enabled=True)
    _test_stunnel_health_checked_passed_for_non_first_check_helper(
        mocker, tmpdir, config
    )


def test_stunnel_health_checked_passed_for_non_first_check_short_interval(
    mocker, tmpdir
):
    config = _get_config(
        stunnel_health_check_enabled=True, stunnel_health_check_interval_min=1
    )
    _test_stunnel_health_checked_passed_for_non_first_check_helper(
        mocker, tmpdir, config, last_stunnel_check_time=FIXED_TIME - 61
    )


def test_stunnel_health_failed_due_to_timeout_not_kill_stunnel(mocker, tmpdir):
    _, subprocess_mock = setup_mocks(
        mocker,
        mock_subprocess_timeout_sec=watchdog.DEFAULT_STUNNEL_HEALTH_CHECK_TIMEOUT_SEC,
    )
    config = _get_config(stunnel_health_check_enabled=True)

    state = {
        "mount_time": DEFAULT_MOUNT_TIME,
        "mountpoint": "/mnt",
        "pid": 9999,
        "last_stunnel_check_time": DEFAULT_LAST_STUNNEL_CHECK_TIME,
    }
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)

    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=False)
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )
    utils.assert_called_once(subprocess_mock)


def test_stunnel_health_failed_due_to_timeout_kill_stunnel(mocker, tmpdir):
    _, subprocess_mock = setup_mocks(
        mocker,
        mock_subprocess_timeout_sec=watchdog.DEFAULT_STUNNEL_HEALTH_CHECK_TIMEOUT_SEC,
    )
    config = _get_config(stunnel_health_check_enabled=True)

    state = {
        "mount_time": DEFAULT_MOUNT_TIME,
        "mountpoint": "/mnt",
        "pid": 9999,
        "last_stunnel_check_time": DEFAULT_LAST_STUNNEL_CHECK_TIME,
    }
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)

    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=True)
    mocker.patch("os.getpgid", return_value="fakepg")
    kill_mock = mocker.patch("os.killpg")
    restart_tls_tunnel_mock = mocker.patch("watchdog.restart_tls_tunnel")
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )
    utils.assert_called_once(subprocess_mock)
    utils.assert_called_once(kill_mock)
    utils.assert_called_once(restart_tls_tunnel_mock)


def test_stunnel_health_checked_passed_for_non_first_check_no_mountpoint_info(
    mocker, tmpdir
):
    config = _get_config(stunnel_health_check_enabled=True)
    _test_stunnel_health_checked_passed_for_non_first_check_helper(
        mocker, tmpdir, config, mountpoint=None
    )


def _test_stunnel_health_checked_passed_for_non_first_check_helper(
    mocker,
    tmpdir,
    config,
    mount_time=DEFAULT_MOUNT_TIME,
    last_stunnel_check_time=DEFAULT_LAST_STUNNEL_CHECK_TIME,
    mountpoint=DEFAULT_MOUNT_POINT,
):
    _, subprocess_mock = setup_mocks(mocker, mock_subprocess_success=True)
    state = {
        "mount_time": mount_time,
        "pid": 9999,
        "last_stunnel_check_time": last_stunnel_check_time,
    }

    if mountpoint:
        state["mountpoint"] = mountpoint

    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)
    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )

    utils.assert_called_once(subprocess_mock)
    with state_file.open() as f:
        new_state = json.load(f)
    assert FIXED_TIME == new_state["last_stunnel_check_time"]
    if not mountpoint:
        assert mountpoint == new_state["mountpoint"]


def test_stunnel_health_check_spawn_timeout_leaves_tunnel_alone(mocker, tmpdir):
    mocker.patch("watchdog.sys.platform", "linux")
    mocker.patch("time.time", return_value=FIXED_TIME)
    mocker.patch(
        "watchdog.popen_with_spawn_deadline",
        side_effect=watchdog.SpawnTimeoutError("did not exec"),
    )
    kill_mock = mocker.patch("os.killpg")
    restart_tls_tunnel_mock = mocker.patch("watchdog.restart_tls_tunnel")
    config = _get_config(stunnel_health_check_enabled=True)

    state = {
        "mount_time": DEFAULT_MOUNT_TIME,
        "mountpoint": "/mnt",
        "pid": 9999,
        "last_stunnel_check_time": DEFAULT_LAST_STUNNEL_CHECK_TIME,
    }
    state_file = tmpdir.join(tempfile.mkstemp()[1])
    state_file.write(json.dumps(state), ensure=True)

    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )

    utils.assert_not_called(kill_mock)
    utils.assert_not_called(restart_tls_tunnel_mock)
    with state_file.open() as f:
        new_state = json.load(f)
    assert FIXED_TIME == new_state["last_stunnel_check_time"]


# --- FreeBSD branch ---------------------------------------------------------
# On FreeBSD check_stunnel_health does not run `df`; it probes the efs-proxy's
# loopback socket via _freebsd_proxy_port_established and only restarts when the
# proxy is confirmed gone (no established socket AND process not running).

FREEBSD_STATE_FILE_NAME = "fs-deadbeef.mnt.12345"


def _write_freebsd_state(tmpdir):
    state = {
        "mount_time": DEFAULT_MOUNT_TIME,
        "mountpoint": "/mnt",
        "pid": 9999,
        "last_stunnel_check_time": DEFAULT_LAST_STUNNEL_CHECK_TIME,
    }
    state_file = tmpdir.join(FREEBSD_STATE_FILE_NAME)
    state_file.write(json.dumps(state), ensure=True)
    return state, state_file


def test_freebsd_health_established_does_not_restart(mocker, tmpdir):
    setup_mocks(mocker, platform="freebsd16")
    config = _get_config(stunnel_health_check_enabled=True)
    state, state_file = _write_freebsd_state(tmpdir)

    established_mock = mocker.patch(
        "watchdog._freebsd_proxy_port_established", return_value=True
    )
    kill_mock = mocker.patch("os.killpg")
    restart_mock = mocker.patch("watchdog.restart_tls_tunnel")

    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )

    established_mock.assert_called_once_with("12345")
    assert 0 == kill_mock.call_count
    assert 0 == restart_mock.call_count


def test_freebsd_health_sockstat_unavailable_does_not_restart(mocker, tmpdir):
    # sockstat unavailable -> no evidence of failure -> do nothing (fail-safe).
    setup_mocks(mocker, platform="freebsd16")
    config = _get_config(stunnel_health_check_enabled=True)
    state, state_file = _write_freebsd_state(tmpdir)

    mocker.patch("watchdog._freebsd_proxy_port_established", return_value=None)
    kill_mock = mocker.patch("os.killpg")
    restart_mock = mocker.patch("watchdog.restart_tls_tunnel")

    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )

    assert 0 == kill_mock.call_count
    assert 0 == restart_mock.call_count


def test_freebsd_health_not_established_but_proc_alive_does_not_restart(
    mocker, tmpdir
):
    # No established socket but the proxy process is still running: leave it
    # alone (mid-reconnect), do not SIGKILL it mid-recovery.
    setup_mocks(mocker, platform="freebsd16")
    config = _get_config(stunnel_health_check_enabled=True)
    state, state_file = _write_freebsd_state(tmpdir)

    mocker.patch("watchdog._freebsd_proxy_port_established", return_value=False)
    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=True)
    kill_mock = mocker.patch("os.killpg")
    restart_mock = mocker.patch("watchdog.restart_tls_tunnel")

    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )

    assert 0 == restart_mock.call_count


def test_freebsd_health_not_established_and_proc_dead_restarts(mocker, tmpdir):
    # No established socket AND proxy process gone: both signals agree the proxy
    # is dead, so restart it.
    setup_mocks(mocker, platform="freebsd16")
    config = _get_config(stunnel_health_check_enabled=True)
    state, state_file = _write_freebsd_state(tmpdir)

    mocker.patch("watchdog._freebsd_proxy_port_established", return_value=False)
    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=False)
    restart_mock = mocker.patch("watchdog.restart_tls_tunnel")

    watchdog.check_stunnel_health(
        config, state, state_file.dirname, state_file.basename, [], DEFAULT_MOUNTS
    )

    utils.assert_called_once(restart_mock)
